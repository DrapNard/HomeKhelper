use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_auth::Subject;
use homekhelper_events::EventBus;
use homekhelper_module_backup_s3::{BackupS3Plugin, S3BackupPlan};
use homekhelper_plugin_api::{InvocationAuthorizer, InvocationContext, Plugin, PluginContext};
use homekhelper_secrets::{EncryptedVaultStore, SecretStore};
use homekhelper_state::StateStore;
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;

struct FileWritePolicy(bool);

#[async_trait]
impl InvocationAuthorizer for FileWritePolicy {
    async fn can(&self, _resource: &str, action: &str) -> Result<bool> {
        Ok(self.0 && action == "file.write")
    }
}

async fn restore_with_file_access(
    plugin: &BackupS3Plugin,
    input: serde_json::Value,
    allow: bool,
) -> Result<serde_json::Value> {
    plugin
        .invoke_with_context(
            "restore",
            input,
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(FileWritePolicy(allow))),
        )
        .await
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("homekhelper-s3-e2e-{}", Uuid::new_v4())))
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct ObjectStore {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    modified_order: Mutex<BTreeMap<String, u64>>,
    next_modified_order: AtomicU64,
    uploads: Mutex<HashMap<String, MultipartUpload>>,
    authenticated_requests: Mutex<usize>,
    multipart_initiations: Mutex<usize>,
    multipart_parts: Mutex<usize>,
    multipart_completions: Mutex<usize>,
    fail_next_manifest: Mutex<bool>,
    fail_next_multipart_completion: Mutex<bool>,
    truncate_next_multipart_object: Mutex<bool>,
    list_page_size: Mutex<Option<usize>>,
    continuation_tokens: Mutex<Vec<String>>,
}

impl ObjectStore {
    fn put(&self, key: String, value: Vec<u8>) {
        self.objects.lock().unwrap().insert(key.clone(), value);
        let order = self.next_modified_order.fetch_add(1, Ordering::Relaxed) + 1;
        self.modified_order.lock().unwrap().insert(key, order);
    }

    fn delete(&self, key: &str) {
        self.objects.lock().unwrap().remove(key);
        self.modified_order.lock().unwrap().remove(key);
    }
}

#[derive(Default)]
struct MultipartUpload {
    key: String,
    parts: BTreeMap<u32, Vec<u8>>,
}

struct LoopbackS3 {
    address: std::net::SocketAddr,
    store: Arc<ObjectStore>,
    task: tokio::task::JoinHandle<()>,
}

impl LoopbackS3 {
    async fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        assert!(address.ip().is_loopback());
        let store = Arc::new(ObjectStore::default());
        let server_store = store.clone();
        let task = tokio::spawn(async move {
            while let Ok((socket, _peer)) = listener.accept().await {
                assert!(
                    _peer.ip().is_loopback(),
                    "test server accepted a non-loopback peer"
                );
                let store = server_store.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_request(socket, store).await {
                        eprintln!("loopback S3 fixture rejected request: {error:#}");
                    }
                });
            }
        });
        Ok(Self {
            address,
            store,
            task,
        })
    }
}

impl Drop for LoopbackS3 {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct HttpRequest {
    method: String,
    target: String,
    authorization: Option<String>,
    body: Vec<u8>,
}

async fn handle_request(mut socket: TcpStream, store: Arc<ObjectStore>) -> Result<()> {
    let request = read_request(&mut socket).await?;
    let Some(authorization) = request.authorization.as_deref() else {
        return write_response(&mut socket, 403, "Forbidden", b"").await;
    };
    if !authorization.starts_with("AWS4-HMAC-SHA256 Credential=LOCALACCESS/") {
        return write_response(&mut socket, 403, "Forbidden", b"").await;
    }
    *store.authenticated_requests.lock().unwrap() += 1;

    let (path, query) = request
        .target
        .split_once('?')
        .map_or((request.target.as_str(), ""), |(path, query)| (path, query));
    let key = path
        .strip_prefix("/home-backups/")
        .or_else(|| (path == "/home-backups").then_some(""))
        .context("request did not use the expected bucket path")?;

    if request.method == "DELETE" && query.contains("uploadId=") {
        let upload_id = query_value(query, "uploadId").context("multipart upload id is missing")?;
        store.uploads.lock().unwrap().remove(upload_id);
        return write_response(&mut socket, 204, "No Content", b"").await;
    }

    if request.method == "PUT" && query.is_empty() && key.ends_with(".homekhelper-manifest.json") {
        let should_fail = {
            let mut fail_next_manifest = store.fail_next_manifest.lock().unwrap();
            std::mem::take(&mut *fail_next_manifest)
        };
        if should_fail {
            return write_response(&mut socket, 500, "Injected Failure", b"").await;
        }
    }

    if request.method == "POST" && !key.is_empty() && query.contains("uploadId=") {
        let should_fail = {
            let mut fail_next = store.fail_next_multipart_completion.lock().unwrap();
            std::mem::take(&mut *fail_next)
        };
        if should_fail {
            return write_response(&mut socket, 500, "Injected Failure", b"").await;
        }
    }

    if request.method == "POST" && !key.is_empty() && query.starts_with("uploads=") {
        let upload_id = format!("local-upload-{}", Uuid::new_v4().simple());
        store.uploads.lock().unwrap().insert(
            upload_id.clone(),
            MultipartUpload {
                key: key.to_owned(),
                parts: BTreeMap::new(),
            },
        );
        *store.multipart_initiations.lock().unwrap() += 1;
        let xml = format!(
            "<InitiateMultipartUploadResult><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"
        );
        return write_response(&mut socket, 200, "OK", xml.as_bytes()).await;
    }
    if request.method == "PUT" && !key.is_empty() && query.contains("partNumber=") {
        let part_number = query_value(query, "partNumber")
            .context("multipart part number is missing")?
            .parse::<u32>()?;
        let upload_id = query_value(query, "uploadId").context("multipart upload id is missing")?;
        {
            let mut uploads = store.uploads.lock().unwrap();
            let upload = uploads
                .get_mut(upload_id)
                .context("unknown multipart upload id")?;
            if upload.key != key {
                bail!("multipart part key did not match its upload")
            }
            upload.parts.insert(part_number, request.body);
        }
        *store.multipart_parts.lock().unwrap() += 1;
        return write_response_with_headers(
            &mut socket,
            200,
            "OK",
            b"",
            "ETag: \"local-part\"\r\n",
        )
        .await;
    }
    if request.method == "POST" && !key.is_empty() && query.contains("uploadId=") {
        let upload_id =
            query_value(query, "uploadId").context("multipart completion upload id is missing")?;
        let upload = store
            .uploads
            .lock()
            .unwrap()
            .remove(upload_id)
            .context("unknown multipart completion upload id")?;
        if upload.key != key {
            bail!("invalid multipart completion request")
        }
        let completion = String::from_utf8_lossy(&request.body);
        if completion.matches("<PartNumber>").count() != upload.parts.len() {
            bail!("multipart completion omitted or repeated parts")
        }
        for number in upload.parts.keys() {
            let expected_part =
                format!("<PartNumber>{number}</PartNumber><ETag>&quot;local-part&quot;</ETag>");
            if !completion.contains(&expected_part) {
                bail!("multipart completion did not reference an uploaded part")
            }
        }
        let mut object = Vec::new();
        for (number, part) in upload.parts {
            if number == 0 {
                bail!("multipart part numbers start at one")
            }
            object.extend_from_slice(&part);
        }
        let truncate_object = {
            let mut truncate_next = store.truncate_next_multipart_object.lock().unwrap();
            std::mem::take(&mut *truncate_next)
        };
        if truncate_object && !object.is_empty() {
            object.pop();
        }
        store.put(key.to_owned(), object);
        *store.multipart_completions.lock().unwrap() += 1;
        return write_response(&mut socket, 200, "OK", b"<CompleteMultipartUploadResult/>").await;
    }

    if request.method == "HEAD" && !key.is_empty() && query.is_empty() {
        let size = store.objects.lock().unwrap().get(key).map(Vec::len);
        return match size {
            Some(size) => write_head_response(&mut socket, size).await,
            None => write_response(&mut socket, 404, "Not Found", b"").await,
        };
    }

    match (
        request.method.as_str(),
        key.is_empty(),
        query.contains("list-type=2"),
    ) {
        ("DELETE", false, _) if query.is_empty() => {
            store.delete(key);
            write_response(&mut socket, 204, "No Content", b"").await
        }
        ("PUT", false, _) if query.is_empty() => {
            store.put(key.to_owned(), request.body);
            write_response(&mut socket, 200, "OK", b"").await
        }
        ("GET", true, true) => {
            let query_prefix = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("prefix="))
                .unwrap_or_default();
            let mut keys: Vec<String> = store
                .objects
                .lock()
                .unwrap()
                .keys()
                .filter(|key| key.starts_with(query_prefix))
                .cloned()
                .collect();
            keys.sort();
            let continuation = query_value(query, "continuation-token");
            let page_size = *store.list_page_size.lock().unwrap();
            let start = continuation
                .and_then(|token| token.strip_prefix("page-"))
                .map(str::parse::<usize>)
                .transpose()?
                .unwrap_or_default();
            if let Some(token) = continuation {
                store
                    .continuation_tokens
                    .lock()
                    .unwrap()
                    .push(token.to_owned());
            }
            if start > keys.len() {
                return write_response(&mut socket, 400, "Invalid Continuation Token", b"").await;
            }
            let end = page_size
                .map(|size| start.saturating_add(size).min(keys.len()))
                .unwrap_or(keys.len());
            let page = keys[start..end].to_vec();
            let is_truncated = end < keys.len();
            let xml = {
                let modified_order = store.modified_order.lock().unwrap();
                let mut xml =
                    format!("<ListBucketResult><IsTruncated>{is_truncated}</IsTruncated>");
                if is_truncated {
                    xml.push_str(&format!(
                        "<NextContinuationToken>page-{end}</NextContinuationToken>"
                    ));
                }
                for key in page {
                    let order = modified_order.get(&key).copied().unwrap_or_default();
                    let minute = (order / 60) % 60;
                    let second = order % 60;
                    xml.push_str("<Contents><Key>");
                    xml.push_str(&xml_escape(&key));
                    xml.push_str(&format!(
                        "</Key><LastModified>2026-10-27T12:{minute:02}:{second:02}.000Z</LastModified></Contents>"
                    ));
                }
                xml.push_str("</ListBucketResult>");
                xml
            };
            write_response(&mut socket, 200, "OK", xml.as_bytes()).await
        }
        ("GET", false, _) => {
            let payload = store.objects.lock().unwrap().get(key).cloned();
            match payload {
                Some(payload) => write_response(&mut socket, 200, "OK", &payload).await,
                None => write_response(&mut socket, 404, "Not Found", b"").await,
            }
        }
        _ => write_response(&mut socket, 400, "Bad Request", b"").await,
    }
}

async fn read_request(socket: &mut TcpStream) -> Result<HttpRequest> {
    const MAX_REQUEST_BYTES: usize = 40 * 1024 * 1024;
    let mut bytes = Vec::new();
    let header_end = loop {
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
        if bytes.len() > MAX_REQUEST_BYTES {
            bail!("loopback S3 request exceeded test server limit")
        }
        let mut chunk = [0_u8; 8192];
        let count = socket.read(&mut chunk).await?;
        if count == 0 {
            bail!("loopback S3 connection closed before request headers")
        }
        bytes.extend_from_slice(&chunk[..count]);
    };
    let headers = std::str::from_utf8(&bytes[..header_end])?;
    let mut lines = headers.split("\r\n");
    let mut request_line = lines
        .next()
        .context("loopback S3 request line is missing")?
        .split_ascii_whitespace();
    let method = request_line
        .next()
        .context("loopback S3 method is missing")?
        .to_owned();
    let target = request_line
        .next()
        .context("loopback S3 target is missing")?
        .to_owned();
    let mut content_length = 0usize;
    let mut authorization = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse()?;
            } else if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(value.trim().to_owned());
            }
        }
    }
    if content_length > MAX_REQUEST_BYTES {
        bail!("loopback S3 request body exceeded test server limit")
    }
    while bytes.len() - header_end < content_length {
        let mut chunk = [0_u8; 8192];
        let count = socket.read(&mut chunk).await?;
        if count == 0 {
            bail!("loopback S3 connection closed before request body")
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    Ok(HttpRequest {
        method,
        target,
        authorization,
        body: bytes[header_end..header_end + content_length].to_vec(),
    })
}

async fn write_response(
    socket: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> Result<()> {
    write_response_with_headers(socket, status, reason, body, "").await
}

async fn write_response_with_headers(
    socket: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
    additional_headers: &str,
) -> Result<()> {
    let headers = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n{additional_headers}Connection: close\r\n\r\n",
        body.len(),
    );
    socket.write_all(headers.as_bytes()).await?;
    socket.write_all(body).await?;
    socket.shutdown().await?;
    Ok(())
}

async fn write_head_response(socket: &mut TcpStream, content_length: usize) -> Result<()> {
    let headers =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n");
    socket.write_all(headers.as_bytes()).await?;
    socket.shutdown().await?;
    Ok(())
}

fn query_value<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(&format!("{key}=")))
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[tokio::test]
async fn failed_manifest_upload_cleans_only_objects_from_that_attempt() -> Result<()> {
    let root = TempRoot::new();
    let managed_root = root.0.join("managed");
    fs::create_dir_all(managed_root.join("documents"))?;
    fs::write(managed_root.join("documents/hello.txt"), b"backup payload")?;
    let vault = Arc::new(EncryptedVaultStore::new(root.0.join("vault"))?);
    vault.put("backup.s3", "access-key", b"LOCALACCESS").await?;
    vault
        .put("backup.s3", "secret-key", b"loopback-secret-only")
        .await?;

    let s3 = LoopbackS3::start().await?;
    s3.store
        .objects
        .lock()
        .unwrap()
        .insert("unrelated/keep.txt".into(), b"keep me".to_vec());
    *s3.store.fail_next_manifest.lock().unwrap() = true;

    let plugin = BackupS3Plugin::with_secret_store(managed_root.clone(), vault)?;
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    assert!(
        plugin
            .invoke("restore", serde_json::json!({}))
            .await
            .unwrap_err()
            .to_string()
            .contains("requires an invocation authorization context"),
        "S3 restore was callable through the context-free operation path"
    );
    plugin
        .invoke(
            "upsert",
            serde_json::to_value(S3BackupPlan {
                id: "loopback".into(),
                name: "Loopback integration".into(),
                endpoint: format!("http://{}", s3.address),
                region: "us-east-1".into(),
                bucket: "home-backups".into(),
                prefix: String::new(),
                access_key_secret_key: "access-key".into(),
                secret_key_secret_key: "secret-key".into(),
                allow_insecure_loopback: true,
                enabled: true,
                max_transfer_bytes: 1024,
                keep_versions: None,
            })?,
        )
        .await?;

    let failed = plugin
        .invoke(
            "run",
            serde_json::json!({"id":"loopback","source":"documents"}),
        )
        .await;
    assert!(failed.is_err(), "injected manifest failure was ignored");
    assert_eq!(
        *s3.store.objects.lock().unwrap(),
        BTreeMap::from([("unrelated/keep.txt".into(), b"keep me".to_vec())]),
        "cleanup must remove only keys created for the failed version"
    );
    let versions = plugin
        .invoke("versions", serde_json::json!({"id":"loopback"}))
        .await?;
    assert!(versions.as_array().is_some_and(Vec::is_empty));
    Ok(())
}

#[tokio::test]
async fn s3_loopback_backup_list_verify_restore_and_no_replace() -> Result<()> {
    let root = TempRoot::new();
    let managed_root = root.0.join("managed");
    fs::create_dir_all(managed_root.join("documents/nested"))?;
    const MULTIPART_PART_SIZE: usize = 8 * 1024 * 1024;
    let source_payload = vec![0x5a; MULTIPART_PART_SIZE + 8193];
    fs::write(
        managed_root.join("documents/nested/hello.bin"),
        &source_payload,
    )?;
    let vault = Arc::new(EncryptedVaultStore::new(root.0.join("vault"))?);
    vault.put("backup.s3", "access-key", b"LOCALACCESS").await?;
    vault
        .put("backup.s3", "secret-key", b"loopback-secret-only")
        .await?;

    let s3 = LoopbackS3::start().await?;
    let plugin = BackupS3Plugin::with_secret_store(managed_root.clone(), vault.clone())?;
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    let plan = S3BackupPlan {
        id: "loopback".into(),
        name: "Loopback integration".into(),
        endpoint: format!("http://{}", s3.address),
        region: "us-east-1".into(),
        bucket: "home-backups".into(),
        prefix: String::new(),
        access_key_secret_key: "access-key".into(),
        secret_key_secret_key: "secret-key".into(),
        allow_insecure_loopback: true,
        enabled: true,
        max_transfer_bytes: (MULTIPART_PART_SIZE * 2) as u64,
        keep_versions: None,
    };
    plugin
        .invoke("upsert", serde_json::to_value(&plan)?)
        .await?;

    let uploaded = plugin
        .invoke(
            "run",
            serde_json::json!({"id":"loopback","source":"documents"}),
        )
        .await?;
    let version = uploaded["version"]
        .as_str()
        .context("S3 upload did not return a version id")?;
    assert_eq!(uploaded["files"], 1);
    assert_eq!(uploaded["bytes"], source_payload.len() as u64);
    let object_prefix = format!("{version}/");
    {
        let objects = s3.store.objects.lock().unwrap();
        assert_eq!(
            objects.get(&format!("{object_prefix}nested/hello.bin")),
            Some(&source_payload)
        );
        assert!(objects.contains_key(&format!("{object_prefix}.homekhelper-manifest.json")));
    }
    assert_eq!(*s3.store.multipart_initiations.lock().unwrap(), 1);
    assert_eq!(*s3.store.multipart_parts.lock().unwrap(), 2);
    assert_eq!(*s3.store.multipart_completions.lock().unwrap(), 1);

    *s3.store.list_page_size.lock().unwrap() = Some(1);
    let listed = plugin
        .invoke("versions", serde_json::json!({"id":"loopback"}))
        .await?;
    assert_eq!(
        listed
            .as_array()
            .context("versions must be an array")?
            .len(),
        1
    );
    assert_eq!(listed[0]["version"], version);
    assert!(
        !s3.store.continuation_tokens.lock().unwrap().is_empty(),
        "versions listing did not request the next S3 page"
    );
    *s3.store.list_page_size.lock().unwrap() = None;

    let verified = plugin
        .invoke(
            "verify",
            serde_json::json!({"id":"loopback","version":version}),
        )
        .await?;
    assert_eq!(verified["files_verified"], 1);

    let manifest_key = format!("{object_prefix}.homekhelper-manifest.json");
    let original_manifest = s3
        .store
        .objects
        .lock()
        .unwrap()
        .get(&manifest_key)
        .cloned()
        .context("uploaded manifest was not stored")?;
    let mut altered_manifest: serde_json::Value = serde_json::from_slice(&original_manifest)?;
    altered_manifest["files"][0]["sha256"] = serde_json::Value::String("00".repeat(32));
    s3.store
        .objects
        .lock()
        .unwrap()
        .insert(manifest_key.clone(), serde_json::to_vec(&altered_manifest)?);
    assert!(
        plugin
            .invoke(
                "verify",
                serde_json::json!({"id":"loopback","version":version}),
            )
            .await
            .is_err(),
        "altered S3 manifest passed integrity verification"
    );
    assert!(
        restore_with_file_access(
            &plugin,
            serde_json::json!({"id":"loopback","version":version,"destination":"altered-manifest-restore"}),
            true,
        )
        .await
            .is_err(),
        "restore accepted an altered S3 manifest"
    );
    assert!(
        !managed_root.join("altered-manifest-restore").exists(),
        "altered manifest restore published a destination"
    );
    assert_no_s3_restore_staging(&managed_root)?;
    s3.store
        .objects
        .lock()
        .unwrap()
        .insert(manifest_key.clone(), original_manifest);

    let payload_key = format!("{object_prefix}nested/hello.bin");
    let uploaded_payload = s3
        .store
        .objects
        .lock()
        .unwrap()
        .get(&payload_key)
        .cloned()
        .context("completed multipart object was not stored")?;
    s3.store
        .objects
        .lock()
        .unwrap()
        .get_mut(&payload_key)
        .context("completed multipart object disappeared")?[0] ^= 0xff;
    let corrupt_verification = plugin
        .invoke(
            "verify",
            serde_json::json!({"id":"loopback","version":version}),
        )
        .await;
    assert!(
        corrupt_verification.is_err(),
        "corrupt object verified successfully"
    );
    let corrupt_restore = restore_with_file_access(
        &plugin,
        serde_json::json!({"id":"loopback","version":version,"destination":"corrupt-restore"}),
        true,
    )
    .await;
    assert!(
        corrupt_restore.is_err(),
        "corrupt object was restored successfully"
    );
    assert!(
        !managed_root.join("corrupt-restore").exists(),
        "corrupt restore published a destination"
    );
    for entry in fs::read_dir(&managed_root)? {
        assert!(
            !entry?
                .file_name()
                .to_string_lossy()
                .starts_with(".homekhelper-s3-staging-"),
            "failed corrupt restore left a staging directory behind"
        );
    }
    s3.store
        .objects
        .lock()
        .unwrap()
        .insert(payload_key.clone(), uploaded_payload.clone());

    s3.store
        .objects
        .lock()
        .unwrap()
        .get_mut(&payload_key)
        .context("completed multipart object disappeared")?
        .pop();
    assert!(
        plugin
            .invoke(
                "verify",
                serde_json::json!({"id":"loopback","version":version}),
            )
            .await
            .is_err(),
        "truncated S3 object passed integrity verification"
    );
    assert!(
        restore_with_file_access(
            &plugin,
            serde_json::json!({"id":"loopback","version":version,"destination":"truncated-object-restore"}),
            true,
        )
        .await
            .is_err(),
        "restore accepted a truncated S3 object"
    );
    assert!(
        !managed_root.join("truncated-object-restore").exists(),
        "truncated object restore published a destination"
    );
    assert_no_s3_restore_staging(&managed_root)?;
    s3.store
        .objects
        .lock()
        .unwrap()
        .insert(payload_key.clone(), uploaded_payload);

    let denied_restore = restore_with_file_access(
        &plugin,
        serde_json::json!({"id":"loopback","version":version,"destination":"denied-restore"}),
        false,
    )
    .await;
    assert!(
        denied_restore
            .unwrap_err()
            .to_string()
            .contains("not authorized"),
        "S3 restore ignored a denied file.write decision"
    );
    assert!(
        !managed_root.join("denied-restore").exists(),
        "denied S3 restore created a destination"
    );

    let restored = restore_with_file_access(
        &plugin,
        serde_json::json!({"id":"loopback","version":version,"destination":"restored"}),
        true,
    )
    .await?;
    assert_eq!(restored["files_restored"], 1);
    assert_eq!(
        fs::read(managed_root.join("restored/nested/hello.bin"))?,
        source_payload
    );

    fs::create_dir(managed_root.join("occupied"))?;
    fs::write(
        managed_root.join("occupied/preserve.txt"),
        b"do not overwrite",
    )?;
    let overwrite = restore_with_file_access(
        &plugin,
        serde_json::json!({"id":"loopback","version":version,"destination":"occupied"}),
        true,
    )
    .await;
    assert!(
        overwrite.is_err(),
        "existing restore destination was overwritten"
    );
    assert_eq!(
        fs::read(managed_root.join("occupied/preserve.txt"))?,
        b"do not overwrite"
    );

    *s3.store.fail_next_multipart_completion.lock().unwrap() = true;
    let failed_completion = plugin
        .invoke(
            "run",
            serde_json::json!({"id":"loopback","source":"documents"}),
        )
        .await;
    assert!(
        failed_completion.is_err(),
        "injected multipart completion failure was ignored"
    );
    assert!(
        s3.store.uploads.lock().unwrap().is_empty(),
        "failed multipart completion left uploaded parts on the service"
    );
    let versions_after_failure = plugin
        .invoke("versions", serde_json::json!({"id":"loopback"}))
        .await?;
    assert_eq!(versions_after_failure.as_array().unwrap().len(), 1);
    assert_eq!(versions_after_failure[0]["version"], version);

    *s3.store.truncate_next_multipart_object.lock().unwrap() = true;
    let truncated_upload = plugin
        .invoke(
            "run",
            serde_json::json!({"id":"loopback","source":"documents"}),
        )
        .await;
    let truncated_error = truncated_upload
        .expect_err("truncated remote multipart object was committed")
        .to_string();
    assert!(
        truncated_error.contains("uploaded object size mismatch"),
        "truncated object failure did not identify the size mismatch: {truncated_error}"
    );
    assert_eq!(
        s3.store.objects.lock().unwrap().len(),
        2,
        "truncated upload left remote objects from the failed version"
    );
    assert!(
        s3.store.uploads.lock().unwrap().is_empty(),
        "truncated upload left an incomplete multipart session"
    );
    let versions_after_truncated_upload = plugin
        .invoke("versions", serde_json::json!({"id":"loopback"}))
        .await?;
    assert_eq!(versions_after_truncated_upload.as_array().unwrap().len(), 1);
    assert_eq!(versions_after_truncated_upload[0]["version"], version);

    let mut retention_plan = plan;
    retention_plan.keep_versions = Some(1);
    plugin
        .invoke("upsert", serde_json::to_value(retention_plan)?)
        .await?;
    let retained_upload = plugin
        .invoke(
            "run",
            serde_json::json!({"id":"loopback","source":"documents"}),
        )
        .await?;
    let retained_version = retained_upload["version"]
        .as_str()
        .context("retention upload did not return its version")?;
    assert_ne!(retained_version, version);
    let versions_after_retention = plugin
        .invoke("versions", serde_json::json!({"id":"loopback"}))
        .await?;
    assert_eq!(versions_after_retention.as_array().unwrap().len(), 1);
    assert_eq!(versions_after_retention[0]["version"], retained_version);
    {
        let objects_after_retention = s3.store.objects.lock().unwrap();
        assert!(
            !objects_after_retention
                .contains_key(&format!("{object_prefix}.homekhelper-manifest.json"))
        );
        assert!(
            objects_after_retention
                .contains_key(&format!("{retained_version}/.homekhelper-manifest.json"))
        );
    }
    let retained_verification = plugin
        .invoke(
            "verify",
            serde_json::json!({"id":"loopback","version":retained_version}),
        )
        .await?;
    assert_eq!(retained_verification["files_verified"], 1);

    assert!(*s3.store.authenticated_requests.lock().unwrap() >= 6);
    assert!(
        !String::from_utf8_lossy(&fs::read(root.0.join("vault/backup.s3/secret-key.secret"))?)
            .contains("loopback-secret-only"),
        "S3 secret was persisted as plaintext"
    );
    Ok(())
}

#[tokio::test]
async fn s3_plans_cannot_share_or_nest_version_object_scopes() -> Result<()> {
    let root = TempRoot::new();
    let managed_root = root.0.join("managed");
    fs::create_dir_all(&managed_root)?;
    let vault = Arc::new(EncryptedVaultStore::new(root.0.join("vault"))?);
    let state = StateStore::open(":memory:")?;
    let plugin = BackupS3Plugin::with_secret_store(&managed_root, vault)?;
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await?;

    let mut first = S3BackupPlan {
        id: "first".into(),
        name: "First destination".into(),
        endpoint: "http://127.0.0.1:9000".into(),
        region: "us-east-1".into(),
        bucket: "home-backups".into(),
        prefix: "tenant/backups".into(),
        access_key_secret_key: "first-access".into(),
        secret_key_secret_key: "first-secret".into(),
        allow_insecure_loopback: true,
        enabled: true,
        max_transfer_bytes: 1024,
        keep_versions: Some(1),
    };
    plugin
        .invoke("upsert", serde_json::to_value(&first)?)
        .await?;

    let mut nested = first.clone();
    nested.id = "nested".into();
    nested.name = "Nested destination".into();
    nested.prefix = format!("{}/0123456789abcdef0123456789abcdef/private", first.prefix);
    let conflict = plugin
        .invoke("upsert", serde_json::to_value(&nested)?)
        .await
        .expect_err("a nested plan could be deleted by parent retention");
    assert!(
        conflict
            .to_string()
            .contains("conflicts with existing plan first")
    );

    let mut separate = first.clone();
    separate.id = "separate".into();
    separate.name = "Separate destination".into();
    separate.prefix = "tenant/other".into();
    plugin
        .invoke("upsert", serde_json::to_value(&separate)?)
        .await?;

    // Reject legacy conflicting state too, so an old configuration cannot make reads silently
    // mix versions or let a later retention run delete another plan's data.
    first.id = "legacy".into();
    first.name = "Legacy nested destination".into();
    first.prefix = "tenant/backups/0123456789abcdef0123456789abcdef/private".into();
    state.put(
        "backup.s3.plans",
        &first.id,
        &serde_json::to_string(&first)?,
    )?;
    let legacy_conflict = plugin
        .invoke("versions", serde_json::json!({"id":"first"}))
        .await
        .expect_err("a legacy overlapping plan must be refused before remote access");
    assert!(
        legacy_conflict
            .to_string()
            .contains("conflicts with existing plan legacy")
    );
    Ok(())
}

fn assert_no_s3_restore_staging(root: &std::path::Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        assert!(
            !entry?
                .file_name()
                .to_string_lossy()
                .starts_with(".homekhelper-s3-staging-"),
            "refused restore left a staging directory behind"
        );
    }
    Ok(())
}
