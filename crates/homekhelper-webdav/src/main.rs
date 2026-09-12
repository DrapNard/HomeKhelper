use anyhow::{Context, Result, bail};
use axum::{
    Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use clap::Parser;
use homekhelper_core::Core;
use homekhelper_state::StateStore;
use homekhelper_webdav::{
    WebdavAuthorizer, WebdavConfiguration, WebdavCredentials, WebdavOperation, WebdavShare,
    resolve_share_path, source_is_allowed,
};
use std::{
    net::SocketAddr,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_DIRECTORY_ENTRIES: usize = 1_000;

#[derive(Parser)]
#[command(
    name = "homekhelper-webdav",
    about = "HomeKhelper optional WebDAV sidecar"
)]
struct Cli {
    /// Typed WebDAV share definitions rendered by the privileged helper.
    #[arg(long, default_value = "/etc/homekhelper/webdav.json")]
    config: PathBuf,
    /// HomeKhelper's managed share root; every configured share is revalidated beneath it.
    #[arg(long, default_value = "/srv/homekhelper/shares")]
    managed_share_root: PathBuf,
    /// The same state database used by homekhelperd. It is used only for central auth and ACL.
    #[arg(long, default_value = "/var/lib/homekhelper/homekhelper.db")]
    state_path: PathBuf,
    /// Loopback is the safe default. A reverse proxy may expose this service after its own TLS
    /// and network policy have been configured explicitly.
    #[arg(long, default_value = "127.0.0.1:9844")]
    listen: SocketAddr,
}

#[derive(Clone)]
struct ServerState {
    configuration: WebdavConfiguration,
    authorizer: WebdavAuthorizer,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let configuration = WebdavConfiguration::load(&cli.config, &cli.managed_share_root)?;
    let core = Arc::new(Core::new(StateStore::open(cli.state_path)?));
    let state = ServerState {
        configuration,
        authorizer: WebdavAuthorizer::new(core),
    };
    let app = Router::new()
        .route("/dav/{share_id}", any(dav_share_root_request))
        .route("/dav/{share_id}/", any(dav_share_root_request))
        .route("/dav/{share_id}/{*path}", any(dav_request))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(cli.listen).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

async fn dav_share_root_request(
    State(state): State<ServerState>,
    Path(share_id): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    dav_request(
        State(state),
        Path((share_id, String::new())),
        ConnectInfo(peer),
        method,
        headers,
        body,
    )
    .await
}

async fn dav_request(
    State(state): State<ServerState>,
    Path((share_id, path)): Path<(String, String)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(share) = state.configuration.share(&share_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !source_is_allowed(share, peer.ip()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let operation = match method.as_str() {
        "OPTIONS" | "GET" | "HEAD" | "PROPFIND" => WebdavOperation::Read,
        "PUT" | "DELETE" | "MKCOL" => WebdavOperation::Write,
        _ => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
    };
    if let Err(error) = state
        .authorizer
        .authorize(credentials(&headers), share, operation)
        .await
    {
        let _ = error;
        return StatusCode::FORBIDDEN.into_response();
    }
    // Axum includes a leading slash in a wildcard capture.  That slash is a
    // routing artifact, not a filesystem path component.  Remove exactly one
    // such prefix before the confined resolver runs; a second slash remains
    // absolute and is rejected there.
    let relative_path = path.strip_prefix('/').unwrap_or(&path);
    let target = match resolve_share_path(share, FsPath::new(relative_path)) {
        Ok(target) => target,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    match method.as_str() {
        "OPTIONS" => (
            StatusCode::NO_CONTENT,
            [(
                header::ALLOW,
                "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, PROPFIND",
            )],
        )
            .into_response(),
        "GET" | "HEAD" => read_file(target, method == Method::HEAD).await,
        "PUT" => write_file(target, body).await,
        "DELETE" => delete_path(target).await,
        "MKCOL" => create_collection(target).await,
        "PROPFIND" => propfind(share, target, relative_path).await,
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

fn credentials(headers: &HeaderMap) -> WebdavCredentials<'_> {
    if let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
    {
        return WebdavCredentials::Bearer(token);
    }
    let session_token = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .split(';')
                .map(str::trim)
                .find_map(|part| part.strip_prefix("homekhelper_session="))
        })
        .unwrap_or_default();
    WebdavCredentials::Browser {
        session_token,
        csrf_token: headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok()),
    }
}

async fn read_file(path: PathBuf, head_only: bool) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let metadata = std::fs::metadata(&path)?;
        if !metadata.is_file() {
            bail!("WebDAV target is not a regular file")
        }
        if metadata.len() > MAX_BODY_BYTES as u64 {
            bail!("WebDAV file exceeds the current response limit")
        }
        Ok(std::fs::read(path)?)
    })
    .await;
    match result {
        Ok(Ok(content)) if head_only => (
            StatusCode::OK,
            [(header::CONTENT_LENGTH, content.len().to_string())],
        )
            .into_response(),
        Ok(Ok(content)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            content,
        )
            .into_response(),
        Ok(Err(_)) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn write_file(path: PathBuf, body: Bytes) -> Response {
    let existed = path.exists();
    let result = tokio::task::spawn_blocking(move || -> Result<()> {
        if path.exists() && std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
            bail!("WebDAV write target must not be a symbolic link")
        }
        let parent = path.parent().context("WebDAV write target has no parent")?;
        let temporary = parent.join(format!(".homekhelper-webdav-{}.tmp", Uuid::new_v4()));
        let write = (|| -> Result<()> {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            file.write_all(&body)?;
            file.sync_all()?;
            std::fs::rename(&temporary, &path)?;
            Ok(())
        })();
        if write.is_err() {
            let _ = std::fs::remove_file(temporary);
        }
        write
    })
    .await;
    match result {
        Ok(Ok(())) if existed => StatusCode::NO_CONTENT.into_response(),
        Ok(Ok(())) => StatusCode::CREATED.into_response(),
        Ok(Err(_)) => StatusCode::BAD_REQUEST.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn delete_path(path: PathBuf) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<()> {
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            bail!("WebDAV delete target must not be a symbolic link")
        }
        if metadata.is_dir() {
            std::fs::remove_dir(path)?;
        } else if metadata.is_file() {
            std::fs::remove_file(path)?;
        } else {
            bail!("WebDAV target is not removable")
        }
        Ok(())
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(_)) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn create_collection(path: PathBuf) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<()> {
        std::fs::create_dir(path)?;
        Ok(())
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::CREATED.into_response(),
        Ok(Err(_)) => StatusCode::CONFLICT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn propfind(share: &WebdavShare, path: PathBuf, requested_path: &str) -> Response {
    let share_id = share.id.clone();
    let requested_path = requested_path.to_owned();
    let result = tokio::task::spawn_blocking(move || -> Result<String> {
        let metadata = std::fs::metadata(&path)?;
        let mut entries = vec![format!(
            "<d:response><d:href>/dav/{}/{}</d:href><d:propstat><d:prop><d:displayname>{}</d:displayname><d:resourcetype>{}</d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
            xml_escape(&share_id),
            xml_escape(&requested_path),
            xml_escape(path.file_name().and_then(|name| name.to_str()).unwrap_or(&share_id)),
            if metadata.is_dir() { "<d:collection/>" } else { "" },
        )];
        if metadata.is_dir() {
            for entry in std::fs::read_dir(path)?.take(MAX_DIRECTORY_ENTRIES) {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                entries.push(format!(
                    "<d:response><d:href>/dav/{}/{}/{}</d:href><d:propstat><d:prop><d:displayname>{}</d:displayname></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                    xml_escape(&share_id),
                    xml_escape(&requested_path),
                    xml_escape(&name),
                    xml_escape(&name),
                ));
            }
        }
        Ok(format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:multistatus xmlns:d=\"DAV:\">{}</d:multistatus>",
            entries.join("")
        ))
    })
    .await;
    match result {
        Ok(Ok(xml)) => (
            StatusCode::MULTI_STATUS,
            [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
            xml,
        )
            .into_response(),
        Ok(Err(_)) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn temporary_directory(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("homekhelper-webdav-http-{label}-{nonce}"));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn state(root: PathBuf) -> (ServerState, homekhelper_auth::Session) {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        (
            ServerState {
                configuration: WebdavConfiguration {
                    shares: vec![WebdavShare {
                        id: "family".into(),
                        name: "Family".into(),
                        root,
                        read_only: false,
                        allowed_clients: vec![],
                    }],
                },
                authorizer: WebdavAuthorizer::new(core),
            },
            session,
        )
    }

    fn browser_headers(session: &homekhelper_auth::Session, csrf: bool) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        if csrf {
            headers.insert(
                "x-csrf-token",
                HeaderValue::from_str(&session.csrf_token).unwrap(),
            );
        }
        headers
    }

    #[tokio::test]
    async fn http_write_requires_csrf_and_stays_in_the_share_root() {
        let root = temporary_directory("write");
        let (state, session) = state(root.clone());
        let denied = dav_request(
            State(state.clone()),
            Path(("family".into(), "denied.txt".into())),
            ConnectInfo("127.0.0.1:40000".parse().unwrap()),
            Method::PUT,
            browser_headers(&session, false),
            Bytes::from_static(b"no"),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert!(!root.join("denied.txt").exists());

        let created = dav_request(
            State(state.clone()),
            // Axum gives wildcard route captures their routing slash.
            Path(("family".into(), "/allowed.txt".into())),
            ConnectInfo("127.0.0.1:40000".parse().unwrap()),
            Method::PUT,
            browser_headers(&session, true),
            Bytes::from_static(b"HomeKhelper WebDAV"),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        assert_eq!(
            fs::read(root.join("allowed.txt")).unwrap(),
            b"HomeKhelper WebDAV"
        );

        let read = dav_request(
            State(state.clone()),
            Path(("family".into(), "allowed.txt".into())),
            ConnectInfo("127.0.0.1:40000".parse().unwrap()),
            Method::GET,
            browser_headers(&session, false),
            Bytes::new(),
        )
        .await;
        assert_eq!(read.status(), StatusCode::OK);

        let listed = dav_request(
            State(state),
            Path(("family".into(), "/".into())),
            ConnectInfo("127.0.0.1:40000".parse().unwrap()),
            Method::from_bytes(b"PROPFIND").unwrap(),
            browser_headers(&session, false),
            Bytes::new(),
        )
        .await;
        assert_eq!(listed.status(), StatusCode::MULTI_STATUS);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn http_request_rejects_a_peer_outside_the_share_allowlist() {
        let root = temporary_directory("network-allowlist");
        let (mut state, session) = state(root.clone());
        state.configuration.shares[0].allowed_clients = vec!["192.0.2.0/24".into()];
        let response = dav_request(
            State(state),
            Path(("family".into(), String::new())),
            ConnectInfo("127.0.0.1:40000".parse().unwrap()),
            Method::GET,
            browser_headers(&session, false),
            Bytes::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        fs::remove_dir_all(root).unwrap();
    }
}
