use super::*;

fn plan() -> S3BackupPlan {
    S3BackupPlan {
        id: "offsite".into(),
        name: "Offsite".into(),
        endpoint: "https://s3.example.test".into(),
        region: "us-east-1".into(),
        bucket: "home-backups".into(),
        prefix: "nas/backups".into(),
        access_key_secret_key: "access-key".into(),
        secret_key_secret_key: "secret-key".into(),
        allow_insecure_loopback: false,
        enabled: true,
        max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
        keep_versions: None,
    }
}

fn temporary_root(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-s3-{label}-{}",
        Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&root).unwrap();
    root
}

fn staging_receipt(plan_id: &str) -> S3RestoreStagingReceipt {
    S3RestoreStagingReceipt {
        schema_version: 1,
        staging_id: Uuid::new_v4().simple().to_string(),
        plan_id: plan_id.into(),
        version: "0123456789abcdef0123456789abcdef".into(),
        destination: "files/restored-copy".into(),
    }
}

#[test]
fn interrupted_restore_is_visible_and_requires_explicit_discard_confirmation() {
    let root = temporary_root("restore-recovery");
    let data = root.join("data");
    let files = root.join("files");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&files).unwrap();
    let receipt = staging_receipt("offsite");
    let staging = begin_restore_staging(&files, &receipt).unwrap();
    fs::write(staging.join("partial.bin"), b"incomplete restore").unwrap();

    let inventory = list_restore_staging(&data, Some(&files), "offsite").unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].staging_id, receipt.staging_id);
    assert_eq!(inventory[0].state, "staged");

    let confirmation = format!("DISCARD S3 RESTORE STAGING {}", receipt.staging_id);
    assert!(
        discard_restore_staging(
            &data,
            Some(&files),
            "offsite",
            &receipt.staging_id,
            "wrong confirmation"
        )
        .is_err()
    );
    assert!(staging.join("partial.bin").is_file());

    assert!(
        discard_restore_staging(
            &data,
            Some(&files),
            "offsite",
            &receipt.staging_id,
            &confirmation
        )
        .unwrap()
    );
    assert!(!staging.exists());
    assert!(
        list_restore_staging(&data, Some(&files), "offsite")
            .unwrap()
            .is_empty()
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn restore_recovery_refuses_a_symlinked_staging_directory() {
    use std::os::unix::fs::symlink;

    let root = temporary_root("restore-recovery-symlink");
    let outside = root.join("outside");
    let managed = root.join("managed");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&managed).unwrap();
    fs::write(outside.join("keep.txt"), b"preserve").unwrap();
    let receipt = staging_receipt("offsite");
    let unmarked = staging_directory(&managed, &receipt.staging_id).unwrap();
    fs::create_dir(&unmarked).unwrap();
    fs::write(unmarked.join("user.txt"), b"not ours").unwrap();
    assert!(
        discard_restore_staging(
            &managed,
            None,
            "offsite",
            &receipt.staging_id,
            &format!("DISCARD S3 RESTORE STAGING {}", receipt.staging_id)
        )
        .is_err()
    );
    assert!(unmarked.join("user.txt").is_file());
    fs::remove_dir_all(&unmarked).unwrap();
    write_staging_receipt(&managed, &receipt).unwrap();
    symlink(
        &outside,
        staging_directory(&managed, &receipt.staging_id).unwrap(),
    )
    .unwrap();

    assert!(discard_restore_staging_at(&managed, &receipt).is_err());
    assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"preserve");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn missing_restore_staging_keeps_a_receipt_until_operator_acknowledges_it() {
    let root = temporary_root("restore-recovery-missing");
    let receipt = staging_receipt("offsite");
    write_staging_receipt(&root, &receipt).unwrap();
    let inventory = list_restore_staging(&root, None, "offsite").unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].state, "missing");
    assert!(discard_restore_staging_at(&root, &receipt).unwrap());
    assert!(
        list_restore_staging(&root, None, "offsite")
            .unwrap()
            .is_empty()
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn configured_private_ca_must_be_a_small_valid_pem_certificate() {
    let path = std::env::temp_dir().join(format!("homekhelper-s3-ca-{}.pem", Uuid::new_v4()));
    fs::write(&path, b"not a certificate").unwrap();
    let result = BackupS3Plugin::with_secret_store_and_ca(
        "data",
        Arc::new(homekhelper_secrets::UnavailableSecretStore),
        Some(&path),
    );
    let _ = fs::remove_file(&path);
    assert!(result.is_err());
}

#[test]
fn validates_https_endpoint_and_rejects_insecure_remote_urls() {
    validate_plan(&plan()).unwrap();
    let mut invalid = plan();
    invalid.endpoint = "http://s3.example.test".into();
    invalid.allow_insecure_loopback = true;
    assert!(validate_plan(&invalid).is_err());
    invalid.endpoint = "http://127.0.0.1:9000".into();
    assert!(validate_plan(&invalid).is_ok());
    invalid.allow_insecure_loopback = false;
    assert!(validate_plan(&invalid).is_err());
}

#[test]
fn restore_acl_resources_cover_destination_ancestor_directories_and_manifest_files() {
    let files = vec![
        ManifestFile {
            path: "photos/2026/a.jpg".into(),
            size: 12,
            sha256: "a".repeat(64),
        },
        ManifestFile {
            path: "photos/2026/b.jpg".into(),
            size: 16,
            sha256: "b".repeat(64),
        },
    ];

    assert_eq!(
        restore_authorization_resources("files/restored", &files).unwrap(),
        vec![
            "file:/restored".to_owned(),
            "file:/restored/photos".to_owned(),
            "file:/restored/photos/2026".to_owned(),
            "file:/restored/photos/2026/a.jpg".to_owned(),
            "file:/restored/photos/2026/b.jpg".to_owned(),
        ]
    );
    assert_eq!(
        restore_authorization_resources("managed-copy", &[]).unwrap(),
        vec!["file:/managed-copy".to_owned()]
    );
    assert!(restore_authorization_resources("files/../escape", &files).is_err());
    let invalid_file = ManifestFile {
        path: "../escape.txt".into(),
        size: 1,
        sha256: "c".repeat(64),
    };
    assert!(restore_authorization_resources("restored", &[invalid_file]).is_err());
}

#[tokio::test]
async fn restore_revalidation_ignores_cached_preflight_allow_after_revocation() {
    struct DenyAuthorizer;

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for DenyAuthorizer {
        async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
            Ok(false)
        }
    }

    let resources = vec![
        "file:/restored".to_owned(),
        "file:/restored/a.txt".to_owned(),
    ];
    let context = InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        Arc::new(DenyAuthorizer),
    )
    .with_authorized_decisions(resources.iter().map(|resource| {
        homekhelper_plugin_api::InvocationAuthorizationDecision {
            resource: resource.clone(),
            action: "file.write".into(),
            allowed: true,
        }
    }))
    .unwrap();

    assert!(context.can(&resources[0], "file.write").await.unwrap());
    assert!(
        revalidate_restore_resources(&context, &resources)
            .await
            .is_err()
    );
}

#[test]
fn retention_is_disabled_by_default_and_rejects_unsafe_counts() {
    validate_plan(&plan()).unwrap();
    let mut invalid = plan();
    invalid.keep_versions = Some(0);
    assert!(validate_plan(&invalid).is_err());
    invalid.keep_versions = Some(10_001);
    assert!(validate_plan(&invalid).is_err());
    invalid.keep_versions = Some(1);
    validate_plan(&invalid).unwrap();
}

#[test]
fn existing_s3_plan_without_retention_remains_valid() {
    let mut value = serde_json::to_value(plan()).unwrap();
    value.as_object_mut().unwrap().remove("keep_versions");
    let decoded: S3BackupPlan = serde_json::from_value(value).unwrap();
    assert_eq!(decoded.keep_versions, None);
    validate_plan(&decoded).unwrap();
}

#[test]
fn retention_only_accepts_objects_inside_a_versioned_prefix() {
    let endpoint = endpoint_from_plan(&plan()).unwrap();
    let version = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        retention_object_path(&endpoint, &format!("nas/backups/{version}/{MANIFEST_NAME}"))
            .unwrap(),
        Some((version.to_owned(), MANIFEST_NAME))
    );
    assert!(
        retention_object_path(&endpoint, "nas/backups/unrelated/file")
            .unwrap()
            .is_none()
    );
    assert!(
        retention_object_path(&endpoint, &format!("nas/backups/{version}/../outside")).is_err()
    );
}

#[test]
fn s3_version_scopes_reject_exact_and_nested_version_prefixes() {
    let version = "0123456789abcdef0123456789abcdef";
    assert!(s3_version_scopes_overlap("nas/backups", "nas/backups"));
    assert!(s3_version_scopes_overlap(
        "nas/backups",
        &format!("nas/backups/{version}")
    ));
    assert!(s3_version_scopes_overlap(
        "nas/backups",
        &format!("nas/backups/{version}/nested")
    ));
    assert!(s3_version_scopes_overlap("", version));
    assert!(s3_version_scopes_overlap("", &format!("{version}/nested")));
    assert!(!s3_version_scopes_overlap(
        "nas/backups",
        "nas/backups-other"
    ));
    assert!(!s3_version_scopes_overlap(
        "nas/backups",
        "nas/backups/not-a-version"
    ));
    assert!(!s3_version_scopes_overlap("tenant-a", "tenant-b"));
}

#[test]
fn rejects_endpoint_userinfo_path_and_query() {
    for endpoint in [
        "https://user:password@s3.example.test",
        "https://s3.example.test/base",
        "https://s3.example.test?x=1",
        "https://s3.example.test/#fragment",
    ] {
        let mut candidate = plan();
        candidate.endpoint = endpoint.into();
        assert!(validate_plan(&candidate).is_err(), "accepted {endpoint}");
    }
}

#[test]
fn object_keys_are_path_safe_and_percent_encoded_once() {
    assert!(validate_object_key("folder/music file.mid").is_ok());
    assert!(validate_object_key("../outside").is_err());
    assert!(validate_object_key("folder//file").is_err());
    assert_eq!(
        canonical_uri("bucket-name", "a b/c%é"),
        "/bucket-name/a%20b/c%25%C3%A9"
    );
}

#[test]
fn sigv4_signature_is_stable_for_a_fixed_request_and_changes_with_secret() {
    let method = Method::GET;
    let hash = hex::encode(Sha256::digest(b""));
    let signature = sign_request(
        &method,
        "/bucket/object",
        "a=1&z=2",
        "s3.example.test",
        "20261027T120000Z",
        "20261027",
        "us-east-1",
        "ACCESS",
        b"secret",
        &hash,
    )
    .unwrap();
    assert!(
        signature
            .starts_with("AWS4-HMAC-SHA256 Credential=ACCESS/20261027/us-east-1/s3/aws4_request")
    );
    assert!(signature.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
    let signature_value = signature.rsplit_once("Signature=").unwrap().1;
    assert_eq!(
        signature_value,
        "0cd84146f135ad853ba167a127c956a976170631fbb69906304e73f670376fef"
    );
    let changed = sign_request(
        &method,
        "/bucket/object",
        "a=1&z=2",
        "s3.example.test",
        "20261027T120000Z",
        "20261027",
        "us-east-1",
        "ACCESS",
        b"other",
        &hash,
    )
    .unwrap();
    assert_ne!(signature, changed);
}

#[tokio::test]
async fn signed_request_uses_only_the_loopback_service_and_does_not_send_secret_key() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 2048];
        loop {
            let count = socket.read(&mut buffer).await.unwrap();
            if count == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..count]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        String::from_utf8(request).unwrap()
    });
    let endpoint = S3Endpoint {
        origin: format!("http://{address}"),
        host: address.to_string(),
        region: "us-east-1".into(),
        bucket: "test-bucket".into(),
        prefix: String::new(),
    };
    let credentials = Credentials {
        access_key: Zeroizing::new("ACCESSID".into()),
        secret_key: Zeroizing::new(b"secret-sentinel".to_vec()),
    };
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .build()
        .unwrap();
    let response = s3_request(
        &client,
        &endpoint,
        &credentials,
        Method::GET,
        "backups/object name.txt",
        &[],
        Vec::new(),
        &[StatusCode::OK],
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let request = server.await.unwrap();
    assert!(request.starts_with("GET /test-bucket/backups/object%20name.txt HTTP/1.1\r\n"));
    assert!(
        request
            .to_ascii_lowercase()
            .contains("authorization: aws4-hmac-sha256")
    );
    assert!(request.contains("Credential=ACCESSID/"));
    assert!(!request.contains("secret-sentinel"));
}

#[test]
fn xml_parsers_require_multipart_id_and_extract_listing_pagination() {
    assert_eq!(parse_upload_id(b"<InitiateMultipartUploadResult><UploadId>opaque&amp;id</UploadId></InitiateMultipartUploadResult>").unwrap(), "opaque&id");
    let (objects, truncated, token) = parse_list_objects(b"<ListBucketResult><Contents><Key>prefix/abc/manifest.json</Key><LastModified>2026-10-27T12:00:00.000Z</LastModified></Contents><IsTruncated>true</IsTruncated><NextContinuationToken>next</NextContinuationToken></ListBucketResult>").unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].key, "prefix/abc/manifest.json");
    assert!(objects[0].last_modified_unix_nanos.is_some());
    assert!(truncated);
    assert_eq!(token.as_deref(), Some("next"));
    assert!(validate_multipart_completion(b"<CompleteMultipartUploadResult/>").is_ok());
    assert!(validate_multipart_completion(b"<Error><Code>InvalidPart</Code></Error>").is_err());
}

#[test]
fn backup_versions_are_ordered_by_service_creation_time_not_random_id() {
    let ordered = order_versions_by_modification(vec![
        ("older-random-id".into(), Some(100)),
        ("newer-random-id".into(), Some(200)),
        ("missing-time".into(), None),
        ("tie-b".into(), Some(200)),
    ]);
    assert_eq!(
        ordered.into_iter().map(|(id, _)| id).collect::<Vec<_>>(),
        [
            "tie-b",
            "newer-random-id",
            "older-random-id",
            "missing-time"
        ]
    );
}

#[test]
fn manifest_rejects_duplicates_and_traversal() {
    let invalid = Manifest {
        schema_version: 1,
        files: vec![ManifestFile {
            path: "../secret".into(),
            size: 0,
            sha256: "0".repeat(64),
        }],
    };
    assert!(validate_manifest(&invalid).is_err());
    let duplicate = Manifest {
        schema_version: 1,
        files: vec![
            ManifestFile {
                path: "a.txt".into(),
                size: 1,
                sha256: "0".repeat(64),
            },
            ManifestFile {
                path: "a.txt".into(),
                size: 1,
                sha256: "0".repeat(64),
            },
        ],
    };
    assert!(validate_manifest(&duplicate).is_err());
}

#[test]
fn source_inspection_rejects_symlinks_and_limits_file_and_byte_counts() {
    let root = std::env::temp_dir().join(format!("homekhelper-s3-test-{}", Uuid::new_v4()));
    fs::create_dir_all(root.join("source/nested")).unwrap();
    fs::write(root.join("source/nested/file.txt"), b"payload").unwrap();
    let inspected = inspect_source(&root, "source", 10).unwrap();
    assert_eq!(inspected.len(), 1);
    assert_eq!(inspected[0].relative, "nested/file.txt");
    assert!(inspect_source(&root, "source", 2).is_err());
    fs::write(root.join("source").join(MANIFEST_NAME), b"reserved").unwrap();
    assert!(inspect_source(&root, "source", 32).is_err());
    fs::remove_file(root.join("source").join(MANIFEST_NAME)).unwrap();
    let staging = root.join("source").join(format!(
        "{RESTORE_STAGING_PREFIX}{}",
        Uuid::new_v4().simple()
    ));
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("partial.bin"), b"must not be uploaded").unwrap();
    assert!(inspect_source(&root, "source", 32).is_err());
    fs::remove_dir_all(staging).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            root.join("source/nested/file.txt"),
            root.join("source/escape"),
        )
        .unwrap();
        assert!(inspect_source(&root, "source", 10).is_err());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn source_and_restore_can_select_the_files_root() {
    let root = std::env::temp_dir().join(format!("homekhelper-s3-roots-{}", Uuid::new_v4()));
    let data_root = root.join("data");
    let files_root = root.join("files");
    fs::create_dir_all(data_root.join("legacy")).unwrap();
    fs::create_dir_all(files_root.join("documents/nested")).unwrap();
    fs::write(files_root.join("documents/nested/file.txt"), b"payload").unwrap();

    let legacy = inspect_source_with_files(&data_root, Some(&files_root), "legacy", 16).unwrap();
    let selected =
        inspect_source_with_files(&data_root, Some(&files_root), "files/documents", 16).unwrap();
    assert!(legacy.is_empty());
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].relative, "nested/file.txt");
    let (restore_root, restore_name) =
        resolve_restore_destination(&data_root, Some(&files_root), "files/restored").unwrap();
    assert_eq!(restore_root, files_root.canonicalize().unwrap());
    assert_eq!(restore_name, "restored");
    assert!(resolve_restore_destination(&data_root, None, "files/restored").is_err());
    assert!(resolve_restore_destination(&data_root, Some(&files_root), "files/").is_err());
    assert!(inspect_source_with_files(&data_root, Some(&files_root), "files/../data", 16).is_err());
    assert!(inspect_source_with_files(&data_root, Some(&files_root), "files/", 16).is_err());
    assert!(inspect_source_with_files(&data_root, Some(&files_root), "files/.", 16).is_err());

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restore_destination_is_one_safe_new_directory_name() {
    assert!(validate_restore_name("restored-2026-10-27").is_ok());
    for invalid in ["", ".", "..", "nested/restore", "..\\escape", "bad\nname"] {
        assert!(
            validate_restore_name(invalid).is_err(),
            "accepted {invalid:?}"
        );
    }
}

#[test]
fn restore_publish_is_atomic_no_replace() {
    let root = std::env::temp_dir().join(format!("homekhelper-s3-publish-{}", Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    let staging = root.join("staging");
    let target = root.join("target");
    create_private_directory(&staging).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(staging.join("verified.txt"), b"verified").unwrap();
    assert!(publish_no_replace(&staging, &target).is_err());
    assert!(target.is_dir());
    assert!(staging.join("verified.txt").is_file());
    fs::remove_dir(&target).unwrap();
    publish_no_replace(&staging, &target).unwrap();
    assert_eq!(fs::read(target.join("verified.txt")).unwrap(), b"verified");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(target).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restore_syncs_payload_before_publication_and_leaves_target_absent_on_sync_failure() {
    let root = std::env::temp_dir().join(format!("homekhelper-s3-sync-{}", Uuid::new_v4()));
    let staging = root.join("staging");
    let target = root.join("target");
    fs::create_dir_all(staging.join("nested")).unwrap();
    fs::write(staging.join("nested/file.txt"), b"payload").unwrap();
    let mut synchronized = Vec::new();

    let result = sync_and_publish_restore_with(&staging, &target, &root, &mut |path| {
        synchronized.push(path.to_path_buf());
        if path.ends_with("file.txt") {
            bail!("injected payload sync failure")
        }
        Ok(())
    });

    assert!(result.is_err());
    assert_eq!(synchronized, [staging.join("nested/file.txt")]);
    assert!(!target.exists());
    assert!(staging.join("nested/file.txt").is_file());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restore_parent_sync_failure_reports_published_destination_without_deleting_it() {
    let root = std::env::temp_dir().join(format!("homekhelper-s3-parent-sync-{}", Uuid::new_v4()));
    let staging = root.join("staging");
    let target = root.join("target");
    fs::create_dir(&root).unwrap();
    create_private_directory(&staging).unwrap();
    fs::write(staging.join("verified.txt"), b"verified").unwrap();

    let result = sync_and_publish_restore_with(&staging, &target, &root, &mut |path| {
        if path == root {
            bail!("injected parent sync failure")
        }
        File::open(path)?.sync_all()?;
        Ok(())
    });

    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("was published"));
    assert!(target.join("verified.txt").is_file());
    assert!(!staging.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn plan_metadata_contains_secret_references_not_secret_values() {
    let plugin = BackupS3Plugin::default();
    let mut candidate = plan();
    candidate.access_key_secret_key = "test-access".into();
    let value = serde_json::to_value(&candidate).unwrap();
    assert_eq!(value["access_key_secret_key"], "test-access");
    assert!(value.get("secret_access_key").is_none());
    assert!(plugin.client.is_none());
}
