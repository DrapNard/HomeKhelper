use super::*;
use homekhelper_plugin_api::InvocationAuthorizer;
use std::collections::BTreeSet;
use std::sync::Mutex;

struct TestApplier {
    requested: Mutex<Vec<PathBuf>>,
}

#[async_trait]
impl HostFilesystemApplier for TestApplier {
    async fn list(&self, path: PathBuf) -> Result<Vec<HostFilesystemEntry>> {
        self.requested.lock().unwrap().push(path);
        Ok(vec![HostFilesystemEntry {
            name: "home".into(),
            path: PathBuf::from("/home"),
            kind: homekhelper_privileged::HostFilesystemEntryKind::Directory,
        }])
    }

    async fn read_text(&self, path: PathBuf) -> Result<String> {
        self.requested.lock().unwrap().push(path);
        Ok("existing text".into())
    }

    async fn write_text(&self, path: PathBuf, _: String) -> Result<usize> {
        self.requested.lock().unwrap().push(path);
        Ok(1)
    }

    async fn create_archive(
        &self,
        request: homekhelper_privileged::HostFilesystemArchiveRequest,
    ) -> Result<(usize, u64)> {
        self.requested
            .lock()
            .unwrap()
            .push(request.root.join(&request.destination));
        Ok((request.entries.len(), 9))
    }
}

#[test]
fn host_paths_are_absolute_and_cannot_traverse() {
    assert_eq!(super::host_resource("/").unwrap(), "host-file:/");
    assert_eq!(
        super::host_resource("/srv/media").unwrap(),
        "host-file:/srv/media"
    );
    assert!(super::host_resource("srv/media").is_err());
    assert!(super::host_resource("/srv/../etc").is_err());
}

#[tokio::test]
async fn list_invocation_uses_the_validated_host_path_and_returns_entries() {
    let applier = Arc::new(TestApplier {
        requested: Mutex::new(Vec::new()),
    });
    let plugin = HostFilesPlugin::with_applier(applier.clone());
    let output = plugin
        .invoke("list", serde_json::json!({"path":"/srv"}))
        .await
        .unwrap();
    assert_eq!(
        applier.requested.lock().unwrap().as_slice(),
        [PathBuf::from("/srv")]
    );
    assert_eq!(output["entries"][0]["name"], "home");
    assert!(
        plugin
            .invoke("list", serde_json::json!({"path":"/srv/../etc"}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn text_read_uses_the_validated_resource_and_returns_content() {
    let applier = Arc::new(TestApplier {
        requested: Mutex::new(Vec::new()),
    });
    let plugin = HostFilesPlugin::with_applier(applier.clone());
    assert_eq!(
        plugin
            .operation_resource("read_text", &serde_json::json!({"path":"/etc/hosts"}))
            .unwrap(),
        "host-file:/etc/hosts"
    );
    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "read_text")
        .unwrap();
    assert_eq!(operation.capability, "filesystem.host.read");

    let output = plugin
        .invoke("read_text", serde_json::json!({"path":"/etc/hosts"}))
        .await
        .unwrap();
    assert_eq!(output["content"], "existing text");
    assert_eq!(output["bytes"], "existing text".len());
    assert_eq!(
        applier.requested.lock().unwrap().as_slice(),
        [PathBuf::from("/etc/hosts")]
    );
    assert!(
        plugin
            .invoke("read_text", serde_json::json!({"path":"/etc/../shadow"}))
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke("read_text", serde_json::json!({"path":"/etc/hosts"}))
            .await
            .is_ok()
    );
}

struct AclListingApplier;

#[async_trait]
impl HostFilesystemApplier for AclListingApplier {
    async fn list(&self, path: PathBuf) -> Result<Vec<HostFilesystemEntry>> {
        assert_eq!(path, Path::new("/srv"));
        Ok(vec![
            HostFilesystemEntry {
                name: "public.txt".into(),
                path: PathBuf::from("/srv/public.txt"),
                kind: homekhelper_privileged::HostFilesystemEntryKind::File,
            },
            HostFilesystemEntry {
                name: "private".into(),
                path: PathBuf::from("/srv/private"),
                kind: homekhelper_privileged::HostFilesystemEntryKind::Directory,
            },
        ])
    }

    async fn write_text(&self, _: PathBuf, _: String) -> Result<usize> {
        unreachable!("this test only lists a directory")
    }

    async fn create_archive(
        &self,
        _: homekhelper_privileged::HostFilesystemArchiveRequest,
    ) -> Result<(usize, u64)> {
        unreachable!("this test only lists a directory")
    }
}

struct PathAuthorizer {
    allowed: BTreeSet<String>,
    checked: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl InvocationAuthorizer for PathAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        self.checked
            .lock()
            .unwrap()
            .push((resource.to_owned(), action.to_owned()));
        Ok(self.allowed.contains(resource))
    }
}

#[tokio::test]
async fn list_filters_children_using_the_central_acl() {
    let plugin = HostFilesPlugin::with_applier(Arc::new(AclListingApplier));
    let authorizer = Arc::new(PathAuthorizer {
        allowed: BTreeSet::from(["host-file:/srv/public.txt".to_owned()]),
        checked: Mutex::new(Vec::new()),
    });
    let context = InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        authorizer.clone(),
    );

    let output = plugin
        .invoke_with_context("list", serde_json::json!({"path":"/srv"}), context)
        .await
        .unwrap();

    assert_eq!(output["entries"].as_array().unwrap().len(), 1);
    assert_eq!(output["entries"][0]["name"], "public.txt");
    assert_eq!(
        *authorizer.checked.lock().unwrap(),
        vec![
            (
                "host-file:/srv/public.txt".into(),
                "filesystem.host.read".into()
            ),
            (
                "host-file:/srv/private".into(),
                "filesystem.host.read".into()
            ),
        ]
    );
}

#[tokio::test]
async fn text_write_uses_the_validated_host_path() {
    let applier = Arc::new(TestApplier {
        requested: Mutex::new(Vec::new()),
    });
    let plugin = HostFilesPlugin::with_applier(applier.clone());
    let output = plugin
        .invoke(
            "write_text",
            serde_json::json!({"path":"/tmp/note.txt", "content":"hello"}),
        )
        .await
        .unwrap();
    assert_eq!(
        applier.requested.lock().unwrap().as_slice(),
        [PathBuf::from("/tmp/note.txt")]
    );
    assert_eq!(output["bytes"], 1);
    assert!(
        plugin
            .invoke(
                "write_text",
                serde_json::json!({"path":"/tmp/../etc/passwd", "content":"no"}),
            )
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke("write_text", serde_json::json!({"path":"/tmp/note.txt"}))
            .await
            .is_err()
    );
}

struct ArchiveApplier;

#[async_trait]
impl HostFilesystemApplier for ArchiveApplier {
    async fn list(&self, path: PathBuf) -> Result<Vec<HostFilesystemEntry>> {
        let entries = if path == Path::new("/srv") {
            vec![HostFilesystemEntry {
                name: "docs".into(),
                path: PathBuf::from("/srv/docs"),
                kind: homekhelper_privileged::HostFilesystemEntryKind::Directory,
            }]
        } else if path == Path::new("/srv/docs") {
            vec![HostFilesystemEntry {
                name: "note.txt".into(),
                path: PathBuf::from("/srv/docs/note.txt"),
                kind: homekhelper_privileged::HostFilesystemEntryKind::File,
            }]
        } else {
            Vec::new()
        };
        Ok(entries)
    }

    async fn write_text(&self, _: PathBuf, _: String) -> Result<usize> {
        unreachable!("archive authorization does not write text")
    }

    async fn create_archive(
        &self,
        _: homekhelper_privileged::HostFilesystemArchiveRequest,
    ) -> Result<(usize, u64)> {
        Ok((2, 12))
    }
}

#[tokio::test]
async fn archive_checks_read_acl_for_root_directory_and_each_nested_file() {
    let plugin = HostFilesPlugin::with_applier(Arc::new(ArchiveApplier));
    let requirements = plugin
        .authorization_requirements(
            "create_archive",
            &serde_json::json!({
                "root":"/srv",
                "entries":["docs"],
                "destination":"docs.zip"
            }),
        )
        .await
        .unwrap();
    let resources = requirements
        .iter()
        .map(|requirement| requirement.resource.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        resources,
        BTreeSet::from([
            "host-file:/srv",
            "host-file:/srv/docs",
            "host-file:/srv/docs/note.txt",
        ])
    );
    assert!(
        requirements
            .iter()
            .all(|requirement| requirement.action == "filesystem.host.read")
    );
    assert_eq!(
        plugin
            .operation_resource(
                "create_archive",
                &serde_json::json!({"root":"/srv","entries":["docs"],"destination":"docs.zip"})
            )
            .unwrap(),
        "host-file:/srv/docs.zip"
    );
}

#[tokio::test]
async fn archive_request_rejects_traversal_and_reports_creation() {
    let plugin = HostFilesPlugin::with_applier(Arc::new(ArchiveApplier));
    assert!(
        plugin
            .operation_resource(
                "create_archive",
                &serde_json::json!({"root":"/srv","entries":["../secret"],"destination":"out.zip"})
            )
            .is_err()
    );
    assert!(
        plugin
            .invoke(
                "create_archive",
                serde_json::json!({"root":"/srv","entries":["docs"],"destination":"../out.zip"})
            )
            .await
            .is_err()
    );
    let response = plugin
        .invoke(
            "create_archive",
            serde_json::json!({"root":"/srv","entries":["docs"],"destination":"out.zip"}),
        )
        .await
        .unwrap();
    assert_eq!(response["entries"], 2);
    assert_eq!(response["bytes"], 12);
}
