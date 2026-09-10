use anyhow::{Context, Result, bail};
use homekhelper_auth::Subject;
use homekhelper_core::{Core, PolicyRequest};
use homekhelper_privileged::{ShareDefinition, ShareProvider};
use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

/// WebDAV is a separate optional service, but it consumes only the typed configuration rendered
/// by `shares.core`. The helper writes a JSON array of `ShareDefinition` values rather than a
/// sidecar-specific policy file, so this loader revalidates every value before exposing a path.
#[derive(Clone, Debug)]
pub struct WebdavConfiguration {
    pub shares: Vec<WebdavShare>,
}

#[derive(Clone, Debug)]
pub struct WebdavShare {
    pub id: String,
    pub name: String,
    pub root: PathBuf,
    pub read_only: bool,
}

impl WebdavConfiguration {
    pub fn load(path: &Path, managed_root: &Path) -> Result<Self> {
        let content = std::fs::read(path)
            .with_context(|| format!("read WebDAV configuration {}", path.display()))?;
        let shares: Vec<ShareDefinition> = serde_json::from_slice(&content)
            .context("WebDAV configuration must contain typed share definitions")?;
        let managed_root = std::fs::canonicalize(managed_root)
            .context("canonicalize HomeKhelper managed share root")?;
        let mut ids = BTreeSet::new();
        let mut webdav = Vec::new();
        for share in shares {
            if share.provider != ShareProvider::Webdav {
                bail!("WebDAV configuration contains a non-WebDAV share")
            }
            if !portable_identifier(&share.id) || !ids.insert(share.id.clone()) {
                bail!("WebDAV share id is invalid or duplicated")
            }
            let root = std::fs::canonicalize(&share.path)
                .with_context(|| format!("canonicalize WebDAV share {}", share.id))?;
            if !root.starts_with(&managed_root) || !root.is_dir() {
                bail!("WebDAV share root must be a directory inside the managed share root")
            }
            webdav.push(WebdavShare {
                id: share.id,
                name: share.name,
                root,
                read_only: share.read_only,
            });
        }
        Ok(Self { shares: webdav })
    }

    pub fn share(&self, id: &str) -> Option<&WebdavShare> {
        self.shares.iter().find(|share| share.id == id)
    }
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Resolve a WebDAV relative path without accepting absolute paths, parent traversal, or a
/// symlink that escapes a share root. Callers use this before every read, write, or directory
/// operation; existing targets are canonicalized while newly created targets are constrained by
/// their canonical parent.
pub fn resolve_share_path(share: &WebdavShare, relative: &Path) -> Result<PathBuf> {
    if relative.is_absolute()
        || relative.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("WebDAV path must be a relative path without traversal")
    }
    let target = share.root.join(relative);
    match std::fs::symlink_metadata(&target) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("WebDAV path must not traverse a symbolic link")
        }
        Ok(_) => {
            let target = std::fs::canonicalize(target)?;
            if !target.starts_with(&share.root) {
                bail!("WebDAV path escaped its share root")
            }
            Ok(target)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = target.parent().context("WebDAV path has no parent")?;
            let parent = std::fs::canonicalize(parent)?;
            if !parent.starts_with(&share.root) {
                bail!("WebDAV path parent escaped its share root")
            }
            Ok(target)
        }
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebdavOperation {
    Read,
    Write,
}

impl WebdavOperation {
    pub fn required_capability(self) -> &'static str {
        match self {
            Self::Read => "share.view",
            Self::Write => "share.manage",
        }
    }
}

pub enum WebdavCredentials<'a> {
    Bearer(&'a str),
    Browser {
        session_token: &'a str,
        csrf_token: Option<&'a str>,
    },
}

/// Central policy adapter for the WebDAV sidecar. It has no separate user database, password
/// file, or ACL language: a request authenticates through HomeKhelper and is evaluated against
/// the exact `share:<id>` resource before filesystem access is attempted.
#[derive(Clone)]
pub struct WebdavAuthorizer {
    core: Arc<Core>,
}

impl WebdavAuthorizer {
    pub fn new(core: Arc<Core>) -> Self {
        Self { core }
    }

    pub async fn authorize(
        &self,
        credentials: WebdavCredentials<'_>,
        share: &WebdavShare,
        operation: WebdavOperation,
    ) -> Result<Subject> {
        if operation == WebdavOperation::Write && share.read_only {
            bail!("WebDAV share is read-only")
        }
        let subject = match credentials {
            WebdavCredentials::Bearer(token) => self.core.auth.authenticate_api_token(token)?,
            WebdavCredentials::Browser {
                session_token,
                csrf_token,
            } if operation == WebdavOperation::Write => {
                self.core.auth.authenticate_browser_session(
                    session_token,
                    csrf_token.context("CSRF token required for browser WebDAV write")?,
                )?
            }
            WebdavCredentials::Browser { session_token, .. } => {
                self.core.auth.authenticate_session(session_token)?
            }
        };
        let action = operation.required_capability();
        let decision = self
            .core
            .policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: format!("share:{}", share.id),
                    action: action.into(),
                    context: Default::default(),
                },
            )
            .await;
        if !decision.allowed {
            bail!("WebDAV access denied: {}", decision.reason)
        }
        Ok(subject)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_core::{AclEffect, AclRule, AclSubject};
    use homekhelper_state::StateStore;
    use std::{
        fs,
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn temporary_directory(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("homekhelper-webdav-{label}-{nonce}"));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn share(root: PathBuf) -> WebdavShare {
        WebdavShare {
            id: "family".into(),
            name: "Family".into(),
            root,
            read_only: false,
        }
    }

    #[test]
    fn path_resolution_refuses_traversal_and_symlink_escapes() {
        let temp = temporary_directory("path-resolution");
        let root = temp.join("root");
        let outside = temp.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let webdav = share(root.clone());
        assert!(resolve_share_path(&webdav, Path::new("../outside")).is_err());
        assert_eq!(
            resolve_share_path(&webdav, Path::new("new-file")).unwrap(),
            root.join("new-file")
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
            assert!(resolve_share_path(&webdav, Path::new("escape/file")).is_err());
        }
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn central_acl_and_csrf_control_webdav_access() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .create_user("alice", "Alice", "correct horse battery staple", false)
            .unwrap();
        let session = core
            .auth
            .authenticate_password("alice", "correct horse battery staple")
            .unwrap();
        let root = temporary_directory("authorization");
        let share = share(root.clone());
        let authorizer = WebdavAuthorizer::new(core.clone());
        assert!(
            authorizer
                .authorize(
                    WebdavCredentials::Browser {
                        session_token: &session.token,
                        csrf_token: Some(&session.csrf_token),
                    },
                    &share,
                    WebdavOperation::Read,
                )
                .await
                .is_err()
        );

        core.policy
            .upsert_rule(&AclRule {
                id: "alice-family-read".into(),
                priority: 100,
                subject: AclSubject::User("alice".into()),
                resource: "share:family".into(),
                action: "share.view".into(),
                effect: AclEffect::Allow,
            })
            .unwrap();
        assert!(
            authorizer
                .authorize(
                    WebdavCredentials::Browser {
                        session_token: &session.token,
                        csrf_token: None,
                    },
                    &share,
                    WebdavOperation::Read,
                )
                .await
                .is_ok()
        );
        assert!(
            authorizer
                .authorize(
                    WebdavCredentials::Browser {
                        session_token: &session.token,
                        csrf_token: None,
                    },
                    &share,
                    WebdavOperation::Write,
                )
                .await
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
}
