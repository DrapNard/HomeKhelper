use homekhelper_capabilities::CapabilitySet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Subject {
    pub id: Uuid,
    pub username: String,
    pub groups: BTreeSet<String>,
    pub roles: BTreeSet<String>,
    pub capabilities: CapabilitySet,
}

impl Subject {
    pub fn bootstrap_admin() -> Self {
        let mut roles = BTreeSet::new();
        roles.insert("administrator".into());
        let mut caps = CapabilitySet::default();
        caps.0
            .insert(homekhelper_capabilities::Capability("*".into()));
        Self {
            id: Uuid::nil(),
            username: "bootstrap".into(),
            groups: BTreeSet::new(),
            roles,
            capabilities: caps,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub enabled: bool,
    pub groups: BTreeSet<String>,
    pub roles: BTreeSet<String>,
    pub capabilities: CapabilitySet,
}
impl UserRecord {
    pub fn subject(&self) -> Subject {
        Subject {
            id: self.id,
            username: self.username.clone(),
            groups: self.groups.clone(),
            roles: self.roles.clone(),
            capabilities: self.capabilities.clone(),
        }
    }
}
