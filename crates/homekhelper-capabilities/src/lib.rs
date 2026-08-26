use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Capability(pub String);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CapabilitySet(pub BTreeSet<Capability>);

impl CapabilitySet {
    pub fn allows(&self, capability: &str) -> bool {
        self.0.contains(&Capability(capability.to_owned()))
            || self
                .0
                .iter()
                .any(|c| c.0.ends_with(".*") && capability.starts_with(c.0.trim_end_matches('*')))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wildcard_capability() {
        let mut s = CapabilitySet::default();
        s.0.insert(Capability("app.*".into()));
        assert!(s.allows("app.open"));
        assert!(!s.allows("storage.view"));
    }
}
