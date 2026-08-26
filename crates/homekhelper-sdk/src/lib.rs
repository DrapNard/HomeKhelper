pub use homekhelper_capabilities::{Capability, CapabilitySet};
pub use homekhelper_events::{Event, EventBus};
pub use homekhelper_plugin_api::{Plugin, PluginContext, PluginMetadata, PluginTier};

pub mod ui {
    #[derive(Clone, Debug)]
    pub enum Component {
        Heading(String),
        Text(String),
        Stat { label: String, value: String },
        Action { id: String, label: String },
    }

    #[derive(Clone, Debug, Default)]
    pub struct Page {
        pub title: String,
        pub components: Vec<Component>,
    }

    impl Page {
        pub fn new(title: impl Into<String>) -> Self {
            Self {
                title: title.into(),
                components: vec![],
            }
        }
        pub fn stat(mut self, label: impl Into<String>, value: impl Into<String>) -> Self {
            self.components.push(Component::Stat {
                label: label.into(),
                value: value.into(),
            });
            self
        }
        pub fn action(mut self, id: impl Into<String>, label: impl Into<String>) -> Self {
            self.components.push(Component::Action {
                id: id.into(),
                label: label.into(),
            });
            self
        }
    }
}
