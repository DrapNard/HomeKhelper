use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

/// Published after a managed storage mount, unmount, or recovery operation succeeds.
/// Consumers should re-query state through their normal ACL-checked APIs.
pub const STORAGE_MOUNT_CHANGED_TOPIC: &str = "storage.mount.changed";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub id: Uuid,
    pub topic: String,
    pub source: String,
    pub payload: serde_json::Value,
}

impl Event {
    pub fn new(
        topic: impl Into<String>,
        source: impl Into<String>,
        payload: serde_json::Value,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            topic: topic.into(),
            source: source.into(),
            payload,
        }
    }
}

#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<Event>,
}

impl Default for EventBus {
    fn default() -> Self {
        // Events are transient notifications. A small bounded ring avoids an idle
        // memory tax and deliberately applies loss rather than unbounded growth.
        Self::new(64)
    }
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity);
        Self { tx }
    }

    pub fn publish(&self, event: Event) {
        // broadcast::Sender returns immediately and retains nothing when there are no
        // receivers, so an unused event stream has effectively zero ongoing cost.
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }

    pub fn subscriber_count(&self) -> usize {
        self.tx.receiver_count()
    }

    pub fn has_subscribers(&self) -> bool {
        self.subscriber_count() != 0
    }
}
