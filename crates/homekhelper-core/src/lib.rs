use anyhow::{Result, anyhow};
use async_trait::async_trait;
use homekhelper_auth::{AuthService, Subject};
use homekhelper_events::{Event, EventBus};
use homekhelper_platform::Platform;
use homekhelper_plugin_api::{Plugin, PluginContext, PluginMetadata, UiContribution};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, RwLock},
};

/// Performance budgets are architectural targets, not release guarantees.
/// Keeping them in code makes regressions visible to tooling and the API.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct PerformanceBudget {
    pub daemon_idle_rss_mib: u32,
    pub startup_ms: u32,
    pub idle_cpu_percent: f32,
    pub web_initial_compressed_kib: u32,
}

pub const PERFORMANCE_BUDGET: PerformanceBudget = PerformanceBudget {
    daemon_idle_rss_mib: 50,
    startup_ms: 500,
    idle_cpu_percent: 0.5,
    web_initial_compressed_kib: 500,
};

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeFootprint {
    pub plugin_count: usize,
    pub event_subscribers: usize,
    pub background_metric_pollers: usize,
    pub budget: PerformanceBudget,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyRequest {
    pub resource: String,
    pub action: String,
    #[serde(default)]
    pub context: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub reason: String,
    #[serde(default)]
    pub obligations: Vec<String>,
}

#[async_trait]
pub trait PolicyProvider: Send + Sync {
    fn id(&self) -> &str;
    async fn evaluate(
        &self,
        subject: &Subject,
        request: &PolicyRequest,
    ) -> Result<Option<PolicyDecision>>;
}

#[derive(Default)]
pub struct PolicyEngine {
    // Policy providers are registered rarely and read frequently. A std RwLock keeps
    // the idle footprint smaller than a concurrent map and no lock is held over await.
    providers: RwLock<HashMap<String, Arc<dyn PolicyProvider>>>,
}

impl PolicyEngine {
    pub fn register(&self, provider: Arc<dyn PolicyProvider>) {
        self.providers
            .write()
            .expect("policy provider lock poisoned")
            .insert(provider.id().to_owned(), provider);
    }

    pub async fn evaluate(&self, subject: &Subject, request: &PolicyRequest) -> PolicyDecision {
        if subject.roles.contains("administrator")
            || subject.capabilities.allows("*")
            || subject.capabilities.allows(&request.action)
        {
            return PolicyDecision {
                allowed: true,
                reason: "local policy allowed".into(),
                obligations: vec![],
            };
        }

        let providers: Vec<_> = self
            .providers
            .read()
            .expect("policy provider lock poisoned")
            .iter()
            .map(|(id, provider)| (id.clone(), Arc::clone(provider)))
            .collect();

        for (provider_id, provider) in providers {
            match provider.evaluate(subject, request).await {
                Ok(Some(decision)) => return decision,
                Ok(None) => {}
                Err(error) => {
                    return PolicyDecision {
                        allowed: false,
                        reason: format!("policy provider {provider_id} failed: {error}"),
                        obligations: vec![],
                    };
                }
            }
        }

        PolicyDecision {
            allowed: false,
            reason: "no policy allowed this action".into(),
            obligations: vec![],
        }
    }
}

pub struct PluginManager {
    // Plugin registration is an administrative operation, not a hot path.
    plugins: RwLock<HashMap<String, Arc<dyn Plugin>>>,
    events: EventBus,
    state: StateStore,
}

impl PluginManager {
    pub fn new(events: EventBus, state: StateStore) -> Self {
        Self {
            plugins: RwLock::new(HashMap::new()),
            events,
            state,
        }
    }

    pub async fn register(&self, plugin: Arc<dyn Plugin>) -> Result<()> {
        let meta = plugin.metadata();
        {
            let plugins = self.plugins.read().expect("plugin lock poisoned");
            if plugins.contains_key(&meta.id) {
                return Err(anyhow!("plugin {} already registered", meta.id));
            }
        }

        // Never hold the registry lock while calling plugin code.
        plugin
            .init(PluginContext {
                events: self.events.clone(),
                state: self.state.clone(),
            })
            .await?;
        plugin.start().await?;

        self.plugins
            .write()
            .expect("plugin lock poisoned")
            .insert(meta.id.clone(), plugin);

        // EventBus drops the event immediately when nobody is listening.
        self.events.publish(Event::new(
            "plugin.started",
            "core",
            serde_json::to_value(meta)?,
        ));
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn Plugin>> {
        self.plugins
            .read()
            .expect("plugin lock poisoned")
            .get(id)
            .cloned()
    }

    pub fn operations(&self, id: &str) -> Option<Vec<homekhelper_plugin_api::PluginOperation>> {
        self.get(id).map(|plugin| plugin.operations())
    }

    pub fn list(&self) -> Vec<PluginMetadata> {
        let mut list: Vec<_> = self
            .plugins
            .read()
            .expect("plugin lock poisoned")
            .values()
            .map(|plugin| plugin.metadata())
            .collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    pub fn ui_contributions(&self) -> Vec<(String, UiContribution)> {
        let plugins = self.plugins.read().expect("plugin lock poisoned");
        let mut out = Vec::new();
        for (id, plugin) in plugins.iter() {
            out.extend(plugin.ui().into_iter().map(|ui| (id.clone(), ui)));
        }
        out
    }

    pub fn statuses(&self) -> Vec<(PluginMetadata, serde_json::Value)> {
        self.plugins
            .read()
            .expect("plugin lock poisoned")
            .values()
            .map(|p| (p.metadata(), p.status()))
            .collect()
    }
    pub fn len(&self) -> usize {
        self.plugins.read().expect("plugin lock poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.plugins
            .read()
            .expect("plugin lock poisoned")
            .is_empty()
    }
}

#[derive(Clone)]
pub struct Core {
    pub auth: Arc<AuthService>,
    pub events: EventBus,
    pub plugins: Arc<PluginManager>,
    pub policy: Arc<PolicyEngine>,
    pub platform: Arc<dyn Platform>,
    pub state: StateStore,
}

impl Core {
    pub fn new(state: StateStore) -> Self {
        let events = EventBus::default();
        Self {
            auth: Arc::new(AuthService::new(state.clone())),
            plugins: Arc::new(PluginManager::new(events.clone(), state.clone())),
            policy: Arc::new(PolicyEngine::default()),
            platform: homekhelper_platform::current(),
            events,
            state,
        }
    }

    pub fn runtime_footprint(&self) -> RuntimeFootprint {
        RuntimeFootprint {
            plugin_count: self.plugins.len(),
            event_subscribers: self.events.subscriber_count(),
            // HomeKhelper does not run a core metrics polling loop. Metric collectors
            // are expected to be demand/event driven by their owning modules.
            background_metric_pollers: 0,
            budget: PERFORMANCE_BUDGET,
        }
    }
}
