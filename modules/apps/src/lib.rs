use anyhow::Result;
use async_trait::async_trait;
use homekhelper_plugin_api::{Plugin,PluginMetadata,PluginTier,UiContribution};
use serde::{Deserialize,Serialize};
use std::sync::RwLock;
#[derive(Clone,Debug,Serialize,Deserialize)] pub struct App { pub id:String,pub name:String,pub url:String,pub embed_url:Option<String>,pub icon:Option<String>,pub enabled:bool }
#[derive(Default)] pub struct AppsPlugin { apps:RwLock<Vec<App>> }
impl AppsPlugin { pub fn list(&self)->Vec<App>{self.apps.read().unwrap().clone()} pub fn add(&self,a:App){self.apps.write().unwrap().retain(|x|x.id!=a.id);self.apps.write().unwrap().push(a)} }
#[async_trait] impl Plugin for AppsPlugin {
 fn metadata(&self)->PluginMetadata{PluginMetadata{id:"apps.core".into(),name:"Apps".into(),version:env!("CARGO_PKG_VERSION").into(),tier:PluginTier::CompileTime,platforms:vec!["linux".into(),"macos".into()]}}
 fn ui(&self)->Vec<UiContribution>{vec![UiContribution::Page{route:"/apps".into(),title:"Apps".into(),icon:"grid".into()},UiContribution::Widget{id:"apps".into(),title:"Applications".into(),kind:"apps".into()}]}
 fn status(&self)->serde_json::Value{serde_json::json!({"state":"healthy","apps":self.apps.read().unwrap().len()})}
}
