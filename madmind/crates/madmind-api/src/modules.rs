//! What a module needs done on the system around its service when it is
//! activated, taken over from an older release, or deactivated: units
//! enabled or disabled, directories, files left behind.
//!
//! The caller names the module and the moment, never a path, a unit or a
//! command: what each one means is fixed in madmind.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::firewall::IfName;

/// Most interfaces one call names.
pub const INTERFACES_MAX: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ManagedModule {
    Wireguard,
    Openvpn,
    Strongswan,
    Dns,
    Dhcp,
    Reverseproxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ModuleAction {
    /// On activation, after the packages.
    Setup,
    /// Once, on an instance whose configuration the backend used to write.
    Migrate,
    /// On deactivation, after an empty set: everything of the service goes,
    /// MADMIN's or not (the module owns it).
    Purge,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModuleTask {
    pub module: ManagedModule,
    pub action: ModuleAction,
    /// `wireguard` + `migrate` only: the interfaces wg-quick brought up.
    #[serde(default)]
    pub interfaces: Vec<IfName>,
}

impl ModuleTask {
    pub fn check(&self) -> Result<(), String> {
        let named = self.module == ManagedModule::Wireguard && self.action == ModuleAction::Migrate;
        if !self.interfaces.is_empty() && !named {
            return Err("interfaces: only for the migration of wireguard".into());
        }
        if self.interfaces.len() > INTERFACES_MAX {
            return Err(format!("interfaces: at most {INTERFACES_MAX}"));
        }
        // the firewall's names may end in + (a pattern), a file name may not
        match self.interfaces.iter().find(|i| i.as_str().contains(['+', '/', '*']) || i.as_str().starts_with('.')) {
            Some(i) => Err(format!("interface {:?}: not a name", i.as_str())),
            None => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ModuleTaskReply {
    /// What was done, for the log.
    pub done: Vec<String>,
    /// What could not be done; the rest was.
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(v: serde_json::Value) -> Result<(), String> {
        serde_json::from_value::<ModuleTask>(v).map_err(|e| e.to_string())?.check()
    }

    #[test]
    fn names_only() {
        use serde_json::json;
        assert_eq!(task(json!({"module": "dns", "action": "purge"})), Ok(()));
        assert_eq!(task(json!({"module": "wireguard", "action": "migrate", "interfaces": ["wg0", "wg-a.1"]})), Ok(()));
        for bad in [
            json!({"module": "ssh", "action": "purge"}),
            json!({"module": "dns", "action": "run"}),
            json!({"module": "dns", "action": "purge", "path": "/etc"}),
            json!({"module": "wireguard", "action": "purge", "interfaces": ["wg0"]}),
            json!({"module": "wireguard", "action": "migrate", "interfaces": ["wg+"]}),
            json!({"module": "wireguard", "action": "migrate", "interfaces": ["../x"]}),
            json!({"module": "wireguard", "action": "migrate", "interfaces": ["."]}),
        ] {
            assert!(task(bad.clone()).is_err(), "{bad}");
        }
    }
}
