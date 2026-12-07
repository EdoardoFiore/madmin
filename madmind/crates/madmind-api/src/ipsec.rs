//! IPsec connections as madmind keeps them in charon (strongSwan) over VICI
//! (`ipsec_apply`, `ipsec_initiate`, `ipsec_terminate`, `ipsec_status`).
//!
//! The caller sends the whole desired set: madmind loads every connection
//! and its pre-shared key into charon, and unloads (and terminates) every
//! connection of its own (`madmin_` prefix) that is not in it. No swanctl
//! file is written. charon forgets what was loaded when it restarts: madmind
//! notices and loads the last set again. A key never appears in a reply, an
//! error or a log line.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Prefix of the connections madmind owns; the rest of charon is left alone.
pub const CONN_PREFIX: &str = "madmin_";
/// Prefix of the ids of the shared keys madmind owns (as swanctl named them).
pub const SECRET_PREFIX: &str = "ike-madmin_";
pub const MAX_CONNECTIONS: usize = 512;
pub const MAX_CHILDREN: usize = 64;
pub const MAX_TS: usize = 64;
/// Longest initiate/terminate wait, milliseconds.
pub const MAX_TIMEOUT_MS: u32 = 30_000;

/// A connection name of madmind's: `madmin_` and 8 hex digits.
pub fn valid_conn_name(s: &str) -> bool {
    s.strip_prefix(CONN_PREFIX).is_some_and(|h| h.len() == 8 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A Child SA name: letters, digits, `_` `-` `.`, at most 64.
pub fn valid_child_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// A token charon reads (address, host name, proposal, traffic selector):
/// printable ASCII, no space, at most 255.
fn token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s.bytes().all(|b| b.is_ascii_graphic())
}

/// An IKE identity: printable (a DN has spaces and commas), at most 255.
fn identity(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s.chars().all(|c| !c.is_control())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Psk,
    Pubkey,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Psk => "psk",
            Self::Pubkey => "pubkey",
        }
    }
}

/// start_action, close_action, dpd_action as charon names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SaAction {
    None,
    Trap,
    Start,
    Clear,
    Restart,
    Hold,
}

impl SaAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Trap => "trap",
            Self::Start => "start",
            Self::Clear => "clear",
            Self::Restart => "restart",
            Self::Hold => "hold",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsecAuth {
    pub auth: AuthMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// A pre-shared key and the identities it is for. Debug never shows it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsecSecret {
    pub secret: String,
    pub owners: Vec<String>,
}

impl fmt::Debug for IpsecSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpsecSecret").field("secret", &"..").field("owners", &self.owners).finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsecChild {
    pub name: String,
    pub local_ts: Vec<String>,
    pub remote_ts: Vec<String>,
    pub esp_proposals: Vec<String>,
    /// Seconds.
    pub rekey_time: u32,
    pub start_action: SaAction,
    pub close_action: SaAction,
    pub dpd_action: SaAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsecConn {
    /// `madmin_` and 8 hex digits.
    pub name: String,
    /// IKE version: 0 (any), 1 or 2.
    pub version: u8,
    pub local_addrs: Vec<String>,
    pub remote_addrs: Vec<String>,
    pub proposals: Vec<String>,
    /// Seconds.
    pub rekey_time: u32,
    /// Seconds.
    pub dpd_delay: u32,
    pub encap: bool,
    /// IKEv1 Aggressive Mode.
    #[serde(default)]
    pub aggressive: bool,
    pub local: IpsecAuth,
    pub remote: IpsecAuth,
    pub children: Vec<IpsecChild>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<IpsecSecret>,
}

impl IpsecConn {
    pub fn check(&self) -> Result<(), String> {
        let n = &self.name;
        if !valid_conn_name(n) {
            return Err(format!("invalid connection name {n:?}"));
        }
        if self.version > 2 {
            return Err(format!("{n}: IKE version {}", self.version));
        }
        let lists =
            [("local_addrs", &self.local_addrs), ("remote_addrs", &self.remote_addrs), ("proposals", &self.proposals)];
        for (what, list) in lists {
            if list.is_empty() || list.len() > 16 || !list.iter().all(|s| token(s)) {
                return Err(format!("{n}: invalid {what}"));
            }
        }
        for a in [&self.local, &self.remote] {
            if a.id.as_deref().is_some_and(|id| !identity(id)) {
                return Err(format!("{n}: invalid identity"));
            }
        }
        if self.children.is_empty() || self.children.len() > MAX_CHILDREN {
            return Err(format!("{n}: 1 to {MAX_CHILDREN} Child SAs"));
        }
        let mut names = std::collections::HashSet::new();
        for c in &self.children {
            if !valid_child_name(&c.name) || !names.insert(c.name.as_str()) {
                return Err(format!("{n}: invalid or repeated Child SA name {:?}", c.name));
            }
            for (what, list) in [("local_ts", &c.local_ts), ("remote_ts", &c.remote_ts)] {
                if list.is_empty() || list.len() > MAX_TS || !list.iter().all(|s| token(s)) {
                    return Err(format!("{n}/{}: invalid {what}", c.name));
                }
            }
            if c.esp_proposals.is_empty() || c.esp_proposals.len() > 16 || !c.esp_proposals.iter().all(|s| token(s)) {
                return Err(format!("{n}/{}: invalid esp_proposals", c.name));
            }
        }
        if let Some(s) = &self.psk {
            if s.secret.is_empty() || s.secret.len() > 1024 {
                return Err(format!("{n}: pre-shared key empty or too long"));
            }
            if s.owners.len() > 4 || !s.owners.iter().all(|o| identity(o)) {
                return Err(format!("{n}: invalid key owners"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsecApply {
    pub connections: Vec<IpsecConn>,
}

impl IpsecApply {
    pub fn check(&self) -> Result<(), String> {
        if self.connections.len() > MAX_CONNECTIONS {
            return Err(format!("more than {MAX_CONNECTIONS} connections"));
        }
        let mut names = std::collections::HashSet::new();
        for c in &self.connections {
            c.check()?;
            if !names.insert(c.name.as_str()) {
                return Err(format!("connection {} appears twice", c.name));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IpsecConnError {
    pub connection: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IpsecApplyReply {
    /// Connections new or changed since the last load.
    pub loaded: Vec<String>,
    /// Connections of madmind's no longer wanted: terminated and unloaded.
    pub unloaded: Vec<String>,
    /// charon not reachable: nothing done now, the set is loaded as soon as
    /// it answers.
    pub deferred: bool,
    pub errors: Vec<IpsecConnError>,
}

/// Initiate or terminate an IKE SA, or one Child SA of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsecControl {
    pub ike: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child: Option<String>,
    /// Milliseconds to wait for the outcome (at most [`MAX_TIMEOUT_MS`]).
    #[serde(default = "default_timeout")]
    pub timeout_ms: u32,
}

fn default_timeout() -> u32 {
    5000
}

impl IpsecControl {
    pub fn check(&self) -> Result<(), String> {
        if !valid_conn_name(&self.ike) {
            return Err(format!("invalid connection name {:?}", self.ike));
        }
        if self.child.as_deref().is_some_and(|c| !valid_child_name(c)) {
            return Err("invalid Child SA name".into());
        }
        if self.timeout_ms > MAX_TIMEOUT_MS {
            return Err(format!("timeout over {MAX_TIMEOUT_MS} ms"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IpsecControlReply {
    pub success: bool,
    /// charon's message when it did not succeed (a timeout says so).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// charon's log of the negotiation (initiate).
    pub log: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChildSaStatus {
    /// The configured name.
    pub name: String,
    pub uniqueid: String,
    pub state: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IkeSaStatus {
    /// The connection name.
    pub name: String,
    pub uniqueid: String,
    pub state: String,
    pub local_host: String,
    pub remote_host: String,
    pub initiator: bool,
    /// Seconds since established.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub established: Option<u64>,
    /// Seconds to the next rekey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekey_time: Option<u64>,
    pub children: Vec<ChildSaStatus>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IpsecStatusReply {
    /// charon answered.
    pub charon: bool,
    /// madmind's connections loaded in charon.
    pub loaded: Vec<String>,
    /// The IKE SAs of madmind's connections.
    pub sas: Vec<IkeSaStatus>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> IpsecConn {
        IpsecConn {
            name: "madmin_0123abcd".into(),
            version: 2,
            local_addrs: vec!["%any".into()],
            remote_addrs: vec!["203.0.113.9".into()],
            proposals: vec!["aes256-sha256-modp2048".into()],
            rekey_time: 28800,
            dpd_delay: 30,
            encap: true,
            aggressive: false,
            local: IpsecAuth { auth: AuthMethod::Psk, id: None },
            remote: IpsecAuth { auth: AuthMethod::Psk, id: Some("CN=peer, O=x".into()) },
            children: vec![IpsecChild {
                name: "lan".into(),
                local_ts: vec!["192.168.1.0/24".into()],
                remote_ts: vec!["10.0.0.0/24".into()],
                esp_proposals: vec!["aes256-sha256".into()],
                rekey_time: 3600,
                start_action: SaAction::Trap,
                close_action: SaAction::Restart,
                dpd_action: SaAction::Restart,
            }],
            psk: Some(IpsecSecret { secret: "s3cret".into(), owners: vec!["203.0.113.9".into()] }),
        }
    }

    #[test]
    fn checks() {
        assert_eq!(conn().check(), Ok(()));
        assert!(format!("{:?}", conn().psk).contains("\"..\""));
        assert!(!format!("{:?}", conn()).contains("s3cret"));
        let mut c = conn();
        c.name = "other".into();
        assert!(c.check().is_err());
        let mut c = conn();
        c.remote_addrs = vec!["a b".into()];
        assert!(c.check().is_err());
        let mut c = conn();
        c.children[0].name = "x\ny".into();
        assert!(c.check().is_err());
        let mut c = conn();
        c.children.clear();
        assert!(c.check().is_err());
        let ctl = IpsecControl { ike: "madmin_0123abcd".into(), child: Some("lan".into()), timeout_ms: 5000 };
        assert_eq!(ctl.check(), Ok(()));
        assert!(IpsecControl { ike: "x".into(), ..ctl }.check().is_err());
    }
}
