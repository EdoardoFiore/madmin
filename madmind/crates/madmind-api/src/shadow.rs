//! Rules that can never decide anything (`firewall_shadow`): an earlier rule,
//! met first on every path the kernel takes (jumps followed, module chains
//! included), matches every packet they match.
//!
//! Conservative: a finding is reported only when it can be proven from the
//! ruleset as written. A set is compared by name, never by its contents (an
//! FQDN or country set changes on its own), a rate-limited rule never covers
//! another, and a rule placed after a conditional `return` of its chain never
//! covers anything.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::firewall::Ruleset;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallShadow {
    pub ruleset: Ruleset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ShadowKind {
    /// The earlier rule takes the opposite decision (or another NAT).
    Shadowed,
    /// Both accept, the earlier one with another policy NAT (connection
    /// mark): the NAT of this rule is never applied.
    ShadowedNat,
    /// Same match, same decision.
    Duplicate,
    /// The earlier, wider rule already takes the same decision.
    Redundant,
}

/// A rule of the ruleset: its chain, its position there (from 0), its comment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleRef {
    pub chain: String,
    pub index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShadowFinding {
    /// input, forward, prerouting or postrouting.
    pub hook: String,
    /// The rule that never decides.
    pub rule: RuleRef,
    /// The first earlier rule that decides in its place.
    pub by: RuleRef,
    pub kind: ShadowKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShadowReply {
    /// Rules with a comment only, in evaluation order per hook.
    pub findings: Vec<ShadowFinding>,
}
