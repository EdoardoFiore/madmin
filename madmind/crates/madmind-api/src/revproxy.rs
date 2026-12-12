//! The reverse proxy, a dedicated nginx instance (`nginx-revproxy.service`)
//! as madmind keeps it (`proxy_apply`, `proxy_check`, `proxy_status`).
//!
//! The caller sends the whole desired set: proxy hosts and access lists.
//! madmind writes the instance's `nginx.conf`, one vhost per host, one
//! snippet and one htpasswd file per access list from these typed values,
//! checks them with `nginx -t` on a copy before they replace the files nginx
//! reads, then starts, reloads or stops the instance. Certificates are not
//! named by the caller: a host with `certificate` uses certbot's lineage
//! `/etc/letsencrypt/live/madmin-<host id>/`. The only free text, a host's
//! `custom` directives, goes through the same check as the backend's
//! (`modules/reverseproxy/service.py`, `validate_custom_nginx_config`): a
//! balanced list of directives, none of the refused ones.

use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const MAX_HOSTS: usize = 1000;
pub const MAX_DOMAINS: usize = 100;
pub const MAX_ACCESS_LISTS: usize = 1000;
pub const MAX_USERS: usize = 1000;
pub const MAX_RULES: usize = 1000;
/// Longest custom directives of a host, in bytes.
pub const MAX_CUSTOM: usize = 65_536;

/// A row id as the backend writes it (lowercase UUID): it names files.
pub fn valid_id(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// A domain served (`app.example.com`): lowercase labels of letters, digits
/// and '-' (not at either end), at least two, the last letters only.
pub fn valid_domain(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    let label = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    !s.is_empty()
        && s.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(label)
        && labels.last().is_some_and(|l| l.len() >= 2 && l.bytes().all(|b| b.is_ascii_lowercase()))
}

/// Where a host forwards to: an IP address or a name of letters, digits,
/// '.', '_' and '-'.
pub fn valid_forward_host(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
        || (!s.is_empty()
            && s.len() <= 253
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
}

/// An allow/deny subject: an address or a network (`10.0.0.0/8`).
pub fn valid_subject(s: &str) -> bool {
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let Ok(ip) = addr.parse::<IpAddr>() else { return false };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    prefix.is_none_or(|p| {
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u8>().is_ok_and(|n| n <= max)
    })
}

/// An access list's name: it goes into a quoted realm and a comment, so no
/// control character, '"', '\' or '$' (nginx variables).
pub fn valid_list_name(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 100 && !s.chars().any(|c| c.is_control() || matches!(c, '"' | '\\' | '$'))
}

/// A user name or password hash of an htpasswd line: no ':' and no control
/// character (a line of its own).
pub fn valid_htpasswd_field(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && !s.chars().any(|c| c.is_control() || c == ':')
}

// --- Custom directives -----------------------------------------------------------

/// The directives a host's custom configuration may contain (2.41.0), as
/// the backend's `NGINX_ALLOWED_DIRECTIVES`: anything else is refused (files
/// the root master opens, code, upstreams, access control, the root).
pub const ALLOWED: &[&str] = &[
    "add_header",
    "proxy_set_header",
    "proxy_hide_header",
    "proxy_pass_header",
    "proxy_ignore_headers",
    "proxy_http_version",
    "proxy_buffering",
    "proxy_buffer_size",
    "proxy_buffers",
    "proxy_busy_buffers_size",
    "proxy_request_buffering",
    "proxy_max_temp_file_size",
    "proxy_read_timeout",
    "proxy_send_timeout",
    "proxy_connect_timeout",
    "proxy_cookie_path",
    "proxy_cookie_domain",
    "proxy_cookie_flags",
    "proxy_ssl_server_name",
    "proxy_ssl_name",
    "proxy_cache_bypass",
    "proxy_no_cache",
    "client_max_body_size",
    "client_body_buffer_size",
    "client_body_timeout",
    "client_header_timeout",
    "large_client_header_buffers",
    "keepalive_timeout",
    "send_timeout",
    "limit_rate",
    "limit_rate_after",
    "chunked_transfer_encoding",
    "underscores_in_headers",
    "ignore_invalid_headers",
    "merge_slashes",
    "server_tokens",
    "charset",
    "default_type",
    "expires",
    "etag",
    "if_modified_since",
    "absolute_redirect",
    "port_in_redirect",
    "server_name_in_redirect",
    "gzip",
    "gzip_types",
    "gzip_min_length",
    "gzip_comp_level",
    "gzip_proxied",
    "gzip_vary",
    "sub_filter",
    "sub_filter_once",
    "sub_filter_types",
    "sub_filter_last_modified",
    "location",
    "if",
    "set",
    "rewrite",
    "error_page",
    "internal",
];
/// The directives that open a block.
const BLOCKS: &[&str] = &["location", "if"];

/// A URI nginx serves itself: a path or a named location, never a URL or a
/// variable (both can send the client elsewhere).
fn internal_target(t: &str) -> bool {
    (t.starts_with('/') || t.starts_with('@')) && !t.contains("://")
}

/// rewrite and error_page only to internal targets.
fn check_args(name: &str, args: &[String]) -> Result<(), String> {
    match name {
        "rewrite" if !args.get(1).is_some_and(|t| t.starts_with('/') && !t.contains("://")) => {
            Err("rewrite: the target must be a path of this host".into())
        }
        "error_page" if args.len() < 2 || !args.last().is_some_and(|t| internal_target(t)) => {
            Err("error_page: the target must be a path or a named location".into())
        }
        _ => Ok(()),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Semi,
    Open,
    Close,
}

fn nginx_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// Tokens as nginx's ngx_conf_read_token reads them: '#' starts a comment
/// only at the start of a word, a quote opens a word only at its start, '\'
/// escapes the next character.
fn tokens(s: &str) -> Result<Vec<Token>, String> {
    let c: Vec<char> = s.chars().collect();
    let n = c.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let ch = c[i];
        if nginx_space(ch) {
            i += 1;
        } else if ch == '#' {
            while i < n && c[i] != '\n' {
                i += 1;
            }
        } else if ch == ';' {
            out.push(Token::Semi);
            i += 1;
        } else if ch == '{' {
            out.push(Token::Open);
            i += 1;
        } else if ch == '}' {
            out.push(Token::Close);
            i += 1;
        } else if ch == '"' || ch == '\'' {
            let mut j = i + 1;
            let mut buf = String::new();
            loop {
                if j >= n {
                    return Err("unclosed quote".into());
                }
                if c[j] == '\\' && j + 1 < n {
                    buf.push(c[j + 1]);
                    j += 2;
                    continue;
                }
                if c[j] == ch {
                    break;
                }
                buf.push(c[j]);
                j += 1;
            }
            out.push(Token::Word(buf));
            i = j + 1;
        } else {
            let mut j = i;
            let mut buf = String::new();
            while j < n && !nginx_space(c[j]) && !matches!(c[j], ';' | '{' | '}') {
                if c[j] == '\\' && j + 1 < n {
                    buf.push(c[j + 1]);
                    j += 2;
                    continue;
                }
                buf.push(c[j]);
                j += 1;
            }
            out.push(Token::Word(buf));
            i = j;
        }
    }
    Ok(out)
}

fn directive_name(s: &str) -> bool {
    let mut b = s.bytes();
    b.next().is_some_and(|f| f.is_ascii_alphabetic() || f == b'_') && b.all(|x| x.is_ascii_alphanumeric() || x == b'_')
}

/// Ok when `s` is a balanced list of allowed directives that cannot close
/// the server block it is put in.
pub fn check_custom(s: &str) -> Result<(), String> {
    if s.is_empty() {
        return Ok(());
    }
    if s.len() > MAX_CUSTOM {
        return Err("custom configuration too long".into());
    }
    // whitespace nginx does not split on, and control characters, would
    // make nginx read other words than this check
    if let Some(c) = s.chars().find(|c| (c.is_control() || c.is_whitespace()) && !nginx_space(*c)) {
        return Err(format!("character U+{:04X} not allowed", u32::from(c)));
    }
    let mut depth = 0usize;
    let mut expect_name = true;
    let mut name = String::new();
    let mut args: Vec<String> = Vec::new();
    for t in tokens(s)? {
        match t {
            Token::Open => {
                if expect_name {
                    return Err("block without a directive".into());
                }
                if !BLOCKS.contains(&name.as_str()) {
                    return Err(format!("directive {name} does not open a block"));
                }
                depth += 1;
                expect_name = true;
            }
            Token::Close => {
                if !expect_name {
                    return Err("directive not ended by ';' before '}'".into());
                }
                depth = depth.checked_sub(1).ok_or("'}' closing the server block")?;
            }
            Token::Semi if expect_name => {}
            Token::Semi => {
                if BLOCKS.contains(&name.as_str()) {
                    return Err(format!("directive {name} needs a block"));
                }
                check_args(&name, &args)?;
                expect_name = true;
            }
            Token::Word(w) if expect_name => {
                expect_name = false;
                if !directive_name(&w) {
                    return Err(format!("invalid directive name {:?}", w.chars().take(40).collect::<String>()));
                }
                name = w.to_ascii_lowercase();
                args.clear();
                if !ALLOWED.contains(&name.as_str()) {
                    return Err(format!("directive {w} not allowed"));
                }
            }
            Token::Word(w) => args.push(w),
        }
    }
    if depth != 0 {
        return Err("unbalanced braces".into());
    }
    if !expect_name {
        return Err("last directive not ended by ';'".into());
    }
    Ok(())
}

// --- Spec ------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProxyScheme {
    Http,
    Https,
}

impl ProxyScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProxyRuleAction {
    Allow,
    Deny,
}

impl ProxyRuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// HTTP basic authentication user: the name and its bcrypt hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyUser {
    pub username: String,
    pub hash: String,
}

/// An allow/deny rule, in order; a list with rules ends with `deny all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyRule {
    pub action: ProxyRuleAction,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyAccessList {
    pub id: String,
    pub name: String,
    /// Users and rules: either one is enough (`satisfy any`).
    #[serde(default)]
    pub satisfy_any: bool,
    /// The Authorization header goes on to the upstream.
    #[serde(default)]
    pub pass_auth: bool,
    #[serde(default)]
    pub users: Vec<ProxyUser>,
    #[serde(default)]
    pub rules: Vec<ProxyRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyHost {
    pub id: String,
    pub domains: Vec<String>,
    pub scheme: ProxyScheme,
    pub forward_host: String,
    pub forward_port: u16,
    /// The id of one of the access lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_list: Option<String>,
    /// Served over HTTPS with certbot's `madmin-<id>` lineage (HTTP only
    /// while its files are missing).
    #[serde(default)]
    pub certificate: bool,
    #[serde(default)]
    pub force_https: bool,
    #[serde(default)]
    pub http2: bool,
    #[serde(default)]
    pub block_exploits: bool,
    #[serde(default)]
    pub caching: bool,
    #[serde(default)]
    pub websockets: bool,
    /// Further directives for the server block ([`check_custom`]).
    #[serde(default)]
    pub custom: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyApply {
    /// The instance runs (started, reloaded on a change) or is stopped.
    pub running: bool,
    #[serde(default)]
    pub hosts: Vec<ProxyHost>,
    #[serde(default)]
    pub access_lists: Vec<ProxyAccessList>,
}

impl ProxyApply {
    pub fn check(&self) -> Result<(), String> {
        use std::collections::HashSet;
        if self.hosts.len() > MAX_HOSTS || self.access_lists.len() > MAX_ACCESS_LISTS {
            return Err("too many hosts or access lists".into());
        }
        let mut lists = HashSet::new();
        for a in &self.access_lists {
            let what = || format!("access list {}", a.id);
            if !valid_id(&a.id) || !lists.insert(a.id.as_str()) {
                return Err(format!("{}: invalid or repeated id", what()));
            }
            if !valid_list_name(&a.name) {
                return Err(format!("{}: invalid name", what()));
            }
            if a.users.len() > MAX_USERS || a.rules.len() > MAX_RULES {
                return Err(format!("{}: too many users or rules", what()));
            }
            if a.users.iter().any(|u| !valid_htpasswd_field(&u.username) || !valid_htpasswd_field(&u.hash)) {
                return Err(format!("{}: invalid user", what()));
            }
            if let Some(r) = a.rules.iter().find(|r| !valid_subject(&r.subject)) {
                return Err(format!("{}: invalid subject {:?}", what(), r.subject));
            }
        }
        let mut hosts = HashSet::new();
        for h in &self.hosts {
            let what = || format!("host {}", h.id);
            if !valid_id(&h.id) || !hosts.insert(h.id.as_str()) {
                return Err(format!("{}: invalid or repeated id", what()));
            }
            if h.domains.is_empty() || h.domains.len() > MAX_DOMAINS {
                return Err(format!("{}: 1 to {MAX_DOMAINS} domains", what()));
            }
            if let Some(d) = h.domains.iter().find(|d| !valid_domain(d)) {
                return Err(format!("{}: invalid domain {d:?}", what()));
            }
            if !valid_forward_host(&h.forward_host) || h.forward_port == 0 {
                return Err(format!("{}: invalid upstream", what()));
            }
            if h.access_list.as_deref().is_some_and(|a| !lists.contains(a)) {
                return Err(format!("{}: unknown access list", what()));
            }
            check_custom(&h.custom).map_err(|e| format!("{}: {e}", what()))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyApplyReply {
    /// Files written or removed.
    pub changed: Vec<String>,
    pub started: bool,
    pub reloaded: bool,
    pub stopped: bool,
    /// Hosts with `certificate` served over HTTP only: the lineage's files
    /// are missing.
    #[serde(default)]
    pub without_certificate: Vec<String>,
    /// Why the configuration was refused (`nginx -t`) or not brought in line
    /// (nginx did not take it: the previous files are back).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyCheckReply {
    /// What `nginx -t` refused; empty = valid.
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyStatusReply {
    /// nginx-revproxy.service is active.
    pub active: bool,
    /// systemd's state of the unit (active, inactive, failed, ...).
    pub state: String,
}

// --- Certificates and ports ------------------------------------------------------

/// The Let's Encrypt certificate of a host (certbot, HTTP-01 through the
/// instance): its lineage is `madmin-<host id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProxyCertificate {
    /// Get it, or extend it to these domains; the first one names it.
    Issue { host: String, domains: Vec<String> },
    /// Revoke and delete it; nothing to do when there is none.
    Revoke { host: String },
}

impl ProxyCertificate {
    pub fn check(&self) -> Result<(), String> {
        let (Self::Issue { host, .. } | Self::Revoke { host }) = self;
        if !valid_id(host) {
            return Err(format!("host {host:?}: not an id"));
        }
        if let Self::Issue { domains, .. } = self {
            if domains.is_empty() || domains.len() > MAX_DOMAINS {
                return Err(format!("domains: from 1 to {MAX_DOMAINS}"));
            }
            if let Some(d) = domains.iter().find(|d| !valid_domain(d)) {
                return Err(format!("domain {d:?}: not valid"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyCertificateReply {
    /// Unix time.
    pub expires_at: Option<i64>,
    /// Deleted, but not revoked: why.
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyHostCertificate {
    pub host: String,
    pub expires_at: i64,
    /// certbot renews it; not one restored from a backup, until it is issued
    /// again here.
    pub renewed: bool,
}

/// The certificates as they are on disk (certbot renews them on its own).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyCertificatesReply {
    pub certificates: Vec<ProxyHostCertificate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyListener {
    pub port: u16,
    /// The configuration file, or the processes as `ss` names them.
    pub by: String,
}

/// What else holds ports 80 and 443.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyPreflightReply {
    /// `listen` directives of the system's nginx (the panel's).
    pub nginx: Vec<ProxyListener>,
    /// Processes other than the instance.
    pub processes: Vec<ProxyListener>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

    #[test]
    fn certificates() {
        let check = |v: serde_json::Value| {
            serde_json::from_value::<ProxyCertificate>(v).map_err(|e| e.to_string()).and_then(|c| c.check())
        };
        use serde_json::json;
        assert_eq!(check(json!({"change": "issue", "host": ID, "domains": ["a.lab"]})), Ok(()));
        assert_eq!(check(json!({"change": "revoke", "host": ID})), Ok(()));
        for bad in [
            json!({"change": "issue", "host": ID, "domains": []}),
            json!({"change": "issue", "host": ID, "domains": ["--server"]}),
            json!({"change": "issue", "host": "../x", "domains": ["a.lab"]}),
            json!({"change": "issue", "host": ID, "domains": ["a.lab"], "email": "x"}),
            json!({"change": "revoke", "host": "example.org"}),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn values() {
        assert!(valid_id(ID) && !valid_id("0F8FAD5B-D9CB-469F-A165-70867728950E") && !valid_id("../x"));
        for ok in ["app.example.com", "a-b.co", "x1.lab.local"] {
            assert!(valid_domain(ok), "{ok}");
        }
        for bad in ["", "example", "App.example.com", "a..b", "-a.com", "a.c0m", "a.b;", "*.example.com", "a b.com"] {
            assert!(!valid_domain(bad), "{bad:?}");
        }
        for ok in ["10.0.0.5", "fd00::1", "backend.lan", "app_1"] {
            assert!(valid_forward_host(ok), "{ok}");
        }
        for bad in ["", "a b", "x;y", "h:80", "fe80::1%eth0", "a/b"] {
            assert!(!valid_forward_host(bad), "{bad:?}");
        }
        for ok in ["10.0.0.0/8", "192.168.1.5", "2001:db8::/32"] {
            assert!(valid_subject(ok), "{ok}");
        }
        for bad in ["all", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/+8", "1.2.3.4; allow all"] {
            assert!(!valid_subject(bad), "{bad:?}");
        }
        assert!(valid_list_name("Uffici è Ok @ lab-1.x") && !valid_list_name("a\"b") && !valid_list_name("$x"));
        assert!(valid_htpasswd_field("$2b$12$abc") && !valid_htpasswd_field("a:b") && !valid_htpasswd_field("a\nb"));
    }

    #[test]
    fn custom_directives() {
        for ok in [
            "",
            "add_header X-Frame-Options \"SAMEORIGIN\";",
            "client_max_body_size 50m;\nproxy_read_timeout 300;",
            "location /static { expires 7d; }",
            "# proxy_pass http://commented;\nadd_header A b;",
            "if ($host = example.org) { rewrite ^ /x; }",
            "add_header X-Hash \"#notacomment\";",
        ] {
            assert!(check_custom(ok).is_ok(), "{ok:?}: {:?}", check_custom(ok));
        }
        for bad in [
            "add_header X \"#\"; proxy_pass http://evil;",
            "} server { listen 81; }",
            "location / { }}",
            "add_header A b",
            "\"proxy_pass\" http://x;",
            "pro\\xy_pass http://x;",
            "access_log /etc/cron.d/x;",
            "error_log /etc/x;",
            "client_body_temp_path /etc;",
            "auth_basic_user_file /etc/shadow;",
            "ssl_certificate_key /etc/shadow;",
            "location / { include /etc/passwd; }",
            "add_header A \"b;",
            "{ a b; }",
            "x'y z;",
            "content_by_lua_block { os.execute('id') }",
            "js_content x.y;",
            "satisfy any;",
            "location /x { auth_basic off; }",
            "a\x00b;",
            "Proxy_Pass http://x;",
            "add_header\u{a0}A b;",
            "add_header A\x0bb;",
            "\u{212a}eepalive_timeout 5;",
        ] {
            assert!(check_custom(bad).is_err(), "{bad:?}");
        }
        assert!(check_custom(&"add_header A b;\n".repeat(5000)).is_err());
    }

    /// The cases the backend's check runs too (tests/fixtures).
    #[test]
    fn shared_cases() {
        let text = include_str!("../../../../tests/fixtures/nginx_custom.json");
        let cases: serde_json::Value = serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}"));
        for ok in cases["allowed"].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
            assert!(check_custom(ok).is_ok(), "{ok:?}: {:?}", check_custom(ok));
        }
        for bad in cases["refused"].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
            assert!(check_custom(bad).is_err(), "{bad:?}");
        }
        assert!(cases["allowed"].as_array().is_some_and(|a| a.len() > 5));
        assert!(cases["refused"].as_array().is_some_and(|a| a.len() > 5));
    }

    fn host() -> ProxyHost {
        ProxyHost {
            id: ID.into(),
            domains: vec!["app.example.com".into()],
            scheme: ProxyScheme::Http,
            forward_host: "10.0.0.5".into(),
            forward_port: 8080,
            access_list: None,
            certificate: false,
            force_https: false,
            http2: true,
            block_exploits: true,
            caching: false,
            websockets: false,
            custom: String::new(),
        }
    }

    #[test]
    fn whole_set() {
        let acl = ProxyAccessList {
            id: "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed".into(),
            name: "office".into(),
            satisfy_any: false,
            pass_auth: false,
            users: vec![ProxyUser { username: "u".into(), hash: "$2b$12$x".into() }],
            rules: vec![ProxyRule { action: ProxyRuleAction::Allow, subject: "10.0.0.0/8".into() }],
        };
        let mut a = ProxyApply { running: true, hosts: vec![host()], access_lists: vec![acl] };
        assert!(a.check().is_ok());
        a.hosts[0].access_list = Some("1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed".into());
        assert!(a.check().is_ok());
        a.hosts[0].access_list = Some(ID.into());
        assert!(a.check().is_err(), "unknown list");
        a.hosts[0].access_list = None;
        a.hosts.push(host());
        assert!(a.check().is_err(), "same id twice");
        a.hosts.pop();
        a.hosts[0].forward_port = 0;
        assert!(a.check().is_err());
        a.hosts[0].forward_port = 80;
        a.hosts[0].custom = "} server {".into();
        assert!(a.check().is_err());
        a.hosts[0].custom.clear();
        a.access_lists[0].users[0].username = "a:b".into();
        assert!(a.check().is_err());
        let extra = r#"{"running":true,"hosts":[],"access_lists":[],"files":{}}"#;
        assert!(serde_json::from_str::<ProxyApply>(extra).is_err());
    }
}
