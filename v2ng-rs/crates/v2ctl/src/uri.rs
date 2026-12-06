//! v2rayN / v2ray scheme URI parser.
//!
//! Accepts the exact URI families that appear in the user's `sub.txt`:
//! vless, vmess, trojan, ss (sip002 + legacy + plugin), hysteria2/hy2, tuic.
//! Everything else is reported as unsupported instead of being guessed.

use std::collections::HashMap;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("no scheme")]
    NoScheme,
    #[error("unsupported scheme: {0}")]
    Unsupported(String),
    #[error("malformed uri")]
    Malformed,
    #[error("bad host")]
    BadHost,
    #[error("bad port")]
    BadPort,
    #[error("missing credential")]
    MissingCredential,
    #[error("bad base64")]
    Base64,
    #[error("bad json: {0}")]
    Json(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Vless,
    Vmess,
    Trojan,
    Ss,
    Hysteria2,
    Tuic,
}

impl Proto {
    /// Xray-core can carry vless/vmess/trojan/ss. hysteria2/tuic need the sidecar core.
    pub fn xray_native(self) -> bool {
        matches!(self, Proto::Vless | Proto::Vmess | Proto::Trojan | Proto::Ss)
    }

    pub fn label(self) -> &'static str {
        match self {
            Proto::Vless => "vless",
            Proto::Vmess => "vmess",
            Proto::Trojan => "trojan",
            Proto::Ss => "ss",
            Proto::Hysteria2 => "hysteria2",
            Proto::Tuic => "tuic",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub name: String,
    pub proto: Proto,
    pub host: String,
    pub port: u16,
    pub raw: String,

    // credentials
    pub uuid: String,
    pub password: String,
    pub method: String,
    pub alter_id: u16,

    // vmess / ss extras
    pub scy: String,
    pub plugin: String,
    pub plugin_opts: String,

    // transport
    pub net: String,
    pub path: String,
    pub header_host: String,
    pub service_name: String,

    // security
    pub security: String,
    pub sni: String,
    pub alpn: Vec<String>,
    pub fp: String,
    pub pbk: String,
    pub sid: String,
    pub spx: String,
    pub flow: String,
    pub allow_insecure: bool,

    // hysteria2
    pub obfs: String,
    pub obfs_password: String,
    pub up_mbps: u32,
    pub down_mbps: u32,
}

impl Node {
    fn base(raw: &str, proto: Proto, host: String, port: u16, name: String) -> Self {
        Node {
            name: if name.trim().is_empty() {
                format!("{host}:{port}")
            } else {
                name
            },
            proto,
            host,
            port,
            raw: raw.to_string(),
            uuid: String::new(),
            password: String::new(),
            method: String::new(),
            alter_id: 0,
            scy: "auto".into(),
            plugin: String::new(),
            plugin_opts: String::new(),
            net: "tcp".into(),
            path: String::new(),
            header_host: String::new(),
            service_name: String::new(),
            security: "none".into(),
            sni: String::new(),
            alpn: Vec::new(),
            fp: String::new(),
            pbk: String::new(),
            sid: String::new(),
            spx: String::new(),
            flow: String::new(),
            allow_insecure: false,
            obfs: String::new(),
            obfs_password: String::new(),
            up_mbps: 0,
            down_mbps: 0,
        }
    }

    pub fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// true when the parameters look complete enough to build a working outbound
    pub fn is_routable(&self) -> bool {
        if self.host.is_empty() || self.port == 0 {
            return false;
        }
        match self.proto {
            Proto::Vless | Proto::Vmess => !self.uuid.is_empty(),
            Proto::Trojan | Proto::Hysteria2 => !self.password.is_empty(),
            Proto::Ss => !self.method.is_empty() && !self.password.is_empty(),
            Proto::Tuic => !self.uuid.is_empty() && !self.password.is_empty(),
        }
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn b64_decode_any(s: &str) -> Result<Vec<u8>, ParseError> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_' || *c == '-' || *c == '_')
        .collect();
    let candidates: [&base64::engine::GeneralPurpose; 4] =
        [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD];
    // normalise url-safe into standard, then try padded / unpadded
    let normalised = cleaned.replace('-', "+").replace('_', "/");
    for eng in candidates {
        if let Ok(v) = eng.decode(&normalised) {
            return Ok(v);
        }
    }
    Err(ParseError::Base64)
}

fn split_scheme(s: &str) -> Option<(&str, &str)> {
    let idx = s.find("://")?;
    let scheme = &s[..idx];
    if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.') {
        return None;
    }
    Some((scheme, &s[idx + 3..]))
}

struct Parts<'a> {
    authority: &'a str,
    query: HashMap<String, String>,
    name: String,
}

fn split_parts(rest: &str) -> Parts<'_> {
    let (before_frag, frag) = match rest.find('#') {
        Some(i) => (&rest[..i], rest[i + 1..].to_string()),
        None => (rest, String::new()),
    };
    let (authority, query) = match before_frag.find('?') {
        Some(i) => (&before_frag[..i], &before_frag[i + 1..]),
        None => (before_frag, ""),
    };
    let mut q = HashMap::new();
    for kv in query.split('&').filter(|x| !x.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        q.insert(pct_decode(k).to_ascii_lowercase(), pct_decode(v));
    }
    Parts { authority, query: q, name: pct_decode(frag.trim()) }
}

fn split_hostport(hp: &str) -> Result<(String, u16), ParseError> {
    let hp = hp.trim();
    if let Some(rest) = hp.strip_prefix('[') {
        let end = rest.find(']').ok_or(ParseError::BadHost)?;
        let host = rest[..end].to_string();
        let tail = &rest[end + 1..];
        let port = tail
            .strip_prefix(':')
            .ok_or(ParseError::BadPort)?
            .parse::<u16>()
            .map_err(|_| ParseError::BadPort)?;
        return Ok((host, port));
    }
    let (host, port) = hp.rsplit_once(':').ok_or(ParseError::BadPort)?;
    if host.is_empty() {
        return Err(ParseError::BadHost);
    }
    let port = port.parse::<u16>().map_err(|_| ParseError::BadPort)?;
    Ok((host.to_string(), port))
}

fn split_userinfo(authority: &str) -> (Option<&str>, &str) {
    match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    }
}

fn q<'a>(p: &'a Parts, keys: &[&str]) -> Option<&'a String> {
    keys.iter().find_map(|k| p.query.get(*k))
}

fn q_bool(p: &Parts, keys: &[&str]) -> bool {
    q(p, keys)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes"))
        .unwrap_or(false)
}

fn apply_stream(n: &mut Node, p: &Parts) {
    if let Some(net) = q(p, &["type", "net", "network"]) {
        if !net.is_empty() {
            n.net = net.to_ascii_lowercase();
        }
    }
    if let Some(path) = q(p, &["path"]) {
        n.path = path.clone();
    }
    if let Some(host) = q(p, &["host"]) {
        n.header_host = host.clone();
    }
    if let Some(sn) = q(p, &["servicename", "serviceName"]) {
        n.service_name = sn.clone();
    }
    if let Some(sec) = q(p, &["security", "tls"]) {
        if !sec.is_empty() {
            n.security = sec.to_ascii_lowercase();
        }
    }
    if let Some(sni) = q(p, &["sni", "peer", "servername", "server_name"]) {
        n.sni = sni.clone();
    }
    if let Some(alpn) = q(p, &["alpn"]) {
        n.alpn = alpn
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(fp) = q(p, &["fp", "fingerprint"]) {
        if !fp.eq_ignore_ascii_case("unsafe") {
            n.fp = fp.clone();
        }
    }
    if let Some(pbk) = q(p, &["pbk", "publickey", "public-key"]) {
        n.pbk = pbk.clone();
    }
    if let Some(sid) = q(p, &["sid", "shortid", "short-id"]) {
        n.sid = sid.clone();
    }
    if let Some(spx) = q(p, &["spx", "spiderx"]) {
        n.spx = spx.clone();
    }
    if let Some(flow) = q(p, &["flow"]) {
        n.flow = flow.clone();
    }
    n.allow_insecure = q_bool(p, &["allowinsecure", "allow_insecure", "insecure", "skip-cert-verify"]);
}

fn parse_vless(raw: &str, rest: &str) -> Result<Node, ParseError> {
    let p = split_parts(rest);
    let (userinfo, hp) = split_userinfo(p.authority);
    let uuid = userinfo.ok_or(ParseError::MissingCredential)?.to_string();
    let (host, port) = split_hostport(hp)?;
    let mut n = Node::base(raw, Proto::Vless, host, port, p.name.clone());
    n.uuid = uuid;
    n.security = "none".into();
    apply_stream(&mut n, &p);
    Ok(n)
}

fn parse_trojan(raw: &str, rest: &str) -> Result<Node, ParseError> {
    let p = split_parts(rest);
    let (userinfo, hp) = split_userinfo(p.authority);
    let password = pct_decode(userinfo.ok_or(ParseError::MissingCredential)?);
    let (host, port) = split_hostport(hp)?;
    let mut n = Node::base(raw, Proto::Trojan, host, port, p.name.clone());
    n.password = password;
    n.security = "tls".into();
    apply_stream(&mut n, &p);
    if n.security == "none" {
        n.security = "tls".into();
    }
    Ok(n)
}

fn parse_ss(raw: &str, rest: &str) -> Result<Node, ParseError> {
    let p = split_parts(rest);
    let mut n;
    let (userinfo, hp) = split_userinfo(p.authority);
    match userinfo {
        Some(u) => {
            // sip002: ss://base64(method:pass)@host:port, but many panels emit
            // the credentials in clear text — accept both forms.
            let decoded = match b64_decode_any(u) {
                Ok(d) => String::from_utf8_lossy(&d).into_owned(),
                Err(_) => pct_decode(u),
            };
            let creds = if decoded.contains(':') {
                decoded
            } else {
                pct_decode(u)
            };
            let (method, password) = creds.split_once(':').ok_or(ParseError::MissingCredential)?;
            let (host, port) = split_hostport(hp)?;
            n = Node::base(raw, Proto::Ss, host, port, p.name.clone());
            n.method = method.trim().to_string();
            n.password = password.to_string();
        }
        None => {
            // legacy: ss://base64(method:pass@host:port)#name
            let decoded = b64_decode_any(p.authority).map_err(|_| ParseError::Malformed)?;
            let all = String::from_utf8_lossy(&decoded).into_owned();
            let (creds, hp) = all.rsplit_once('@').ok_or(ParseError::Malformed)?;
            let (method, password) = creds.split_once(':').ok_or(ParseError::MissingCredential)?;
            let (host, port) = split_hostport(hp)?;
            n = Node::base(raw, Proto::Ss, host, port, p.name.clone());
            n.method = method.trim().to_string();
            n.password = password.to_string();
        }
    }
    if let Some(plugin) = q(&p, &["plugin"]) {
        if !plugin.is_empty() {
            let (name, opts) = plugin.split_once(';').unwrap_or((plugin.as_str(), ""));
            n.plugin = name.trim().to_string();
            n.plugin_opts = opts.to_string();
        }
    }
    Ok(n)
}

fn parse_vmess(raw: &str, rest: &str) -> Result<Node, ParseError> {
    // vmess://base64(json)   the JSON may be followed by #name in some exporters
    let body = rest.split('#').next().unwrap_or("");
    let decoded = b64_decode_any(body).map_err(|_| ParseError::Base64)?;
    let text = String::from_utf8_lossy(&decoded);
    let v: serde_json::Value =
        serde_json::from_str(text.trim()).map_err(|e| ParseError::Json(e.to_string()))?;
    let get = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let port_s = v
        .get("port")
        .map(|x| match x {
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::String(s) => s.clone(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let host = get("add");
    let port: u16 = port_s.trim().parse().map_err(|_| ParseError::BadPort)?;
    let name = get("ps");
    let mut n = Node::base(raw, Proto::Vmess, host, port, name);
    n.uuid = get("id");
    n.alter_id = get("aid").parse().unwrap_or(0);
    if !get("scy").is_empty() {
        n.scy = get("scy");
    }
    if !get("net").is_empty() {
        n.net = get("net").to_ascii_lowercase();
    }
    n.path = get("path");
    n.header_host = get("host");
    n.service_name = get("path");
    n.sni = get("sni");
    if !get("alpn").is_empty() {
        n.alpn = get("alpn")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if get("tls").eq_ignore_ascii_case("tls") || get("tls").eq_ignore_ascii_case("reality") {
        n.security = get("tls").to_ascii_lowercase();
    }
    if n.net == "h2" {
        n.path = get("path");
    }
    Ok(n)
}

fn parse_hy2(raw: &str, rest: &str) -> Result<Node, ParseError> {
    let p = split_parts(rest);
    let (userinfo, hp) = split_userinfo(p.authority);
    let password = pct_decode(userinfo.ok_or(ParseError::MissingCredential)?);
    let (host, port) = split_hostport(hp)?;
    let mut n = Node::base(raw, Proto::Hysteria2, host, port, p.name.clone());
    n.password = password;
    n.security = "tls".into();
    if let Some(sni) = q(&p, &["sni", "peer", "servername"]) {
        n.sni = sni.clone();
    }
    n.allow_insecure = q_bool(&p, &["insecure", "allowinsecure", "skip-cert-verify"]);
    if let Some(o) = q(&p, &["obfs"]) {
        n.obfs = o.clone();
    }
    if let Some(o) = q(&p, &["obfs-password", "obfspassword"]) {
        n.obfs_password = o.clone();
    }
    if let Some(v) = q(&p, &["upmbps", "up"]) {
        n.up_mbps = v.parse().unwrap_or(0);
    }
    if let Some(v) = q(&p, &["downmbps", "down"]) {
        n.down_mbps = v.parse().unwrap_or(0);
    }
    Ok(n)
}

fn parse_tuic(raw: &str, rest: &str) -> Result<Node, ParseError> {
    let p = split_parts(rest);
    let (userinfo, hp) = split_userinfo(p.authority);
    let creds = pct_decode(userinfo.ok_or(ParseError::MissingCredential)?);
    let (uuid, password) = creds.split_once(':').unwrap_or((creds.as_str(), ""));
    let (host, port) = split_hostport(hp)?;
    let mut n = Node::base(raw, Proto::Tuic, host, port, p.name.clone());
    n.uuid = uuid.to_string();
    n.password = password.to_string();
    n.security = "tls".into();
    if let Some(sni) = q(&p, &["sni", "peer"]) {
        n.sni = sni.clone();
    }
    n.allow_insecure = q_bool(&p, &["allowinsecure", "insecure", "skip-cert-verify"]);
    if let Some(alpn) = q(&p, &["alpn"]) {
        n.alpn = alpn.split(',').map(|s| s.trim().to_string()).collect();
    }
    Ok(n)
}

pub fn parse_uri(raw: &str) -> Result<Node, ParseError> {
    let s = raw.trim();
    let (scheme, rest) = split_scheme(s).ok_or(ParseError::NoScheme)?;
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless(s, rest),
        "vmess" => parse_vmess(s, rest),
        "trojan" | "trojan-go" => parse_trojan(s, rest),
        "ss" => parse_ss(s, rest),
        "hysteria2" | "hy2" => parse_hy2(s, rest),
        "tuic" => parse_tuic(s, rest),
        other => Err(ParseError::Unsupported(other.to_string())),
    }
}

#[derive(Debug, Default)]
pub struct SubStats {
    pub total_lines: usize,
    pub parsed: usize,
    pub failed: usize,
    pub per_proto: Vec<(String, usize)>,
}

/// Decode a subscription body: plain newline list or one line of base64.
pub fn decode_subscription(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes).into_owned();
    let first = text.trim();
    if first.contains("://") {
        return text;
    }
    match b64_decode_any(first) {
        Ok(v) => String::from_utf8_lossy(&v).into_owned(),
        Err(_) => text,
    }
}

pub fn parse_subscription(bytes: &[u8]) -> (Vec<Node>, SubStats) {
    let text = decode_subscription(bytes);
    let mut nodes = Vec::new();
    let mut stats = SubStats::default();
    let mut map: HashMap<&'static str, usize> = HashMap::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        stats.total_lines += 1;
        match parse_uri(l) {
            Ok(mut n) => {
                if !n.is_routable() {
                    stats.failed += 1;
                    continue;
                }
                n.name = sanitize_name(&n.name);
                *map.entry(n.proto.label()).or_insert(0) += 1;
                nodes.push(n);
                stats.parsed += 1;
            }
            Err(_) => stats.failed += 1,
        }
    }
    let mut per: Vec<(String, usize)> = map.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    per.sort_by(|a, b| b.1.cmp(&a.1));
    stats.per_proto = per;
    (nodes, stats)
}

pub fn sanitize_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) {
                ' '
            } else if c == '|' || c == '"' {
                ','
            } else {
                c
            }
        })
        .collect();
    let t = cleaned.trim();
    if t.is_empty() {
        "node".to_string()
    } else {
        t.chars().take(48).collect()
    }
}

/// Make display names unique inside one profile (mihomo/xray both reject dup tags).
pub fn dedupe_names(nodes: &mut [Node]) {
    let mut seen: HashMap<String, usize> = HashMap::new();
    for n in nodes.iter_mut() {
        let base = n.name.clone();
        let c = seen.entry(base.clone()).or_insert(0);
        *c += 1;
        if *c > 1 {
            n.name = format!("{} {}", base, *c);
        }
    }
}
