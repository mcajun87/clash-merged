// v2rayN 风格的内核层：订阅里的节点链接原样交给 sing-box，不做 Clash 语义转换。
// 纯逻辑，不依赖 tauri / 进程，便于单测。

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value, json};

const SUPPORTED: &[&str] = &[
    "vmess", "vless", "trojan", "ss", "hysteria2", "hy2", "tuic", "wireguard",
];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UriNode {
    pub name: String,
    pub link: String,
    pub scheme: String,
}

fn base64_decode(input: &str) -> Option<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let trimmed = cleaned.trim_end_matches('=');
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(trimmed.as_bytes()) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

fn decode_component(input: &str) -> String {
    percent_decode_str(input).decode_utf8_lossy().to_string()
}

/// 控制字符会让 YAML / JSON 解析直接失败，名称里一律去掉。
fn clean(input: &str) -> String {
    input
        .chars()
        .filter(|c| {
            let code = *c as u32;
            !(code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code))
        })
        .collect()
}

fn fragment_name(link: &str) -> Option<String> {
    let (_, fragment) = link.split_once('#')?;
    let name = clean(&decode_component(fragment));
    if name.trim().is_empty() { None } else { Some(name) }
}

fn split_url(link: &str) -> Option<(&str, &str, &str, &str)> {
    // scheme, userinfo, host, port 之外的 query 单独返回
    let (scheme, rest) = link.split_once("://")?;
    let body = rest.split('#').next().unwrap_or(rest);
    let (main, _query) = match body.split_once('?') {
        Some((main, query)) => (main, query),
        None => (body, ""),
    };
    let (userinfo, hostport) = match main.rsplit_once('@') {
        Some((user, host)) => (user, host),
        None => ("", main),
    };
    let (host, port) = hostport.rsplit_once(':')?;
    Some((scheme, userinfo, host, port))
}

struct Query<'a>(&'a str);

impl<'a> Query<'a> {
    fn get(&self, key: &str) -> Option<String> {
        for pair in self.0.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k.eq_ignore_ascii_case(key) {
                return Some(clean(&decode_component(v)));
            }
        }
        None
    }

    #[allow(dead_code)]
    fn raw(&self, key: &str) -> Option<String> {
        for pair in self.0.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k.eq_ignore_ascii_case(key) {
                return Some(v.to_string());
            }
        }
        None
    }

    fn flag(&self, key: &str) -> bool {
        matches!(
            self.get(key).unwrap_or_default().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    }
}

fn tls_of(query: &Query, force: bool) -> Option<Value> {
    let security = query.get("security").unwrap_or_default().to_ascii_lowercase();
    if !force && security != "tls" && security != "reality" && security != "xtls" {
        return None;
    }
    let mut tls = Map::new();
    tls.insert("enabled".into(), Value::Bool(true));
    let sni = query.get("sni").unwrap_or_default();
    let host = query.get("host").unwrap_or_default();
    let server_name = if sni.is_empty() { host } else { sni };
    if !server_name.is_empty() {
        tls.insert("server_name".into(), Value::String(server_name));
    }
    if query.flag("insecure") || query.flag("allowInsecure") || query.flag("allow_insecure") {
        tls.insert("insecure".into(), Value::Bool(true));
    }
    if let Some(alpn) = query.get("alpn") {
        let list: Vec<Value> = alpn
            .split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .map(Value::String)
            .collect();
        if !list.is_empty() {
            tls.insert("alpn".into(), Value::Array(list));
        }
    }
    let fingerprint = query.get("fp").unwrap_or_default();
    if !fingerprint.is_empty() && fingerprint != "unsafe" {
        tls.insert(
            "utls".into(),
            json!({ "enabled": true, "fingerprint": fingerprint }),
        );
    }
    if security == "reality" {
        let public_key = query.get("pbk").unwrap_or_default();
        if public_key.is_empty() {
            return None;
        }
        // reality 必须有固定指纹，缺省用 chrome
        tls.entry("utls".to_string()).or_insert(json!({
            "enabled": true,
            "fingerprint": if fingerprint.is_empty() { "chrome".to_string() } else { fingerprint.clone() }
        }));
        tls.insert(
            "reality".into(),
            json!({
                "enabled": true,
                "public_key": public_key,
                "short_id": query.get("sid").unwrap_or_default(),
            }),
        );
    }
    Some(Value::Object(tls))
}

fn transport_of(query: &Query) -> Option<Value> {
    let network = query.get("type").unwrap_or_default().to_ascii_lowercase();
    match network.as_str() {
        "ws" => {
            let mut transport = Map::new();
            transport.insert("type".into(), Value::String("ws".into()));
            let path = query.get("path").unwrap_or_default();
            transport.insert(
                "path".into(),
                Value::String(if path.is_empty() { "/".into() } else { path }),
            );
            let host = query.get("host").unwrap_or_default();
            if !host.is_empty() {
                transport.insert("headers".into(), json!({ "Host": host }));
            }
            Some(Value::Object(transport))
        }
        "grpc" => {
            let service = query
                .get("serviceName")
                .filter(|s| !s.is_empty())
                .or_else(|| query.get("path"))
                .unwrap_or_default();
            Some(json!({ "type": "grpc", "service_name": service }))
        }
        "http" | "h2" => {
            let host = query.get("host").unwrap_or_default();
            let path = query.get("path").unwrap_or_default();
            Some(json!({
                "type": "http",
                "host": if host.is_empty() { Vec::<String>::new() } else { vec![host] },
                "path": if path.is_empty() { "/".to_string() } else { path },
            }))
        }
        _ => None,
    }
}

fn parse_port(raw: &str) -> Option<u16> {
    raw.trim().parse::<u16>().ok()
}

fn outbound_vmess(link: &str) -> Result<Value, String> {
    let payload = link.strip_prefix("vmess://").ok_or("not vmess")?;
    let text = base64_decode(payload).ok_or("vmess payload is not base64")?;
    let value: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    let object = value.as_object().ok_or("vmess payload is not an object")?;
    let server = object.get("add").and_then(|v| v.as_str()).unwrap_or_default();
    let port = object
        .get("port")
        .and_then(|v| v.as_str().map(|s| s.to_string()).or_else(|| v.as_u64().map(|n| n.to_string())))
        .and_then(|s| parse_port(&s))
        .ok_or("vmess port invalid")?;
    let uuid = object.get("id").and_then(|v| v.as_str()).unwrap_or_default();
    if server.is_empty() || uuid.is_empty() {
        return Err("vmess missing server/uuid".into());
    }
    let mut out = Map::new();
    out.insert("type".into(), Value::String("vmess".into()));
    out.insert("server".into(), Value::String(clean(server)));
    out.insert("server_port".into(), Value::Number(port.into()));
    out.insert("uuid".into(), Value::String(uuid.to_string()));
    let alter_id = object
        .get("aid")
        .and_then(|v| v.as_str().map(|s| s.to_string()).or_else(|| v.as_u64().map(|n| n.to_string())))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    out.insert("alter_id".into(), Value::Number(alter_id.into()));
    let security = object.get("scy").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    out.insert(
        "security".into(),
        Value::String(security.unwrap_or("auto").to_string()),
    );

    let net = object.get("net").and_then(|v| v.as_str()).unwrap_or("tcp");
    let mut query = String::new();
    let host = object.get("host").and_then(|v| v.as_str()).unwrap_or_default();
    let path = object.get("path").and_then(|v| v.as_str()).unwrap_or_default();
    let sni = object.get("sni").and_then(|v| v.as_str()).unwrap_or_default();
    let alpn = object.get("alpn").and_then(|v| v.as_str()).unwrap_or_default();
    if !host.is_empty() {
        query.push_str(&format!("&host={host}"));
    }
    if !path.is_empty() {
        query.push_str(&format!("&path={path}"));
    }
    if !sni.is_empty() {
        query.push_str(&format!("&sni={sni}"));
    }
    if !alpn.is_empty() {
        query.push_str(&format!("&alpn={alpn}"));
    }
    if object.get("tls").and_then(|v| v.as_str()).unwrap_or("") == "tls" {
        query.push_str("&security=tls");
    }
    let q = Query(&query);
    if matches!(net, "ws" | "grpc" | "http" | "h2") {
        out.insert(
            "transport".into(),
            transport_of(&q).unwrap_or(Value::Null),
        );
        if out.get("transport") == Some(&Value::Null) {
            out.remove("transport");
        }
    }
    if let Some(tls) = tls_of(&q, false) {
        out.insert("tls".into(), tls);
    }
    Ok(Value::Object(out))
}

fn outbound_url(link: &str) -> Result<Value, String> {
    let (scheme, userinfo, host, port_raw) = split_url(link).ok_or("bad url")?;
    let lower = scheme.to_ascii_lowercase();
    let host = clean(&decode_component(host));
    let port = parse_port(port_raw).ok_or("bad port")?;
    let body = link.split('#').next().unwrap_or(link);
    let query_raw = body.split_once('?').map(|(_, q)| q).unwrap_or("");
    let query = Query(query_raw);
    let user = clean(&decode_component(userinfo));
    if host.is_empty() {
        return Err("bad host".into());
    }
    match lower.as_str() {
        "vless" => {
            let uuid = user.split(':').next().unwrap_or("").to_string();
            if uuid.is_empty() {
                return Err("vless missing uuid".into());
            }
            let mut out = Map::new();
            out.insert("type".into(), Value::String("vless".into()));
            out.insert("server".into(), Value::String(host));
            out.insert("server_port".into(), Value::Number(port.into()));
            out.insert("uuid".into(), Value::String(uuid));
            if let Some(flow) = query.get("flow").filter(|s| !s.is_empty()) {
                out.insert("flow".into(), Value::String(flow));
            }
            if let Some(packet) = query.get("packetEncoding").filter(|s| !s.is_empty()) {
                out.insert("packet_encoding".into(), Value::String(packet));
            }
            if let Some(tls) = tls_of(&query, false) {
                out.insert("tls".into(), tls);
            }
            if let Some(transport) = transport_of(&query) {
                out.insert("transport".into(), transport);
            }
            Ok(Value::Object(out))
        }
        "trojan" => {
            if user.is_empty() {
                return Err("trojan missing password".into());
            }
            let mut out = Map::new();
            out.insert("type".into(), Value::String("trojan".into()));
            out.insert("server".into(), Value::String(host));
            out.insert("server_port".into(), Value::Number(port.into()));
            out.insert("password".into(), Value::String(user));
            let tls = tls_of(&query, true).ok_or("trojan tls build failed")?;
            out.insert("tls".into(), tls);
            if let Some(transport) = transport_of(&query) {
                out.insert("transport".into(), transport);
            }
            Ok(Value::Object(out))
        }
        "ss" => shadowsocks(link),
        "hysteria2" | "hy2" => {
            if user.is_empty() {
                return Err("hysteria2 missing password".into());
            }
            let mut out = Map::new();
            out.insert("type".into(), Value::String("hysteria2".into()));
            out.insert("server".into(), Value::String(host));
            out.insert("server_port".into(), Value::Number(port.into()));
            out.insert("password".into(), Value::String(user));
            let mut tls = tls_of(&query, true).ok_or("hysteria2 tls build failed")?;
            if tls.get("server_name").is_none() {
                if let Some(name) = tls.as_object_mut() {
                    name.insert("server_name".into(), Value::String(String::new()));
                }
            }
            out.insert("tls".into(), tls);
            if let Some(obfs) = query.get("obfs").filter(|s| !s.is_empty()) {
                out.insert(
                    "obfs".into(),
                    json!({ "type": obfs, "password": query.get("obfs-password").unwrap_or_default() }),
                );
            }
            Ok(Value::Object(out))
        }
        "tuic" => {
            let uuid = user.split(':').next().unwrap_or("").to_string();
            let password = user.split_once(':').map(|(_, p)| p.to_string()).unwrap_or_default();
            if uuid.is_empty() {
                return Err("tuic missing uuid".into());
            }
            let mut out = Map::new();
            out.insert("type".into(), Value::String("tuic".into()));
            out.insert("server".into(), Value::String(host));
            out.insert("server_port".into(), Value::Number(port.into()));
            out.insert("uuid".into(), Value::String(uuid));
            out.insert("password".into(), Value::String(password));
            out.insert(
                "tls".into(),
                tls_of(&query, true).ok_or("tuic tls build failed")?,
            );
            Ok(Value::Object(out))
        }
        "wireguard" => {
            let private_key = user;
            let public_key = query.get("publickey").unwrap_or_default();
            let address = query
                .get("address")
                .unwrap_or_else(|| "10.0.0.2/32".to_string());
            if private_key.is_empty() || public_key.is_empty() {
                return Err("wireguard missing key".into());
            }
            let mut peers = Map::new();
            peers.insert("server".into(), Value::String(host));
            peers.insert("server_port".into(), Value::Number(port.into()));
            peers.insert("public_key".into(), Value::String(public_key));
            let endpoint = json!({
                "type": "wireguard",
                "tag": "proxy",
                "system": false,
                "address": [address],
                "private_key": private_key,
                "peers": [Value::Object(peers)],
            });
            Ok(endpoint)
        }
        _ => Err(format!("unsupported scheme: {lower}")),
    }
}

fn shadowsocks(link: &str) -> Result<Value, String> {
    let body = link[5..].split('#').next().unwrap_or("").split('?').next().unwrap_or("");
    let (method, password, host, port) = if let Some((main, hostport)) = body.rsplit_once('@') {
        let (method, password) = match main.split_once(':') {
            Some((method, password)) => (method.to_string(), password.to_string()),
            None => {
                let decoded = base64_decode(main).ok_or("ss userinfo is not base64")?;
                let (method, password) = decoded.split_once(':').ok_or("ss userinfo malformed")?;
                (method.to_string(), password.to_string())
            }
        };
        let (host, port) = hostport.rsplit_once(':').ok_or("ss host malformed")?;
        (method, password, host.to_string(), parse_port(port).ok_or("ss port invalid")?)
    } else {
        let decoded = base64_decode(body).ok_or("ss body is not base64")?;
        let (main, hostport) = decoded.rsplit_once('@').ok_or("ss body malformed")?;
        let (method, password) = main.split_once(':').ok_or("ss body malformed")?;
        let (host, port) = hostport.rsplit_once(':').ok_or("ss port malformed")?;
        (method.to_string(), password.to_string(), host.to_string(), parse_port(port).ok_or("ss port invalid")?)
    };
    if method.is_empty() {
        return Err("ss missing method".into());
    }
    let mut out = Map::new();
    out.insert("type".into(), Value::String("shadowsocks".into()));
    out.insert("server".into(), Value::String(clean(&decode_component(&host))));
    out.insert("server_port".into(), Value::Number(port.into()));
    out.insert("method".into(), Value::String(method));
    out.insert("password".into(), Value::String(password));
    Ok(Value::Object(out))
}

pub fn uri_outbound(link: &str) -> Result<Value, String> {
    let scheme = link
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .ok_or("not a link")?;
    match scheme.as_str() {
        "vmess" => outbound_vmess(link),
        "ss" => shadowsocks(link),
        _ => outbound_url(link),
    }
}

fn display_name(node_index: usize, link: &str) -> String {
    if let Some(name) = fragment_name(link) {
        return name;
    }
    let scheme = link.split("://").next().unwrap_or("node");
    match split_url(link) {
        Some((_, _, host, port)) => format!("{scheme}-{host}-{port}"),
        None => format!("{scheme}-{node_index}"),
    }
}

/// 订阅原文 -> 节点列表。支持 base64 包裹与裸 txt，一行一个链接。
pub fn parse_links(body: &str) -> Result<Vec<UriNode>, String> {
    let text = body.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err("订阅内容为空".into());
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = if compact.contains("://") {
        None
    } else {
        base64_decode(&compact).filter(|d| d.contains("://"))
    };
    let body = decoded.unwrap_or_else(|| text.to_string());
    let mut used: Vec<String> = Vec::new();
    let mut nodes = Vec::new();
    for (index, line) in body.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let scheme = match trimmed.split_once("://") {
            Some((scheme, _)) => scheme.to_ascii_lowercase(),
            None => continue,
        };
        if !SUPPORTED.contains(&scheme.as_str()) {
            continue;
        }
        let mut name = display_name(index, trimmed);
        if used.contains(&name) {
            let mut suffix = 2;
            loop {
                let candidate = format!("{name} {suffix}");
                if !used.contains(&candidate) {
                    name = candidate;
                    break;
                }
                suffix += 1;
            }
        }
        used.push(name.clone());
        nodes.push(UriNode {
            name,
            link: trimmed.to_string(),
            scheme,
        });
    }
    if nodes.is_empty() {
        return Err("没有可用的节点链接".into());
    }
    Ok(nodes)
}

/// 生成 sing-box 配置：只启用一个节点，本地开 socks 入站给 mihomo 当前端用。
pub fn singbox_config(node: &UriNode, socks_port: u16) -> Result<Value, String> {
    let mut outbound = uri_outbound(&node.link)?;
    if let Some(object) = outbound.as_object_mut() {
        object.insert("tag".into(), Value::String("proxy".into()));
    }
    let endpoint = outbound.get("type").and_then(|v| v.as_str()) == Some("wireguard");
    let mut config = json!({
        "log": { "level": "warn" },
        "inbounds": [{
            "type": "socks",
            "tag": "in",
            "listen": "127.0.0.1",
            "listen_port": socks_port,
            "sniff": true,
        }],
        "route": { "final": "proxy" },
    });
    if endpoint {
        config["endpoints"] = json!([outbound]);
    } else {
        config["outbounds"] = json!([outbound, { "type": "direct", "tag": "direct" }]);
    }
    Ok(config)
}

/// mihomo 侧只留一个 socks5 上游，所有路由 / TUN / 系统代理仍由 Verge 原本的逻辑负责。
pub fn mihomo_stub(socks_port: u16) -> String {
    format!(
        "mixed-port: 7890\n\
         mode: rule\n\
         log-level: info\n\
         proxies:\n\
         \x20 - name: \"v2core\"\n\
         \x20   type: socks5\n\
         \x20   server: 127.0.0.1\n\
         \x20   port: {socks_port}\n\
         \x20   udp: true\n\
         proxy-groups:\n\
         \x20 - name: \"节点选择\"\n\
         \x20   type: select\n\
         \x20   proxies: [\"v2core\"]\n\
         rules:\n\
         \x20 - MATCH,节点选择\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const HY2: &str = "hysteria2://pass@h.example.com:443?insecure=1&sni=www.bing.com&obfs=salamander&obfs-password=x#TW%7C1";
    const VLESS: &str = "vless://uuid-1@1.2.3.4:443?security=reality&sni=cdn.example.com&pbk=PUBKEY&sid=ab12&fp=chrome&type=grpc&serviceName=gs&flow=xtls-rprx-vision#V1";

    #[test]
    fn parse_base64_subscription_keeps_links() {
        let raw = [HY2, VLESS, "wireguard://x@1.2.3.4:1?x"].join("\n");
        let encoded = STANDARD.encode(raw.as_bytes());
        let nodes = parse_links(&encoded).expect("nodes");
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].scheme, "hysteria2");
        assert!(nodes[0].link.starts_with("hysteria2://"));
        assert_eq!(nodes[0].name, "TW|1");
    }

    #[test]
    fn duplicate_names_get_suffix() {
        let raw = [VLESS, VLESS].join("\n");
        let nodes = parse_links(&raw).expect("nodes");
        assert_eq!(nodes[0].name, "V1");
        assert_eq!(nodes[1].name, "V1 2");
    }

    #[test]
    fn hysteria2_outbound_keeps_insecure_and_obfs() {
        let out = uri_outbound(HY2).expect("hy2");
        assert_eq!(out["type"], "hysteria2");
        assert_eq!(out["tls"]["server_name"], "www.bing.com");
        assert_eq!(out["tls"]["insecure"], true);
        assert_eq!(out["obfs"]["type"], "salamander");
    }

    #[test]
    fn vless_reality_grpc_outbound() {
        let out = uri_outbound(VLESS).expect("vless");
        assert_eq!(out["type"], "vless");
        assert_eq!(out["flow"], "xtls-rprx-vision");
        assert_eq!(out["tls"]["reality"]["public_key"], "PUBKEY");
        assert_eq!(out["tls"]["reality"]["short_id"], "ab12");
        assert_eq!(out["transport"]["type"], "grpc");
        assert_eq!(out["transport"]["service_name"], "gs");
    }

    #[test]
    fn unsafe_fingerprint_is_dropped() {
        let link = "vless://u@a.example.com:443?security=tls&sni=a.example.com&fp=unsafe#A";
        let out = uri_outbound(link).expect("vless");
        assert!(out["tls"].get("utls").is_none());
    }

    #[test]
    fn ss_sip002_and_legacy() {
        let sip = format!("ss://{}@1.2.3.4:8388#SS1", STANDARD_NO_PAD.encode(b"aes-256-gcm:pw"));
        let out = uri_outbound(&sip).expect("ss");
        assert_eq!(out["method"], "aes-256-gcm");
        assert_eq!(out["password"], "pw");
        let legacy = format!("ss://{}#SS2", STANDARD_NO_PAD.encode(b"chacha20-ietf-poly1305:pw@5.6.7.8:9999"));
        let out = uri_outbound(&legacy).expect("ss legacy");
        assert_eq!(out["server"], "5.6.7.8");
        assert_eq!(out["server_port"], 9999);
    }

    #[test]
    fn config_is_valid_json_with_single_outbound() {
        let node = UriNode {
            name: "N".into(),
            link: HY2.into(),
            scheme: "hysteria2".into(),
        };
        let config = singbox_config(&node, 7919).expect("config");
        assert_eq!(config["inbounds"][0]["listen_port"], 7919);
        assert_eq!(config["outbounds"][0]["tag"], "proxy");
        assert_eq!(config["route"]["final"], "proxy");
    }

    #[test]
    fn control_characters_are_stripped() {
        let link = "vless://u@a.example.com:443?security=tls&sni=a.example.com#A\u{1}B";
        let nodes = parse_links(link).expect("nodes");
        assert_eq!(nodes[0].name, "AB");
    }

    #[test]
    fn stub_profile_points_at_socks_port() {
        let stub = mihomo_stub(7919);
        assert!(stub.contains("port: 7919"));
        assert!(stub.contains("type: socks5"));
    }
}
