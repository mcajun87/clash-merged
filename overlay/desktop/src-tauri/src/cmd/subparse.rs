// 订阅与节点链接解析：纯逻辑，不依赖 tauri。
// 支持 v2rayN 默认的 plain txt（一行一个链接）、整包 Base64、以及 sing-box JSON 的常见 outbound。

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq)]
pub struct ProxyNode {
    pub name: String,
    pub kind: String,
    pub fields: Map<String, Value>,
}


fn string(value: impl Into<String>) -> Value {
    Value::String(value.into())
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

/// `scheme://userinfo@host:port?query#name`
struct ParsedUrl {
    userinfo: String,
    host: String,
    port: u16,
    query: Vec<(String, String)>,
    name: String,
}

fn parse_url(link: &str) -> Option<ParsedUrl> {
    let (_scheme, rest) = link.split_once("://")?;
    let (rest, name) = match rest.split_once('#') {
        Some((body, fragment)) => (body, decode_component(fragment)),
        None => (rest, String::new()),
    };
    let (main, query) = match rest.split_once('?') {
        Some((body, query)) => (body, query),
        None => (rest, ""),
    };
    let (userinfo, hostport) = match main.rsplit_once('@') {
        Some((user, host)) => (decode_component(user), host),
        None => (String::new(), main),
    };
    let (host, port) = hostport.rsplit_once(':')?;
    let query = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((decode_component(key), decode_component(value)))
        })
        .collect();
    Some(ParsedUrl {
        userinfo,
        host: decode_component(host),
        port: port.parse().ok()?,
        query,
        name,
    })
}

fn query_value<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn display_name(given: String, kind: &str, host: &str, port: u16) -> String {
    if given.trim().is_empty() {
        format!("{kind}-{host}-{port}")
    } else {
        given
    }
}

fn ws_opts(query: &[(String, String)]) -> Option<Value> {
    let path = query_value(query, "path")?;
    let mut opts = Map::new();
    opts.insert("path".into(), string(path));
    if let Some(host) = query_value(query, "host") {
        if !host.is_empty() {
            let mut headers = Map::new();
            headers.insert("Host".into(), string(host));
            opts.insert("headers".into(), Value::Object(headers));
        }
    }
    Some(Value::Object(opts))
}

fn parse_vmess(link: &str) -> Option<ProxyNode> {
    let payload = link.strip_prefix("vmess://")?;
    let json = base64_decode(payload)?;
    let value: Value = serde_json::from_str(&json).ok()?;
    let object = value.as_object()?;
    let host = object.get("add")?.as_str()?.to_string();
    let port = object
        .get("port")
        .and_then(|v| v.as_str().map(|s| s.to_string()).or_else(|| v.as_u64().map(|n| n.to_string())))
        .and_then(|s| s.parse::<u16>().ok())?;
    let uuid = object.get("id")?.as_str()?.to_string();
    let name = object.get("ps").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut fields = Map::new();
    fields.insert("name".into(), string(display_name(name, "vmess", &host, port)));
    fields.insert("type".into(), string("vmess"));
    fields.insert("server".into(), string(host.clone()));
    fields.insert("port".into(), Value::Number(port.into()));
    fields.insert("uuid".into(), string(uuid));
    let alter_id = object
        .get("aid")
        .and_then(|v| v.as_str().map(|s| s.to_string()).or_else(|| v.as_u64().map(|n| n.to_string())))
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    fields.insert("alterId".into(), Value::Number(alter_id.into()));
    let cipher = object.get("scy").and_then(|v| v.as_str()).unwrap_or("");
    fields.insert("cipher".into(), string(if cipher.is_empty() { "auto" } else { cipher }));
    fields.insert("udp".into(), Value::Bool(true));
    if object.get("tls").and_then(|v| v.as_str()).unwrap_or("") == "tls" {
        fields.insert("tls".into(), Value::Bool(true));
    }
    if let Some(sni) = object.get("sni").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        fields.insert("servername".into(), string(sni));
    }
    if let Some(fp) = object.get("fp").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        fields.insert("client-fingerprint".into(), string(fp));
    }
    let network = object.get("net").and_then(|v| v.as_str()).unwrap_or("tcp");
    fields.insert("network".into(), string(network));
    if network == "ws" {
        let mut opts = Map::new();
        if let Some(path) = object.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            opts.insert("path".into(), string(path));
        }
        if let Some(host) = object.get("host").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            let mut headers = Map::new();
            headers.insert("Host".into(), string(host));
            opts.insert("headers".into(), Value::Object(headers));
        }
        if !opts.is_empty() {
            fields.insert("ws-opts".into(), Value::Object(opts));
        }
    }
    Some(ProxyNode {
        name: fields["name"].as_str().unwrap_or_default().to_string(),
        kind: "vmess".into(),
        fields,
    })
}

fn parse_vless(link: &str) -> Option<ProxyNode> {
    let url = parse_url(link)?;
    let mut fields = Map::new();
    let name = display_name(url.name, "vless", &url.host, url.port);
    fields.insert("name".into(), string(name.clone()));
    fields.insert("type".into(), string("vless"));
    fields.insert("server".into(), string(url.host.clone()));
    fields.insert("port".into(), Value::Number(url.port.into()));
    fields.insert("uuid".into(), string(url.userinfo.split(':').next().unwrap_or("")));
    fields.insert("udp".into(), Value::Bool(true));
    if let Some(flow) = query_value(&url.query, "flow").filter(|s| !s.is_empty()) {
        fields.insert("flow".into(), string(flow));
    }
    let security = query_value(&url.query, "security").unwrap_or("none");
    if security == "tls" || security == "reality" {
        fields.insert("tls".into(), Value::Bool(true));
        if let Some(sni) = query_value(&url.query, "sni").filter(|s| !s.is_empty()) {
            fields.insert("servername".into(), string(sni));
        }
    }
    if security == "reality" {
        let mut reality = Map::new();
        if let Some(pbk) = query_value(&url.query, "pbk").filter(|s| !s.is_empty()) {
            reality.insert("public-key".into(), string(pbk));
        }
        if let Some(sid) = query_value(&url.query, "sid").filter(|s| !s.is_empty()) {
            reality.insert("short-id".into(), string(sid));
        }
        if !reality.is_empty() {
            fields.insert("reality-opts".into(), Value::Object(reality));
        }
    }
    if let Some(fp) = query_value(&url.query, "fp").filter(|s| !s.is_empty()) {
        fields.insert("client-fingerprint".into(), string(fp));
    }
    let network = query_value(&url.query, "type").unwrap_or("tcp");
    fields.insert("network".into(), string(network));
    if network == "ws" {
        if let Some(opts) = ws_opts(&url.query) {
            fields.insert("ws-opts".into(), opts);
        }
    }
    Some(ProxyNode {
        name,
        kind: "vless".into(),
        fields,
    })
}

fn parse_trojan(link: &str) -> Option<ProxyNode> {
    let url = parse_url(link)?;
    let mut fields = Map::new();
    let name = display_name(url.name, "trojan", &url.host, url.port);
    fields.insert("name".into(), string(name.clone()));
    fields.insert("type".into(), string("trojan"));
    fields.insert("server".into(), string(url.host.clone()));
    fields.insert("port".into(), Value::Number(url.port.into()));
    fields.insert("password".into(), string(url.userinfo.clone()));
    fields.insert("udp".into(), Value::Bool(true));
    if let Some(sni) = query_value(&url.query, "sni")
        .or_else(|| query_value(&url.query, "peer"))
        .filter(|s| !s.is_empty())
    {
        fields.insert("sni".into(), string(sni));
    }
    let network = query_value(&url.query, "type").unwrap_or("tcp");
    fields.insert("network".into(), string(network));
    if network == "ws" {
        if let Some(opts) = ws_opts(&url.query) {
            fields.insert("ws-opts".into(), opts);
        }
    }
    Some(ProxyNode {
        name,
        kind: "trojan".into(),
        fields,
    })
}

fn parse_shadowsocks(link: &str) -> Option<ProxyNode> {
    let rest = link.strip_prefix("ss://")?;
    let (body, name) = match rest.split_once('#') {
        Some((body, fragment)) => (body, decode_component(fragment)),
        None => (rest, String::new()),
    };
    let body = body.split('?').next().unwrap_or(body);
    let (main, hostport) = match body.rsplit_once('@') {
        Some((main, hostport)) => (main.to_string(), hostport.to_string()),
        None => {
            // 老格式：整段 base64(method:pass@host:port)
            let decoded = base64_decode(body)?;
            let (main, hostport) = decoded.rsplit_once('@')?;
            (main.to_string(), hostport.to_string())
        }
    };
    let (method, password) = if let Some((method, password)) = main.split_once(':') {
        (method.to_string(), password.to_string())
    } else {
        let decoded = base64_decode(&main)?;
        let (method, password) = decoded.split_once(':')?;
        (method.to_string(), password.to_string())
    };
    let (host, port) = hostport.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let host = decode_component(host);
    let mut fields = Map::new();
    let name = display_name(name, "ss", &host, port);
    fields.insert("name".into(), string(name.clone()));
    fields.insert("type".into(), string("ss"));
    fields.insert("server".into(), string(host));
    fields.insert("port".into(), Value::Number(port.into()));
    fields.insert("cipher".into(), string(method));
    fields.insert("password".into(), string(password));
    fields.insert("udp".into(), Value::Bool(true));
    Some(ProxyNode {
        name,
        kind: "ss".into(),
        fields,
    })
}

fn parse_hysteria2(link: &str) -> Option<ProxyNode> {
    let url = parse_url(link)?;
    let mut fields = Map::new();
    let name = display_name(url.name, "hysteria2", &url.host, url.port);
    fields.insert("name".into(), string(name.clone()));
    fields.insert("type".into(), string("hysteria2"));
    fields.insert("server".into(), string(url.host.clone()));
    fields.insert("port".into(), Value::Number(url.port.into()));
    fields.insert("password".into(), string(url.userinfo.clone()));
    if let Some(sni) = query_value(&url.query, "sni").filter(|s| !s.is_empty()) {
        fields.insert("sni".into(), string(sni));
    }
    if query_value(&url.query, "insecure").unwrap_or("") == "1" {
        fields.insert("skip-cert-verify".into(), Value::Bool(true));
    }
    Some(ProxyNode {
        name,
        kind: "hysteria2".into(),
        fields,
    })
}

fn parse_tuic(link: &str) -> Option<ProxyNode> {
    let url = parse_url(link)?;
    let (uuid, password) = url.userinfo.split_once(':')?;
    let mut fields = Map::new();
    let name = display_name(url.name, "tuic", &url.host, url.port);
    fields.insert("name".into(), string(name.clone()));
    fields.insert("type".into(), string("tuic"));
    fields.insert("server".into(), string(url.host.clone()));
    fields.insert("port".into(), Value::Number(url.port.into()));
    fields.insert("uuid".into(), string(uuid));
    fields.insert("password".into(), string(password));
    if let Some(sni) = query_value(&url.query, "sni").filter(|s| !s.is_empty()) {
        fields.insert("sni".into(), string(sni));
    }
    if let Some(alpn) = query_value(&url.query, "alpn").filter(|s| !s.is_empty()) {
        fields.insert(
            "alpn".into(),
            Value::Array(alpn.split(',').map(|item| string(item)).collect()),
        );
    }
    Some(ProxyNode {
        name,
        kind: "tuic".into(),
        fields,
    })
}

fn parse_link(link: &str) -> Result<ProxyNode, String> {
    let trimmed = link.trim();
    let node = match trimmed.split_once("://").map(|(scheme, _)| scheme.to_ascii_lowercase()) {
        Some(scheme) => match scheme.as_str() {
            "vmess" => parse_vmess(trimmed),
            "vless" => parse_vless(trimmed),
            "trojan" => parse_trojan(trimmed),
            "ss" => parse_shadowsocks(trimmed),
            "hysteria2" | "hy2" => parse_hysteria2(trimmed),
            "tuic" => parse_tuic(trimmed),
            other => return Err(format!("不支持的协议: {other}")),
        },
        None => return Err("不是节点链接".into()),
    };
    node.ok_or_else(|| format!("无法解析: {}", trimmed.chars().take(48).collect::<String>()))
}

/// sing-box JSON：只取 vless / vmess / trojan / shadowsocks / hysteria2 / tuic 的 outbound。
fn parse_singbox(text: &str) -> Result<Vec<ProxyNode>, String> {
    let value: Value = serde_json::from_str(text).map_err(|error| format!("JSON 解析失败: {error}"))?;
    let outbounds = value
        .get("outbounds")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "没有 outbounds".to_string())?;
    let mut nodes = Vec::new();
    for outbound in outbounds {
        let object = match outbound.as_object() {
            Some(object) => object,
            None => continue,
        };
        let kind = object.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let mapped = match kind {
            "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2" | "tuic" => kind,
            _ => continue,
        };
        let server = object.get("server").and_then(|v| v.as_str()).unwrap_or("");
        let port = object.get("server_port").and_then(|v| v.as_u64()).unwrap_or(0);
        if server.is_empty() || port == 0 || port > u16::MAX as u64 {
            continue;
        }
        let tag = object.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        let mut fields = Map::new();
        let name = display_name(tag.to_string(), mapped, server, port as u16);
        fields.insert("name".into(), string(name.clone()));
        fields.insert("type".into(), string(mapped));
        fields.insert("server".into(), string(server));
        fields.insert("port".into(), Value::Number((port as u16).into()));
        for (from, to) in [
            ("uuid", "uuid"),
            ("password", "password"),
            ("method", "cipher"),
        ] {
            if let Some(value) = object.get(from).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                fields.insert(to.into(), string(value));
            }
        }
        if let Some(tls) = object.get("tls").and_then(|v| v.as_object()) {
            if tls.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
                fields.insert("tls".into(), Value::Bool(true));
            }
            if let Some(sni) = tls.get("server_name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                fields.insert("servername".into(), string(sni));
            }
        }
        fields.insert("udp".into(), Value::Bool(true));
        nodes.push(ProxyNode {
            name,
            kind: mapped.to_string(),
            fields,
        });
    }
    if nodes.is_empty() {
        return Err("outbounds 里没有可转换的节点".into());
    }
    Ok(nodes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceFormat {
    Txt,
    Base64,
    SingBox,
    ClashYaml,
}

#[derive(Debug, Clone)]
pub struct ParseOutcome {
    pub format: SourceFormat,
    pub nodes: Vec<ProxyNode>,
    pub skipped: Vec<String>,
}

fn looks_like_yaml(text: &str) -> bool {
    text.lines()
        .take(20)
        .any(|line| line.trim_start().starts_with("proxies:") || line.trim_start().starts_with("mixed-port:"))
}

/// 入口：raw 是订阅文件原文（txt / base64 / sing-box JSON / clash yaml）。
pub fn parse(raw: &str) -> Result<ParseOutcome, String> {
    let text = raw.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err("订阅内容为空".into());
    }
    if looks_like_yaml(text) {
        return Ok(ParseOutcome {
            format: SourceFormat::ClashYaml,
            nodes: Vec::new(),
            skipped: Vec::new(),
        });
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = if compact.is_empty() || compact.contains("://") {
        None
    } else {
        base64_decode(&compact).filter(|decoded| decoded.contains("://"))
    };
    let body = decoded.clone().unwrap_or_else(|| text.to_string());
    let format = if decoded.is_some() {
        SourceFormat::Base64
    } else if body.trim_start().starts_with('{') {
        SourceFormat::SingBox
    } else {
        SourceFormat::Txt
    };
    if format == SourceFormat::SingBox {
        return Ok(ParseOutcome {
            format,
            nodes: parse_singbox(&body)?,
            skipped: Vec::new(),
        });
    }
    let mut nodes = Vec::new();
    let mut skipped = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        match parse_link(trimmed) {
            Ok(node) => nodes.push(node),
            Err(error) => skipped.push(format!("{error} <- {trimmed}")),
        }
    }
    if nodes.is_empty() {
        return Err(if skipped.is_empty() {
            "没有可解析的节点".into()
        } else {
            skipped.join("; ")
        });
    }
    Ok(ParseOutcome {
        format,
        nodes,
        skipped,
    })
}


fn unique_name(name: &str, used: &mut Vec<String>) -> String {
    if !used.contains(&name.to_string()) {
        used.push(name.to_string());
        return name.to_string();
    }
    let mut index = 2;
    loop {
        let candidate = format!("{name} {index}");
        if !used.contains(&candidate) {
            used.push(candidate.clone());
            return candidate;
        }
        index += 1;
    }
}

/// 把任意订阅原文转成 mihomo 能吃的 profile（JSON 即合法 YAML）。
/// 已经是 Clash 配置或无法解析时原样返回，保证旧流程不受影响。
pub fn normalize_body(body: String) -> String {
    let outcome = match parse(&body) {
        Ok(outcome) => outcome,
        Err(_) => return body,
    };
    if outcome.format == SourceFormat::ClashYaml || outcome.nodes.is_empty() {
        return body;
    }
    if !outcome.skipped.is_empty() {
        log::warn!(
            "subscription: {} line(s) skipped while parsing",
            outcome.skipped.len()
        );
    }
    let mut used = Vec::new();
    let mut proxies = Vec::new();
    let mut names = Vec::new();
    for node in &outcome.nodes {
        let name = unique_name(&node.name, &mut used);
        let mut fields = node.fields.clone();
        fields.insert("name".into(), Value::String(name.clone()));
        proxies.push(Value::Object(fields));
        names.push(Value::String(name));
    }
    let mut select = vec![Value::String("自动选择".into())];
    select.extend(names.clone());
    let profile = serde_json::json!({
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "自动选择",
                "type": "url-test",
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
                "proxies": names
            },
            {
                "name": "节点选择",
                "type": "select",
                "proxies": select
            }
        ],
        "rules": [
            "GEOIP,CN,DIRECT",
            "MATCH,节点选择"
        ]
    });
    serde_json::to_string_pretty(&profile).unwrap_or(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VMESS: &str = "vmess://eyJ2IjoiMiIsInBzIjoiSEsiLCJhZGQiOiIxLjIuMy40IiwicG9ydCI6IjQ0MyIsImlkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwiYWlkIjoiMCIsInNjeSI6ImF1dG8iLCJuZXQiOiJ3cyIsInR5cGUiOiJub25lIiwiaG9zdCI6ImV4YW1wbGUuY29tIiwicGF0aCI6Ii9yYXkiLCJ0bHMiOiJ0bHMiLCJzbmkiOiJleGFtcGxlLmNvbSJ9";

    fn vmess_base64_of(json: &str) -> String {
        format!("vmess://{}", STANDARD_NO_PAD.encode(json.as_bytes()))
    }

    #[test]
    fn parses_vmess_json_payload() {
        let node = parse_link(VMESS).expect("vmess");
        assert_eq!(node.kind, "vmess");
        assert_eq!(node.fields["server"], "1.2.3.4");
        assert_eq!(node.fields["port"], 443);
        assert_eq!(node.fields["network"], "ws");
        assert_eq!(node.fields["tls"], true);
        assert_eq!(node.fields["ws-opts"]["headers"]["Host"], "example.com");
        assert_eq!(node.name, "HK");
    }

    #[test]
    fn parses_vless_reality() {
        let link = "vless://aaaa-bbbb@hv.example.com:8443?encryption=none&security=reality&sni=cdn.example.com&fp=chrome&pbk=PUBKEY&sid=ab12&type=ws&path=%2Fws&host=cdn.example.com&flow=xtls-rprx-vision#%E9%A6%96%E8%A5%BF";
        let node = parse_link(link).expect("vless");
        assert_eq!(node.fields["type"], "vless");
        assert_eq!(node.fields["uuid"], "aaaa-bbbb");
        assert_eq!(node.fields["servername"], "cdn.example.com");
        assert_eq!(node.fields["reality-opts"]["public-key"], "PUBKEY");
        assert_eq!(node.fields["ws-opts"]["path"], "/ws");
        assert_eq!(node.name, "首西");
    }

    #[test]
    fn parses_trojan_with_sni() {
        let node = parse_link("trojan://pass%40word@t.example.com:443?sni=t.example.com#T1").expect("trojan");
        assert_eq!(node.fields["password"], "pass@word");
        assert_eq!(node.fields["sni"], "t.example.com");
        assert_eq!(node.name, "T1");
    }

    #[test]
    fn parses_shadowsocks_sip002_and_legacy() {
        let sip = format!(
            "ss://{}@1.2.3.4:8388#SS1",
            STANDARD_NO_PAD.encode(b"aes-256-gcm:secret")
        );
        let node = parse_link(&sip).expect("ss sip002");
        assert_eq!(node.fields["cipher"], "aes-256-gcm");
        assert_eq!(node.fields["password"], "secret");
        assert_eq!(node.name, "SS1");

        let legacy = format!(
            "ss://{}#SS2",
            STANDARD_NO_PAD.encode(b"chacha20-ietf-poly1305:pw@5.6.7.8:9999")
        );
        let node = parse_link(&legacy).expect("ss legacy");
        assert_eq!(node.fields["server"], "5.6.7.8");
        assert_eq!(node.fields["port"], 9999);
        assert_eq!(node.name, "SS2");
    }

    #[test]
    fn parses_hysteria2_and_tuic() {
        let node = parse_link("hysteria2://auth@h.example.com:8443?sni=h.example.com&insecure=1#H2").expect("hy2");
        assert_eq!(node.fields["type"], "hysteria2");
        assert_eq!(node.fields["skip-cert-verify"], true);

        let node = parse_link("tuic://uuid-1:pass-1@t.example.com:443?sni=t.example.com&alpn=h3,h2#TUIC").expect("tuic");
        assert_eq!(node.fields["uuid"], "uuid-1");
        assert_eq!(node.fields["alpn"][0], "h3");
    }

    #[test]
    fn txt_with_mixed_lines_keeps_good_and_reports_bad() {
        let raw = "# comment\n\nvless://u@a.example.com:443?security=tls&sni=a.example.com#A\nssr://broken\n";
        let outcome = parse(raw).expect("txt");
        assert_eq!(outcome.format, SourceFormat::Txt);
        assert_eq!(outcome.nodes.len(), 1);
        assert_eq!(outcome.skipped.len(), 1);
        assert!(outcome.skipped[0].contains("ssr"));
    }

    #[test]
    fn base64_wrapped_txt_is_detected() {
        let raw = [VMESS, "trojan://pw@b.example.com:443#B"].join("\n");
        let encoded = STANDARD.encode(raw.as_bytes());
        let outcome = parse(&encoded).expect("base64");
        assert_eq!(outcome.format, SourceFormat::Base64);
        assert_eq!(outcome.nodes.len(), 2);
    }

    #[test]
    fn clash_yaml_is_passed_through() {
        let outcome = parse("mixed-port: 7890\nproxies:\n  - name: a\n    type: ss\n").expect("yaml");
        assert_eq!(outcome.format, SourceFormat::ClashYaml);
        assert!(outcome.nodes.is_empty());
    }

    #[test]
    fn singbox_outbounds_convert() {
        let raw = r#"{"outbounds":[{"type":"vless","tag":"N1","server":"1.2.3.4","server_port":443,"uuid":"u1","tls":{"enabled":true,"server_name":"x.example.com"}},{"type":"direct","tag":"direct"}]}"#;
        let outcome = parse(raw).expect("singbox");
        assert_eq!(outcome.format, SourceFormat::SingBox);
        assert_eq!(outcome.nodes.len(), 1);
        assert_eq!(outcome.nodes[0].fields["uuid"], "u1");
        assert_eq!(outcome.nodes[0].fields["servername"], "x.example.com");
    }

    #[test]
    fn empty_input_errors() {
        assert!(parse("   ").is_err());
    }

    #[test]
    fn base64_payload_helper_matches_vmess_fixture() {
        let decoded = base64_decode(VMESS.trim_start_matches("vmess://")).expect("decode");
        assert!(decoded.contains("\"ps\":\"HK\""));
        let rebuilt = vmess_base64_of(&decoded);
        assert_eq!(parse_link(&rebuilt).expect("rebuilt").kind, "vmess");
    }

    #[test]
    fn normalize_body_turns_txt_into_profile() {
        let raw = "vless://u@a.example.com:443?security=tls&sni=a.example.com#A\ntrojan://pw@b.example.com:443#A";
        let profile = normalize_body(raw.to_string());
        let value: Value = serde_json::from_str(&profile).expect("profile json");
        assert_eq!(value["proxies"].as_array().unwrap().len(), 2);
        assert_eq!(value["proxies"][1]["name"], "A 2");
        assert_eq!(value["proxy-groups"][1]["name"], "节点选择");
        assert_eq!(value["rules"][1], "MATCH,节点选择");
    }

    #[test]
    fn normalize_body_keeps_clash_yaml() {
        let raw = "mixed-port: 7890\nproxies:\n  - name: a\n    type: ss\n";
        assert_eq!(normalize_body(raw.to_string()), raw);
    }

    #[test]
    fn normalize_body_keeps_garbage() {
        let raw = "hello world";
        assert_eq!(normalize_body(raw.to_string()), raw);
    }
}
