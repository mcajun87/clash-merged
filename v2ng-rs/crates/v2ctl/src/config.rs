//! Xray-core client config generation from parsed URI + settings.
//!
//! Only vless / vmess / trojan / ss are emitted here; hysteria2 and tuic are
//! handed to the sidecar core (see `sidecar_outbound`).

use serde_json::{json, Value};

use crate::settings::Settings;
use crate::uri::{Node, Proto};

fn network_of(n: &Node) -> &str {
    match n.net.as_str() {
        "ws" => "ws",
        "grpc" => "grpc",
        "h2" | "http" => "h2",
        "httpupgrade" => "httpupgrade",
        "xhttp" | "splithttp" => "xhttp",
        "kcp" | "mkcp" => "kcp",
        "quic" => "quic",
        _ => "tcp",
    }
}

fn stream_settings(n: &Node, s: &Settings) -> Value {
    let net = network_of(n);
    let mut st = json!({ "network": net });

    match net {
        "ws" => {
            let mut ws = json!({ "path": if n.path.is_empty() { "/" } else { n.path.as_str() } });
            if !n.header_host.is_empty() {
                ws["headers"] = json!({ "Host": n.header_host });
            }
            st["wsSettings"] = ws;
        }
        "grpc" => {
            let svc = if !n.service_name.is_empty() {
                n.service_name.as_str()
            } else if !n.path.is_empty() {
                n.path.trim_start_matches('/')
            } else {
                ""
            };
            st["grpcSettings"] = json!({ "serviceName": svc });
        }
        "h2" => {
            let mut h2 = json!({ "path": if n.path.is_empty() { "/" } else { n.path.as_str() } });
            if !n.header_host.is_empty() {
                let hosts: Vec<&str> = n.header_host.split(',').map(|x| x.trim()).collect();
                h2["host"] = json!(hosts);
            }
            st["h2Settings"] = h2;
        }
        "httpupgrade" => {
            st["httpupgradeSettings"] = json!({
                "path": if n.path.is_empty() { "/" } else { n.path.as_str() },
                "host": n.header_host,
            });
        }
        "xhttp" => {
            st["xhttpSettings"] = json!({
                "path": if n.path.is_empty() { "/" } else { n.path.as_str() },
                "host": n.header_host,
                "mode": "auto",
            });
        }
        "tcp" => {
            if !n.header_host.is_empty() {
                st["tcpSettings"] = json!({
                    "header": {
                        "type": "http",
                        "request": { "headers": { "Host": [n.header_host] } }
                    }
                });
            }
        }
        _ => {}
    }

    if n.security == "reality" {
        st["security"] = json!("reality");
        st["realitySettings"] = json!({
            "serverName": if n.sni.is_empty() { n.host.as_str() } else { n.sni.as_str() },
            "fingerprint": if n.fp.is_empty() { "chrome" } else { n.fp.as_str() },
            "publicKey": n.pbk,
            "shortId": n.sid,
            "spiderX": if n.spx.is_empty() { "/" } else { n.spx.as_str() },
        });
        return st;
    }

    if n.security == "tls" || !n.sni.is_empty() {
        st["security"] = json!("tls");
        let mut tls = json!({
            "serverName": if n.sni.is_empty() { n.host.as_str() } else { n.sni.as_str() },
            "allowInsecure": n.allow_insecure || s.allow_insecure,
        });
        if !n.alpn.is_empty() {
            tls["alpn"] = json!(n.alpn);
        }
        if !n.fp.is_empty() {
            tls["fingerprint"] = json!(n.fp);
        }
        st["tlsSettings"] = tls;
    }

    st
}

pub fn outbound(n: &Node, s: &Settings) -> Result<Value, String> {
    if !n.proto.xray_native() {
        return Err(format!(
            "{} cannot run on xray-core, use sidecar",
            n.proto.label()
        ));
    }

    let base = json!({
        "tag": n.name,
        "streamSettings": stream_settings(n, s),
    });

    let mut ob = match n.proto {
        Proto::Vless => json!({
            "tag": n.name,
            "protocol": "vless",
            "settings": { "vnext": [{
                "address": n.host, "port": n.port,
                "users": [{
                    "id": n.uuid,
                    "encryption": "none",
                    "flow": n.flow,
                }]
            }]},
            "streamSettings": base["streamSettings"].clone(),
        }),
        Proto::Vmess => json!({
            "tag": n.name,
            "protocol": "vmess",
            "settings": { "vnext": [{
                "address": n.host, "port": n.port,
                "users": [{ "id": n.uuid, "alterId": n.alter_id, "security": n.scy }]
            }]},
            "streamSettings": base["streamSettings"].clone(),
        }),
        Proto::Trojan => json!({
            "tag": n.name,
            "protocol": "trojan",
            "settings": { "servers": [{
                "address": n.host, "port": n.port,
                "password": n.password,
            }]},
            "streamSettings": base["streamSettings"].clone(),
        }),
        Proto::Ss => {
            let mut server = json!({
                "address": n.host, "port": n.port,
                "method": n.method, "password": n.password,
            });
            if !n.plugin.is_empty() {
                let plugin_name = match n.plugin.as_str() {
                    "obfs-local" | "simple-obfs" | "obfs" => "obfs",
                    other => other,
                };
                server["plugin"] = json!(plugin_name);
                if !n.plugin_opts.is_empty() {
                    server["pluginOpts"] = json!(n.plugin_opts);
                }
            }
            json!({
                "tag": n.name,
                "protocol": "shadowsocks",
                "settings": { "servers": [server] },
                "streamSettings": { "network": "tcp" },
            })
        }
        _ => unreachable!(),
    };

    // Mux is only meaningful for the connection-based protocols
    if s.mux_enabled && matches!(n.proto, Proto::Vless | Proto::Vmess | Proto::Trojan) {
        ob["mux"] = json!({ "enabled": true, "concurrency": s.mux_concurrency });
    }
    Ok(ob)
}

pub fn sidecar_outbound(n: &Node) -> Value {
    match n.proto {
        Proto::Hysteria2 => json!({
            "type": "hysteria2",
            "tag": n.name,
            "server": n.host,
            "server_port": n.port,
            "password": n.password,
            "sni": if n.sni.is_empty() { n.host.as_str() } else { n.sni.as_str() },
            "insecure": n.allow_insecure,
            "obfs": n.obfs,
            "obfs_password": n.obfs_password,
            "up_mbps": n.up_mbps,
            "down_mbps": n.down_mbps,
        }),
        Proto::Tuic => json!({
            "type": "tuic",
            "tag": n.name,
            "server": n.host,
            "server_port": n.port,
            "uuid": n.uuid,
            "password": n.password,
            "sni": if n.sni.is_empty() { n.host.as_str() } else { n.sni.as_str() },
            "insecure": n.allow_insecure,
            "alpn": n.alpn,
        }),
        _ => Value::Null,
    }
}

fn dns_section(s: &Settings) -> Value {
    let mut servers: Vec<Value> = Vec::new();
    if s.local_dns {
        servers.push(json!({ "address": "127.0.0.1", "port": s.local_dns_port, "domains": ["."], "skipFallback": false }));
    } else if !s.vpn_dns.is_empty() {
        for ip in s.vpn_dns.split(',') {
            let ip = ip.trim();
            if !ip.is_empty() {
                servers.push(json!(ip));
            }
        }
    }
    if !s.domestic_dns.is_empty() {
        servers.push(json!({ "address": s.domestic_dns, "domains": ["geosite:cn", "geosite:private"], "expectIPs": ["geoip:cn"] }));
    }
    json!({ "servers": servers })
}

fn routing_section(s: &Settings) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    if s.rule_block_udp443 {
        rules.push(json!({ "type": "field", "network": "udp", "port": "443", "outboundTag": "block" }));
    }
    if s.rule_google_cn {
        rules.push(json!({ "type": "field", "domain": ["domain:googleapis.cn"], "outboundTag": "proxy" }));
    }
    if s.rule_bypass_lan_ip {
        rules.push(json!({ "type": "field", "ip": ["geoip:private"], "outboundTag": "direct" }));
    }
    if s.rule_bypass_lan_domain {
        rules.push(json!({ "type": "field", "domain": ["geosite:private"], "outboundTag": "direct" }));
    }
    if s.rule_bypass_cn_dns_ip {
        rules.push(json!({ "type": "field", "ip": ["223.5.5.5", "223.6.6.6", "2400:3200::1"], "outboundTag": "direct" }));
    }
    if s.rule_bypass_cn_dns_domain {
        rules.push(json!({ "type": "field", "domain": ["domain:alidns.com", "domain:doh.pub"], "outboundTag": "direct" }));
    }
    for r in &s.custom_rules {
        if !r.enabled || r.domains.trim().is_empty() {
            continue;
        }
        let tag = match r.outbound.as_str() {
            "direct" => "direct",
            "block" => "block",
            _ => "proxy",
        };
        let list: Vec<String> = r.domains.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
        rules.push(json!({ "type": "field", "domain": list, "outboundTag": tag }));
    }
    if s.rule_bypass_cn_ip {
        rules.push(json!({ "type": "field", "ip": ["geoip:cn"], "outboundTag": "direct" }));
    }
    if s.rule_bypass_cn_domain {
        rules.push(json!({ "type": "field", "domain": ["geosite:cn"], "outboundTag": "direct" }));
    }
    rules.push(json!({ "type": "field", "network": "tcp,udp", "outboundTag": "proxy" }));

    json!({ "domainStrategy": s.domain_strategy, "rules": rules })
}

pub fn build_config(node: &Node, s: &Settings) -> Result<Value, String> {
    let ob = outbound(node, s)?;
    let mut proxy = ob;
    proxy["tag"] = json!("proxy");

    let mut socks_in = json!({
        "tag": "socks-in",
        "listen": if s.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
        "port": s.local_port,
        "protocol": "socks",
        "settings": {
            "auth": if s.proxy_user.is_empty() { json!("noauth") } else { json!("password") },
            "udp": s.socks_udp,
        },
        "sniffing": {
            "enabled": s.traffic_probe,
            "destOverride": ["http", "tls", "quic"],
            "routeOnly": s.route_only,
        },
    });
    if !s.proxy_user.is_empty() {
        socks_in["settings"]["accounts"] = json!([{ "user": s.proxy_user, "pass": s.proxy_pass }]);
    }

    let mut http_in = json!({
        "tag": "http-in",
        "listen": if s.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
        "port": s.local_port + 1,
        "protocol": "http",
        "sniffing": { "enabled": s.traffic_probe, "destOverride": ["http", "tls"], "routeOnly": s.route_only },
    });
    if !s.proxy_user.is_empty() {
        http_in["settings"] = json!({ "accounts": [{ "user": s.proxy_user, "pass": s.proxy_pass }] });
    }

    let mut inbounds = vec![socks_in];
    if s.enable_local_proxy {
        inbounds.push(http_in);
    }

    Ok(json!({
        "log": { "loglevel": s.log_level, "access": "none" },
        "dns": dns_section(s),
        "inbounds": inbounds,
        "outbounds": [
            proxy,
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" },
        ],
        "routing": routing_section(s),
        "policy": {
            "system": { "statsInboundUdp": true, "statsInboundDownlink": true, "statsInboundUplink": true }
        },
    }))
}
