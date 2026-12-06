//! Settings model — the full switch/field set ported from the reference UI.
//! Every field written to disk as `settings.json`; defaults match the reference build.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    // ---- display ----
    pub speed_display: bool,
    pub delete_confirm: bool,
    pub two_columns: bool,
    pub show_all_groups: bool,
    pub one_tap_hint: bool,
    pub home_diag: bool,
    pub language: String,
    pub theme: String,

    // ---- privacy / basic ----
    pub traffic_probe: bool,
    pub route_only: bool,
    pub safe_browsing: bool,
    pub boot_connect: bool,
    pub auto_switch_on_fail: bool,

    // ---- routing ----
    pub domain_strategy: String, // AsIs / IPIfNonMatch / IPOnDemand
    pub rule_google_cn: bool,
    pub rule_block_udp443: bool,
    pub rule_bypass_lan_ip: bool,
    pub rule_bypass_lan_domain: bool,
    pub rule_bypass_cn_dns_ip: bool,
    pub rule_bypass_cn_dns_domain: bool,
    pub rule_bypass_cn_ip: bool,
    pub rule_bypass_cn_domain: bool,
    pub custom_rules: Vec<RouteRule>,

    // ---- vpn ----
    pub ipv6: bool,
    pub ipv6_prefer: bool,
    pub local_dns: bool,
    pub fake_dns: bool,
    pub http_proxy_to_vpn: bool,
    pub local_dns_port: u16,
    pub vpn_dns: String,
    pub probe_site: String,
    pub bypass_lan: bool,
    pub iface_addr: String,
    pub mtu: u16,
    pub new_tun: bool,
    pub xray_tun: bool,
    pub hevtun_log: String,
    pub hevtun_timeout_ms: u32,

    // ---- core ----
    pub enable_local_proxy: bool,
    pub allow_lan: bool,
    pub allow_insecure: bool,
    pub local_port: u16,
    pub dynamic_port: bool,
    pub proxy_user: String,
    pub proxy_pass: String,
    pub socks_udp: bool,
    pub remote_dns: String,
    pub domestic_dns: String,
    pub dns_hosts: String,
    pub log_level: String,
    pub outbound_resolve: String,
    pub smart_choice: String,
    pub mux_enabled: bool,
    pub mux_concurrency: u16,
    pub fragment_enabled: bool,
    pub fragment_range: String,
    pub sub_auto_update: bool,
    pub sub_update_interval_min: u32,

    // ---- advanced ----
    pub crash_forensic: bool,
    pub test_url: String,
    pub test_concurrency: u16,
    pub conn_info_url: String,
    pub mode: String, // VPN / proxy-only

    // ---- subscription ----
    pub sub_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteRule {
    pub name: String,
    pub domains: String,
    pub outbound: String, // proxy / direct / block
    pub enabled: bool,
    pub builtin: bool,
}

impl Default for RouteRule {
    fn default() -> Self {
        RouteRule {
            name: String::new(),
            domains: String::new(),
            outbound: "proxy".into(),
            enabled: true,
            builtin: false,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            speed_display: true,
            delete_confirm: false,
            two_columns: false,
            show_all_groups: true,
            one_tap_hint: true,
            home_diag: true,
            language: "auto".into(),
            theme: "auto".into(),

            traffic_probe: true,
            route_only: false,
            safe_browsing: false,
            boot_connect: false,
            auto_switch_on_fail: false,

            domain_strategy: "AsIs".into(),
            rule_google_cn: true,
            rule_block_udp443: true,
            rule_bypass_lan_ip: true,
            rule_bypass_lan_domain: true,
            rule_bypass_cn_dns_ip: true,
            rule_bypass_cn_dns_domain: true,
            rule_bypass_cn_ip: true,
            rule_bypass_cn_domain: true,
            custom_rules: Vec::new(),

            ipv6: false,
            ipv6_prefer: false,
            local_dns: true,
            fake_dns: true,
            http_proxy_to_vpn: false,
            local_dns_port: 10853,
            vpn_dns: "8.8.4.4,8.8.8.8".into(),
            probe_site: String::new(),
            bypass_lan: true,
            iface_addr: "10.10.14.221".into(),
            mtu: 1500,
            new_tun: false,
            xray_tun: false,
            hevtun_log: "none".into(),
            hevtun_timeout_ms: 300000,

            enable_local_proxy: true,
            allow_lan: false,
            allow_insecure: false,
            local_port: 10808,
            dynamic_port: false,
            proxy_user: String::new(),
            proxy_pass: String::new(),
            socks_udp: true,
            remote_dns: "https://dns.google/dns-query".into(),
            domestic_dns: "223.5.5.5".into(),
            dns_hosts: String::new(),
            log_level: "warning".into(),
            outbound_resolve: "dns_hosts".into(),
            smart_choice: "最低延迟".into(),
            mux_enabled: false,
            mux_concurrency: 8,
            fragment_enabled: false,
            fragment_range: "1-3".into(),
            sub_auto_update: false,
            sub_update_interval_min: 60,

            crash_forensic: false,
            test_url: "https://www.gstatic.com/generate_204".into(),
            test_concurrency: 32,
            conn_info_url: "https://speed.cloudflare.com/meta".into(),
            mode: "VPN".into(),

            sub_url: String::new(),
        }
    }
}

impl Settings {
    pub fn load(path: &std::path::Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Settings>(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(self).unwrap_or_default();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        std::fs::write(path, json)
    }
}
