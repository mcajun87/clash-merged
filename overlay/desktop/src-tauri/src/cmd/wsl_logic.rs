// WSL 代理桥的纯逻辑：不依赖 tauri / windows API，便于单测。

pub const PROFILE_PATH: &str = "/etc/profile.d/clash-verge-proxy.sh";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySpec {
    pub host: String,
    pub port: u16,
    pub scheme: Scheme,
}

impl ProxySpec {
    pub fn url(&self) -> String {
        let scheme = match self.scheme {
            Scheme::Http => "http",
            Scheme::Socks5 => "socks5",
        };
        format!("{scheme}://{}:{}", self.host, self.port)
    }

    pub fn curl_scheme(&self) -> &'static str {
        match self.scheme {
            Scheme::Http => "http",
            Scheme::Socks5 => "socks5h",
        }
    }
}

/// `wsl.exe -l -q` 的输出是 UTF-16LE，按字节流解出来再去掉 NUL 和空行。
pub fn decode_utf16le(bytes: &[u8]) -> String {
    let body = if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        &bytes[2..]
    } else {
        bytes
    };
    let mut units: Vec<u16> = Vec::with_capacity(body.len() / 2);
    let mut chunks = body.chunks_exact(2);
    for chunk in &mut chunks {
        units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    String::from_utf16_lossy(&units)
}

pub fn parse_distros(stdout: &str) -> Vec<String> {
    stdout
        .replace('\u{0}', "")
        .split(['\r', '\n'])
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect()
}

/// 只认 `[wsl2]` 段里的 `networkingMode=mirrored`，其余按 NAT 处理。
pub fn is_mirrored(text: &str) -> bool {
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        if section != "wsl2" {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim().eq_ignore_ascii_case("networkingmode") {
                return value.trim().eq_ignore_ascii_case("mirrored");
            }
        }
    }
    false
}

fn valid_ipv4(candidate: &str) -> Option<String> {
    let parts: Vec<&str> = candidate.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    for part in &parts {
        let value: u8 = part.parse().ok()?;
        if value.to_string() != *part && *part != "0" {
            return None;
        }
    }
    Some(candidate.to_string())
}

/// 从 `ipconfig` 输出里取 `vEthernet (WSL...)` 的 IPv4。
/// 中文系统里「IPv4 地址」字样可能因代码页不对变成乱码，所以只认 `IPv4` 之后出现的点分地址。
pub fn parse_host_ip(ipconfig: &str) -> Option<String> {
    let lines: Vec<&str> = ipconfig.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let lower = line.to_lowercase();
        if !(lower.contains("vethernet") && lower.contains("wsl")) {
            continue;
        }
        for probe in lines.iter().skip(index + 1).take(12) {
            let probe = probe.trim_end();
            if probe.is_empty() {
                continue;
            }
            // 下一张网卡的标题行是顶格且以冒号结尾，走到这里说明本适配器块结束了。
            if !probe.starts_with(char::is_whitespace) {
                break;
            }
            if let Some(pos) = probe.find("IPv4") {
                let rest: String = probe[pos..]
                    .chars()
                    .map(|c| if c.is_ascii_digit() || c == '.' { c } else { ' ' })
                    .collect();
                if let Some(token) = rest.split_whitespace().find(|t| t.matches('.').count() == 3) {
                    if let Some(ip) = valid_ipv4(token) {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

/// 单引号安全转义，用于写 shell 脚本。
pub fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn build_proxy_script(spec: &ProxySpec) -> String {
    let url = spec.url();
    let bypass = "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
    let mut out = String::from("#!/bin/sh\n# 由 Clash Verge 写入，开关关闭时删除\n");
    for name in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        out.push_str(&format!("export {name}={}\n", sh_quote(&url)));
    }
    for name in ["no_proxy", "NO_PROXY"] {
        out.push_str(&format!("export {name}={}\n", sh_quote(bypass)));
    }
    out
}

pub fn write_command(spec: &ProxySpec) -> String {
    format!(
        "printf '%s' {} > {PROFILE_PATH} && chmod 644 {PROFILE_PATH}",
        sh_quote(&build_proxy_script(spec))
    )
}

pub fn remove_command() -> String {
    format!("rm -f {PROFILE_PATH}")
}

pub fn check_command(spec: &ProxySpec, target: &str) -> String {
    format!(
        "curl -sS -o /dev/null -w '%{{http_code}}' -m 8 -x {} {}",
        sh_quote(&format!("{}://{}:{}", spec.curl_scheme(), spec.host, spec.port)),
        sh_quote(target)
    )
}

/// mirrored 模式 WSL 与 Windows 共享回环，直接用 127.0.0.1；NAT 模式必须用 WSL 网段的主机地址。
pub fn resolve_host(mirrored: bool, host_ip: Option<&str>) -> Option<String> {
    if mirrored {
        Some("127.0.0.1".to_string())
    } else {
        host_ip.map(|ip| ip.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf16le_with_nul() {
        let mut bytes = Vec::new();
        for ch in "Ubuntu-22.04\u{0}\r\nDebian\u{0}\r\n".encode_utf16() {
            bytes.extend_from_slice(&ch.to_le_bytes());
        }
        assert_eq!(parse_distros(&decode_utf16le(&bytes)), ["Ubuntu-22.04", "Debian"]);
    }

    #[test]
    fn parses_wslconfig() {
        assert!(is_mirrored("[wsl2]\nnetworkingMode=mirrored\n"));
        assert!(!is_mirrored("[wsl2]\nnetworkingMode = NAT\n"));
        assert!(!is_mirrored("# [wsl2]\n# networkingMode=mirrored\n"));
        assert!(!is_mirrored("[experimental]\nnetworkingMode=mirrored\n"));
        assert!(!is_mirrored(""));
    }

    #[test]
    fn parses_host_ip_chinese_and_english() {
        let zh = [
            "以太网适配器 以太网:",
            "",
            "   IPv4 地址 . . . . . . . . . . . . : 192.168.1.10",
            "",
            "以太网适配器 vEthernet (WSL (Hyper-V firewall)):",
            "",
            "   连接特定的 DNS 后缀 . . . . . . . :",
            "   描述. . . . . . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter",
            "   物理地址. . . . . . . . . . . . . : 00-15-5D-11-22-33",
            "   IPv4 地址 . . . . . . . . . . . . : 172.19.0.1",
            "   子网掩码  . . . . . . . . . . . . : 255.255.240.0",
            "",
        ]
        .join("\r\n");
        assert_eq!(parse_host_ip(&zh).as_deref(), Some("172.19.0.1"));

        let en = [
            "Ethernet adapter Ethernet:",
            "   IPv4 Address. . . . . . . . . . . : 10.0.0.5",
            "",
            "Ethernet adapter vEthernet (WSL):",
            "   IPv4 Address. . . . . . . . . . . : 172.19.0.1",
            "   Default Gateway . . . . . . . . . :",
            "",
        ]
        .join("\n");
        assert_eq!(parse_host_ip(&en).as_deref(), Some("172.19.0.1"));
    }

    #[test]
    fn ignores_foreign_adapters_and_bad_ips() {
        assert_eq!(parse_host_ip("Ethernet adapter Ethernet:\n   IPv4 Address: 192.168.1.10\n"), None);
        assert_eq!(parse_host_ip("Ethernet adapter vEthernet (WSL):\n   IPv4 Address: 999.1.1.1\n"), None);
    }

    #[test]
    fn escapes_single_quotes() {
        assert_eq!(sh_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn builds_all_six_variables() {
        let spec = ProxySpec {
            host: "172.19.0.1".into(),
            port: 7890,
            scheme: Scheme::Http,
        };
        let script = build_proxy_script(&spec);
        for name in ["http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            assert!(script.contains(&format!("export {name}='http://172.19.0.1:7890'")), "{name}");
        }
        assert!(script.contains("no_proxy="));
    }

    #[test]
    fn write_and_remove_commands() {
        let spec = ProxySpec {
            host: "127.0.0.1".into(),
            port: 7890,
            scheme: Scheme::Http,
        };
        assert!(write_command(&spec).contains(PROFILE_PATH));
        assert!(remove_command().contains(&format!("rm -f {PROFILE_PATH}")));
    }

    #[test]
    fn socks5_check_uses_socks5h() {
        let spec = ProxySpec {
            host: "172.19.0.1".into(),
            port: 1080,
            scheme: Scheme::Socks5,
        };
        let cmd = check_command(&spec, "https://www.google.com");
        assert!(cmd.contains("socks5h://172.19.0.1:1080"));
        assert!(cmd.contains("%{http_code}"));
    }

    #[test]
    fn resolves_host_by_mode() {
        assert_eq!(resolve_host(true, Some("172.19.0.1")).as_deref(), Some("127.0.0.1"));
        assert_eq!(resolve_host(false, Some("172.19.0.1")).as_deref(), Some("172.19.0.1"));
        assert_eq!(resolve_host(false, None), None);
    }
}
