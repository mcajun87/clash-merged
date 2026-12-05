use super::wsl_logic::{self, ProxySpec, Scheme};
use super::{CmdResult, CommandFailure};
use serde::Deserialize;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, serde::Serialize, specta::Type)]
pub struct WslStatus {
    pub supported: bool,
    pub distros: Vec<String>,
    pub mirrored: bool,
    pub host: Option<std::string::String>,
    pub active_distro: std::string::String,
}

#[derive(Debug, Clone, Deserialize, specta::Type)]
pub struct WslProxyRequest {
    pub distro: std::string::String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub socks: bool,
}

#[derive(Debug, Clone, serde::Serialize, specta::Type)]
pub struct WslEnableResult {
    pub host: std::string::String,
    pub script: std::string::String,
    pub check: std::string::String,
}

fn failure(detail: impl std::string::ToString) -> CommandFailure {
    CommandFailure {
        code: None,
        detail: detail.to_string(),
        operation: None,
    }
}

#[cfg(windows)]
mod platform {
    use super::*;

    pub fn wsl_exe() -> std::path::PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        std::path::Path::new(&root).join("System32").join("wsl.exe")
    }

    pub fn ipconfig_exe() -> std::path::PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        std::path::Path::new(&root).join("System32").join("ipconfig.exe")
    }

    fn run(program: &std::path::Path, args: &[std::string::String]) -> Result<Vec<u8>, CommandFailure> {
        use std::os::windows::process::CommandExt;
        let output = std::process::Command::new(program)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|error| failure(format!("启动 {} 失败: {error}", program.display())))?;
        if !output.status.success() {
            return Err(failure(String::from_utf8_lossy(&output.stderr).to_string()));
        }
        Ok(output.stdout)
    }

    pub fn distros() -> Vec<std::string::String> {
        let args = vec!["-l".to_string(), "-q".to_string()];
        match run(&wsl_exe(), &args) {
            Ok(stdout) => wsl_logic::parse_distros(&wsl_logic::decode_utf16le(&stdout)),
            Err(_) => Vec::new(),
        }
    }

    pub fn mirrored() -> bool {
        let profile = std::env::var("USERPROFILE").unwrap_or_default();
        let path = std::path::Path::new(&profile).join(".wslconfig");
        std::fs::read_to_string(path)
            .map(|text| wsl_logic::is_mirrored(&text))
            .unwrap_or(false)
    }

    pub fn host_ip() -> Option<std::string::String> {
        let output = run(&ipconfig_exe(), &[]).ok()?;
        wsl_logic::parse_host_ip(&String::from_utf8_lossy(&output))
    }

    pub fn run_in_distro(distro: &str, command: &str, as_root: bool) -> Result<std::string::String, CommandFailure> {
        let mut args = vec!["-d".to_string(), distro.to_string()];
        if as_root {
            args.push("-u".into());
            args.push("root".into());
        }
        args.extend(["--".to_string(), "sh".to_string(), "-c".to_string(), command.to_string()]);
        let stdout = run(&wsl_exe(), &args)?;
        Ok(wsl_logic::decode_utf16le(&stdout).trim().to_string())
    }

    pub fn profile_present(distro: &str) -> bool {
        run_in_distro(distro, &format!("test -f {}", wsl_logic::PROFILE_PATH), false).is_ok()
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub fn distros() -> Vec<std::string::String> {
        Vec::new()
    }
    pub fn mirrored() -> bool {
        false
    }
    pub fn host_ip() -> Option<std::string::String> {
        None
    }
    pub fn run_in_distro(_distro: &str, _command: &str, _as_root: bool) -> Result<std::string::String, CommandFailure> {
        Err(failure("WSL 只在 Windows 上可用"))
    }
    pub fn profile_present(_distro: &str) -> bool {
        false
    }
}

async fn resolve_port(request: &WslProxyRequest) -> u16 {
    match request.port {
        Some(port) if port > 0 => port,
        _ => crate::config::Config::clash().await.latest_arc().get_mixed_port(),
    }
}

fn spec_from(request: &WslProxyRequest, port: u16) -> Result<ProxySpec, CommandFailure> {
    let mirrored = platform::mirrored();
    let host = wsl_logic::resolve_host(mirrored, platform::host_ip().as_deref())
        .ok_or_else(|| failure("找不到 WSL 网段的主机地址，请确认 WSL 已启动"))?;
    Ok(ProxySpec {
        host,
        port,
        scheme: if request.socks { Scheme::Socks5 } else { Scheme::Http },
    })
}

#[tauri::command]
#[specta::specta]
pub async fn wsl_status() -> CmdResult<WslStatus> {
    let distros = platform::distros();
    let mirrored = if distros.is_empty() { false } else { platform::mirrored() };
    let host = if distros.is_empty() { None } else { platform::host_ip() };
    let mut active_distro = std::string::String::new();
    for distro in &distros {
        if platform::profile_present(distro) {
            active_distro = distro.clone();
        }
    }
    Ok(WslStatus {
        supported: !distros.is_empty(),
        distros,
        mirrored,
        host,
        active_distro,
    })
}

#[tauri::command]
#[specta::specta]
pub async fn wsl_enable(request: WslProxyRequest) -> CmdResult<WslEnableResult> {
    let port = resolve_port(&request).await;
    let spec = spec_from(&request, port)?;
    let others: Vec<std::string::String> = platform::distros()
        .into_iter()
        .filter(|distro| distro != &request.distro)
        .collect();
    for distro in others {
        let _ = platform::run_in_distro(&distro, &wsl_logic::remove_command(), true);
    }
    platform::run_in_distro(&request.distro, &wsl_logic::write_command(&spec), true)?;
    Ok(WslEnableResult {
        host: spec.host.clone(),
        script: wsl_logic::PROFILE_PATH.to_string(),
        check: wsl_logic::check_command(&spec, "https://www.google.com"),
    })
}

#[tauri::command]
#[specta::specta]
pub async fn wsl_disable(distro: Option<std::string::String>) -> CmdResult {
    let targets = match distro {
        Some(name) if !name.is_empty() => vec![name],
        _ => platform::distros(),
    };
    for target in targets {
        let _ = platform::run_in_distro(&target, &wsl_logic::remove_command(), true);
    }
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn wsl_check(request: WslProxyRequest) -> CmdResult<std::string::String> {
    let port = resolve_port(&request).await;
    let spec = spec_from(&request, port)?;
    platform::run_in_distro(
        &request.distro,
        &wsl_logic::check_command(&spec, "https://www.google.com"),
        false,
    )
}
