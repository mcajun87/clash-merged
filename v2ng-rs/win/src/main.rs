#![cfg_attr(windows, windows_subsystem = "windows")]

use slint::{ComponentHandle, Model, ModelRc, VecModel};
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use v2ctl::{Node, Settings};

slint::include_modules!();

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 内置默认订阅（原生 v2rayN sub.txt，Xray 直接吃）
const DEFAULT_SUB_URL: &str =
    "https://raw.githubusercontent.com/mcajun87/free-node-aggregator/main/sub/sub.txt";

/// Windows 上所有子进程都不给控制台，否则装完点开先闪一个 cmd 黑框
#[cfg(windows)]
#[allow(dead_code)]
fn quiet(c: &mut Command) -> &mut Command {
    use std::os::windows::process::CommandExt;
    c.creation_flags(CREATE_NO_WINDOW)
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn quiet(c: &mut Command) -> &mut Command {
    c
}

struct Rt {
    dir: PathBuf,
    nodes: Vec<Node>,
    settings: Settings,
    child: Option<Child>,
    delays: HashMap<usize, u32>,
    selected: Option<usize>,
    sysproxy: bool,
}

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

/// 便携模式：exe 同目录放了 xray.exe 且目录可写，就把配置目录放在 exe 旁边（免安装、U 盘可带走）。
/// 装到 Program Files 时目录只读，自动退回 %APPDATA%\v2ng-win。
fn dir_is_writable(d: &Path) -> bool {
    let probe = d.join(".write-probe");
    match std::fs::OpenOptions::new().create(true).write(true).open(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn store_dir() -> PathBuf {
    if let Some(d) = exe_dir() {
        if d.join("xray.exe").exists() && dir_is_writable(&d) {
            return d;
        }
    }
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let dir = base.join("v2ng-win");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn load_nodes(dir: &Path) -> (Vec<Node>, String) {
    let p = dir.join("sub.txt");
    let Ok(bytes) = std::fs::read(&p) else {
        return (Vec::new(), "未找到 sub.txt".into());
    };
    let (nodes, st) = v2ctl::load_profile(&bytes);
    let line = format!(
        "解析 {} 条 · 成功 {} · 失败 {} · 可用节点 {}",
        st.total_lines,
        st.parsed,
        st.failed,
        nodes.len()
    );
    (nodes, line)
}

fn stat_line(nodes: &[Node], settings: &Settings) -> String {
    let mut vless = 0usize;
    let mut vmess = 0usize;
    let mut ss = 0usize;
    let mut trojan = 0usize;
    let mut hy2 = 0usize;
    let mut tuic = 0usize;
    for n in nodes {
        match n.proto {
            v2ctl::Proto::Vless => vless += 1,
            v2ctl::Proto::Vmess => vmess += 1,
            v2ctl::Proto::Ss => ss += 1,
            v2ctl::Proto::Trojan => trojan += 1,
            v2ctl::Proto::Hysteria2 => hy2 += 1,
            v2ctl::Proto::Tuic => tuic += 1,
        }
    }
    format!(
        "共 {} 条｜vless {vless} / vmess {vmess} / ss {ss} / trojan {trojan} / hy2 {hy2} / tuic {tuic}｜端口 {}/{}｜Mux {}",
        nodes.len(),
        settings.local_port,
        settings.local_port + 1,
        if settings.mux_enabled { "开" } else { "关" }
    )
}

fn push_nodes(ui: &MainWindow, rt: &Rt) {
    let rows: Vec<NodeRow> = rt
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let d = rt.delays.get(&i).copied();
            NodeRow {
                name: n.name.clone().into(),
                proto: n.proto.label().to_string().into(),
                delay: match d {
                    Some(ms) => format!("{} ms", ms),
                    None => "—".to_string(),
                }
                .into(),
                active: rt.selected == Some(i),
                bad: d.is_none() && rt.delays.contains_key(&i),
            }
        })
        .collect();
    ui.set_nodes(ModelRc::new(VecModel::from(rows)));
}

fn selected_name(rt: &Rt) -> String {
    rt.selected
        .and_then(|i| rt.nodes.get(i))
        .map(|n| n.name.clone())
        .unwrap_or_else(|| "未选择节点".to_string())
}

fn start_core(rt: &mut Rt) -> Result<(), String> {
    let Some(idx) = rt.selected else {
        return Err("先选一个节点".into());
    };
    let node = rt
        .nodes
        .get(idx)
        .ok_or_else(|| "节点索引越界".to_string())?;
    let cfg = v2ctl::config::build_config(node, &rt.settings)?;
    let cfg_path = rt.dir.join("xray.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("写配置失败：{e}"))?;

    let exe = [rt.dir.join("xray.exe"), exe_dir().map(|d| d.join("xray.exe")).unwrap_or_default()]
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| "缺少内核 xray.exe（放在程序目录或配置目录下）".to_string())?;
    let asset_dir = [rt.dir.clone(), exe_dir().unwrap_or_default()]
        .into_iter()
        .find(|d| d.join("geoip.dat").is_file())
        .unwrap_or_else(|| rt.dir.clone());

    stop_core(rt);

    let log = File::create(rt.dir.join("core.log")).map_err(|e| e.to_string())?;
    let log_err = log.try_clone().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(&exe);
    cmd.arg("run")
        .arg("-c")
        .arg(&cfg_path)
        .env("XRAY_LOCATION_ASSET", &asset_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|e| format!("启动 Xray 失败：{e}"))?;

    std::thread::sleep(Duration::from_millis(500));
    if let Ok(Some(st)) = child.try_wait() {
        let tail = tail_log(&rt.dir, 6);
        rt.child = None;
        return Err(format!("Xray 退出（{st}）：{tail}"));
    }
    rt.child = Some(child);
    Ok(())
}

fn tail_log(dir: &Path, n: usize) -> String {
    let s = std::fs::read_to_string(dir.join("core.log")).unwrap_or_default();
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].join(" / ")
}

fn stop_core(rt: &mut Rt) {
    if let Some(mut c) = rt.child.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
}

fn sysproxy_cmd(enable: bool, port: u16) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const KEY: &str =
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let mut c = Command::new("reg");
        c.creation_flags(CREATE_NO_WINDOW);
        if enable {
            let _ = c
                .arg("add")
                .arg(KEY)
                .args(["/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
                .status();
            let mut c2 = Command::new("reg");
            c2.creation_flags(CREATE_NO_WINDOW);
            let _ = c2
                .arg("add")
                .arg(KEY)
                .args(["/v", "ProxyServer", "/t", "REG_SZ"])
                .arg(format!("127.0.0.1:{}", port))
                .arg("/f")
                .status();
            let mut c3 = Command::new("reg");
            c3.creation_flags(CREATE_NO_WINDOW);
            let _ = c3
                .arg("add")
                .arg(KEY)
                .args(["/v", "ProxyOverride", "/t", "REG_SZ"])
                .arg("localhost;127.*;10.*;172.16.*;172.17.*;192.168.*;<local>")
                .arg("/f")
                .status();
        } else {
            let _ = c
                .arg("add")
                .arg(KEY)
                .args(["/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
                .status();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (enable, port);
    }
}

/// raw.githubusercontent.com 在国内常被墙，自动换 jsDelivr / ghproxy 镜像重试
fn mirror_candidates(url: &str) -> Vec<String> {
    let mut v = vec![url.to_string()];
    let rest = url
        .strip_prefix("https://raw.githubusercontent.com/")
        .or_else(|| url.strip_prefix("https://github.com/"));
    if let Some(rest) = rest {
        let rest = rest.strip_prefix("blob/").or_else(|| rest.strip_prefix("raw/")).unwrap_or(rest);
        let mut it = rest.splitn(3, '/');
        let (owner, repo, tail) = (
            it.next().unwrap_or(""),
            it.next().unwrap_or(""),
            it.next().unwrap_or(""),
        );
        if !owner.is_empty() && !repo.is_empty() && !tail.is_empty() {
            let (branch, path) = match tail.split_once('/') {
                Some((b, p)) => (b, p),
                None => ("main", tail),
            };
            let branch = if branch.is_empty() { "main" } else { branch };
            v.push(format!("https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}"));
            v.push(format!(
                "https://ghproxy.net/https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
            ));
        }
    }
    v
}

fn download(url: &str, dst: &Path) -> Result<(), String> {
    let mut errs = Vec::new();
    for cand in mirror_candidates(url) {
        match download_once(&cand, dst) {
            Ok(()) => return Ok(()),
            Err(e) => errs.push(format!("{cand} → {e}")),
        }
    }
    Err(errs.join("\n"))
}

fn download_once(url: &str, dst: &Path) -> Result<(), String> {
    let mut c = Command::new("curl.exe");
    c.arg("-fsSL")
        .arg("--max-time")
        .arg("60")
        .arg("-o")
        .arg(dst)
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    let out = c.output().map_err(|e| format!("调用 curl 失败：{e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl {}：{}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Clash Verge「解锁测试」里的站点清单
const SITES: &[(&str, &str)] = &[
    ("哔哩哔哩大陆", "https://www.bilibili.com"),
    ("哔哩哔哩港澳台", "https://www.bilibili.com/bangumi/media/md28228367"),
    ("Bahamut Anime", "https://ani.gamer.com.tw/"),
    ("ChatGPT Web", "https://chatgpt.com/"),
    ("Claude", "https://claude.ai/"),
    ("Disney+", "https://www.disneyplus.com/"),
    ("Gemini", "https://gemini.google.com/"),
    ("Muse AI", "https://muse.ai/"),
    ("Netflix", "https://www.netflix.com/"),
    ("Prime Video", "https://www.primevideo.com/"),
    ("Spotify", "https://open.spotify.com/"),
    ("TikTok", "https://www.tiktok.com/"),
    ("YouTube Premium", "https://www.youtube.com/premium"),
];

fn site_rows() -> Vec<SiteRow> {
    SITES
        .iter()
        .map(|(n, _)| SiteRow {
            name: (*n).into(),
            result: "待检测".into(),
            state: 0,
        })
        .collect()
}

fn set_site(ui: &MainWindow, i: usize, state: i32, result: &str) {
    if let Some(vm) = ui.get_sites().as_any().downcast_ref::<VecModel<SiteRow>>() {
        if let Some(old) = vm.row_data(i) {
            vm.set_row_data(
                i,
                SiteRow {
                    name: old.name,
                    result: result.into(),
                    state,
                },
            );
        }
    }
}

/// 走本地 SOCKS5 入站真连一次，拿到 HTTP 状态码就算通
fn probe_site(url: &str, port: u16) -> (i32, String) {
    let mut c = Command::new("curl.exe");
    c.arg("-s")
        .arg("-o")
        .arg("NUL")
        .arg("-w")
        .arg("%{http_code} %{time_total}")
        .arg("--max-time")
        .arg("10")
        .arg("-x")
        .arg(format!("socks5h://127.0.0.1:{port}"))
        .arg(url)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    match c.output() {
        Ok(out) => {
            let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let code = txt
                .split_whitespace()
                .next()
                .and_then(|x| x.parse::<u16>().ok())
                .unwrap_or(0);
            if code == 0 {
                (2, "连接失败".to_string())
            } else if code < 400 || code == 403 || code == 401 {
                (1, format!("HTTP {code}"))
            } else {
                (2, format!("HTTP {code}"))
            }
        }
        Err(_) => (2, "调用 curl 失败".to_string()),
    }
}

fn reg_query_autostart() -> bool {
    let out = quiet(Command::new("reg"))
        .args([
            "query",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "/v",
            "v2ng-win",
        ])
        .output();
    matches!(out, Ok(o) if o.status.success())
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = MainWindow::new()?;
    // 高 DPI 屏上 .slint 里的宽高是按物理像素创建窗体的，缩放后内容会被裁掉；
    // 显式按逻辑 1080x700 设置物理尺寸，保证 125%/150%/175%/200% 缩放下布局完整。
    ui.show()?;
    {
        let lf = ui.window().scale_factor().max(1.0);
        ui.window()
            .set_size(slint::PhysicalSize::new((1080.0 * lf) as u32, (700.0 * lf) as u32));
    }
    let dir = store_dir();
    let sub_url = std::fs::read_to_string(dir.join("sub_url.txt"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_SUB_URL.to_string());
    ui.set_sub_url(sub_url.into());
    let settings = Settings::load(&dir.join("settings.json"));
    let (nodes, line) = load_nodes(&dir);
    let selected = std::fs::read_to_string(dir.join("selected.txt"))
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|i| *i < nodes.len());

    let rt = Arc::new(Mutex::new(Rt {
        dir: dir.clone(),
        nodes,
        settings,
        child: None,
        delays: HashMap::new(),
        selected,
        sysproxy: false,
    }));

    {
        let rt = rt.lock().unwrap();
        ui.set_port_text(rt.settings.local_port.to_string().into());
        ui.set_allow_lan(rt.settings.allow_lan);
        ui.set_allow_insecure(rt.settings.allow_insecure);
        ui.set_active_name(selected_name(&rt).into());
        ui.set_active_index(rt.selected.map(|i| i as i32).unwrap_or(-1));
        ui.set_stat_line(stat_line(&rt.nodes, &rt.settings).into());
        ui.set_node_count(rt.nodes.len() as i32);
        ui.set_log_level(rt.settings.log_level.clone().into());
        ui.set_autostart(reg_query_autostart());
        ui.set_active_proto(
            rt.selected
                .and_then(|i| rt.nodes.get(i))
                .map(|n| n.proto.label().to_string())
                .unwrap_or_default()
                .into(),
        );
        push_nodes(&ui, &rt);
    }
    ui.set_sites(ModelRc::new(VecModel::from(site_rows())));
    if let Ok(t) = std::fs::read_to_string(dir.join("theme.txt")) {
        if let Ok(v) = t.trim().parse::<i32>() {
            Th::get(&ui).set_pref(v);
        }
    }
    if let Ok(v) = std::fs::read_to_string(dir.join("core-version.txt")) {
        ui.set_core_version(v.trim().into());
    } else {
        ui.set_core_version("Xray 25.x（随包的 xray.exe）".into());
    }
    ui.set_status(if line.is_empty() { "就绪".into() } else { line.clone().into() });

    // 导入：URL
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_import_url(move || {
            let (url, dir) = {
                let rt = rt2.lock().unwrap();
                (ui_w.upgrade().map(|u| u.get_sub_url().to_string()).unwrap_or_default(), rt.dir.clone())
            };
            if url.trim().is_empty() {
                if let Some(u) = ui_w.upgrade() {
                    u.set_status("订阅链接为空".into());
                }
                return;
            }
            let rt3 = rt2.clone();
            let ui_w2 = ui_w.clone();
            std::thread::spawn(move || {
                let p = dir.join("sub.txt");
                let res = download(url.trim(), &p)
                    .map(|_| {
                        let _ = std::fs::write(dir.join("sub_url.txt"), url.trim());
                    });
                let (nodes, line) = match res {
                    Ok(()) => load_nodes(&dir),
                    Err(e) => (Vec::new(), format!("下载失败：{e}")),
                };
                let rt4 = rt3.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    let mut rt = rt4.lock().unwrap();
                    if !nodes.is_empty() {
                        rt.nodes = nodes;
                        rt.selected = None;
                        rt.delays.clear();
                    }
                    let ui = ui_w2.upgrade();
                    if let Some(ui) = ui {
                        ui.set_status(line.clone().into());
                        ui.set_stat_line(stat_line(&rt.nodes, &rt.settings).into());
                        ui.set_active_name(selected_name(&rt).into());
                        ui.set_active_index(-1);
                        push_nodes(&ui, &rt);
                    }
                });
            });
        });
    }

    // 导入：本地文件
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_import_file(move || {
            let (path, dir) = {
                let rt = rt2.lock().unwrap();
                let p = ui_w.upgrade().map(|u| u.get_sub_path().to_string()).unwrap_or_default();
                (p, rt.dir.clone())
            };
            let Some(ui_h) = ui_w.upgrade() else { return };
            let src = PathBuf::from(path.trim());
            if !src.is_file() {
                if let Some(u) = ui_w.upgrade() {
                    u.set_status(format!("文件不存在：{}", src.display()).into());
                }
                return;
            }
            let dst = dir.join("sub.txt");
            let res = std::fs::copy(&src, &dst).map(|_| ()).map_err(|e| e.to_string());
            let (nodes, line) = match res {
                Ok(()) => load_nodes(&dir),
                Err(e) => (Vec::new(), format!("拷贝失败：{e}")),
            };
            let mut rt = rt2.lock().unwrap();
            if !nodes.is_empty() {
                rt.nodes = nodes;
                rt.selected = None;
                rt.delays.clear();
            }
            ui_h.set_status(line.clone().into());
            ui_h.set_stat_line(stat_line(&rt.nodes, &rt.settings).into());
            ui_h.set_active_name(selected_name(&rt).into());
            ui_h.set_active_index(-1);
            push_nodes(&ui_h, &rt);
        });
    }

    // 选择节点
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_select_node(move |i| {
            let idx = i as usize;
            let (name, was_running) = {
                let mut rt = rt2.lock().unwrap();
                if idx >= rt.nodes.len() {
                    return;
                }
                rt.selected = Some(idx);
                let _ = std::fs::write(rt.dir.join("selected.txt"), idx.to_string());
                (selected_name(&rt), rt.child.is_some())
            };
            let restart = {
                let mut rt = rt2.lock().unwrap();
                if rt.child.is_some() {
                    start_core(&mut rt)
                } else {
                    Ok(())
                }
            };
            if let Some(ui) = ui_w.upgrade() {
                ui.set_active_index(i);
                ui.set_active_name(name.clone().into());
                {
                    let rt = rt2.lock().unwrap();
                    push_nodes(&ui, &rt);
                }
                let line = match restart {
                    Ok(()) if was_running => format!("已切换到 {name}"),
                    Ok(()) => format!("已选择 {name}"),
                    Err(e) => format!("切换失败：{e}"),
                };
                ui.set_status(line.into());
            }
        });
    }

    // 连接 / 断开
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_toggle_connect(move |on| {
            let mut rt = rt2.lock().unwrap();
            if on {
                match start_core(&mut rt) {
                    Ok(()) => {
                        let name = selected_name(&rt);
                        if let Some(ui) = ui_w.upgrade() {
                            ui.set_running(true);
                            ui.set_status(format!("已连接 · {name}").into());
                        }
                    }
                    Err(e) => {
                        if let Some(ui) = ui_w.upgrade() {
                            ui.set_running(false);
                            ui.set_status(format!("连接失败：{e}").into());
                        }
                    }
                }
            } else {
                stop_core(&mut rt);
                if let Some(ui) = ui_w.upgrade() {
                    ui.set_running(false);
                    ui.set_status("已断开".into());
                }
            }
        });
    }

    // 系统代理
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_toggle_sysproxy(move |on| {
            let rt = rt2.lock().unwrap();
            let port = rt.settings.local_port + 1;
            drop(rt);
            sysproxy_cmd(on, port);
            let mut rt = rt2.lock().unwrap();
            rt.sysproxy = on;
            if let Some(ui) = ui_w.upgrade() {
                ui.set_status(
                    if on {
                        format!("系统代理 → 127.0.0.1:{port}")
                    } else {
                        "系统代理已关闭".to_string()
                    }
                    .into(),
                );
            }
        });
    }

    // 模式
    {
        let ui_w = ui.as_weak();
        ui.on_set_mode(move |m| {
            if let Some(ui) = ui_w.upgrade() {
                ui.set_mode(m);
                let label = match m {
                    0 => "规则",
                    1 => "全局",
                    _ => "直连",
                };
                ui.set_status(format!("模式：{label}（下一版写入 routing）").into());
            }
        });
    }

    // 并发测速
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_probe_all(move || {
            let nodes = rt2.lock().unwrap().nodes.clone();
            if nodes.is_empty() {
                if let Some(ui) = ui_w.upgrade() {
                    ui.set_status("先导入订阅".into());
                }
                return;
            }
            if let Some(ui) = ui_w.upgrade() {
                ui.set_status(format!("测速中（{} 条，TCP 握手）…", nodes.len()).into());
            }
            let rt3 = rt2.clone();
            let ui_w2 = ui_w.clone();
            std::thread::spawn(move || {
                let res = v2ctl::speed::probe_all(&nodes, 32, 5000);
                let delays: HashMap<usize, u32> = res
                    .iter()
                    .filter_map(|r| r.latency_ms.map(|ms| (r.index, ms)))
                    .collect();
                let all: HashMap<usize, u32> = delays.clone();
                let ok = res.iter().filter(|r| r.ok()).count();
                let rt4 = rt3.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    let mut rt = rt4.lock().unwrap();
                    rt.delays = all;
                    let ui = ui_w2.upgrade();
                    if let Some(ui) = ui {
                        push_nodes(&ui, &rt);
                        ui.set_status(format!("测速完成：{ok}/{} 可连通", nodes.len()).into());
                    } else {
                        let _ = delays;
                    }
                });
            });
        });
    }

    // 打开目录
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_open_dir(move || {
            let dir = rt2.lock().unwrap().dir.clone();
            let _ = Command::new("explorer.exe").arg(dir).spawn();
            // 顺便把 core.log 尾部刷进日志页
            let log = tail_log(&rt2.lock().unwrap().dir, 80);
            if let Some(ui) = ui_w.upgrade() {
                ui.set_log_text(log.into());
            }
        });
    }

    // 刷新日志
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_reload_log(move || {
            let log = tail_log(&rt2.lock().unwrap().dir, 80);
            if let Some(ui) = ui_w.upgrade() {
                ui.set_log_text(log.into());
            }
        });
    }

    // 保存设置
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_apply_settings(move |port, lan, insecure| {
            let mut rt = rt2.lock().unwrap();
            if let Ok(p) = port.trim().parse::<u16>() {
                if (1024..=65535).contains(&p) {
                    rt.settings.local_port = p;
                }
            }
            rt.settings.allow_lan = lan;
            rt.settings.allow_insecure = insecure;
            let sp = rt.dir.join("settings.json");
            let r = rt.settings.save(&sp);
            let line = stat_line(&rt.nodes, &rt.settings);
            let msg = match r {
                Ok(()) => format!("设置已保存 · 端口 {}", rt.settings.local_port),
                Err(e) => format!("保存失败：{e}"),
            };
            drop(rt);
            if let Some(ui) = ui_w.upgrade() {
                ui.set_status(msg.into());
                ui.set_stat_line(line.into());
            }
        });
    }

    // 单站解锁测试
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_test_site(move |i| {
            let idx = i.max(0) as usize;
            let (port, running) = {
                let rt = rt2.lock().unwrap();
                (rt.settings.local_port, rt.child.is_some())
            };
            if !running {
                if let Some(u) = ui_w.upgrade() {
                    u.set_status("先连接内核，解锁测试才走代理".into());
                }
                return;
            }
            let Some((name, url)) = SITES.get(idx).copied() else {
                return;
            };
            if let Some(u) = ui_w.upgrade() {
                set_site(&u, idx, 3, "检测中");
                u.set_status(format!("检测 {name} …").into());
            }
            let ui_w2 = ui_w.clone();
            std::thread::spawn(move || {
                let (st, detail) = probe_site(url, port);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_w2.upgrade() {
                        set_site(&u, idx, st, &detail);
                        u.set_status(format!("{name}：{detail}").into());
                    }
                });
            });
        });
    }

    // 测试全部
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_test_all(move || {
            let (port, running) = {
                let rt = rt2.lock().unwrap();
                (rt.settings.local_port, rt.child.is_some())
            };
            if !running {
                if let Some(u) = ui_w.upgrade() {
                    u.set_status("先连接内核，解锁测试才走代理".into());
                }
                return;
            }
            if let Some(u) = ui_w.upgrade() {
                u.set_testing_all(true);
                for i in 0..SITES.len() {
                    set_site(&u, i, 3, "检测中");
                }
                u.set_status("解锁测试中…".into());
            }
            let ui_w2 = ui_w.clone();
            std::thread::spawn(move || {
                let mut ok = 0usize;
                for (i, (_name, url)) in SITES.iter().enumerate() {
                    let (st, detail) = probe_site(url, port);
                    if st == 1 {
                        ok += 1;
                    }
                    let w = ui_w2.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(u) = w.upgrade() {
                            set_site(&u, i, st, &detail);
                        }
                    });
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_w2.upgrade() {
                        u.set_testing_all(false);
                        u.set_status(format!("解锁测试完成：{ok}/{} 可用", SITES.len()).into());
                    }
                });
            });
        });
    }

    // 更新 GeoData
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_update_geo(move || {
            let dir = rt2.lock().unwrap().dir.clone();
            if let Some(u) = ui_w.upgrade() {
                u.set_status("正在下载 geoip.dat / geosite.dat …".into());
            }
            let ui_w2 = ui_w.clone();
            std::thread::spawn(move || {
                let a = download(
                    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geoip.dat",
                    &dir.join("geoip.dat"),
                );
                let b = download(
                    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geosite.dat",
                    &dir.join("geosite.dat"),
                );
                let msg = match (a, b) {
                    (Ok(()), Ok(())) => "GeoData 已更新，重连后生效".to_string(),
                    (Err(e), _) | (_, Err(e)) => format!("GeoData 更新失败：{e}"),
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_w2.upgrade() {
                        u.set_status(msg.into());
                    }
                });
            });
        });
    }

    // 主题
    {
        let rt2 = rt.clone();
        ui.on_set_theme(move |m| {
            let dir = rt2.lock().unwrap().dir.clone();
            let _ = std::fs::write(dir.join("theme.txt"), m.to_string());
        });
    }

    // 开机自启
    {
        let ui_w = ui.as_weak();
        ui.on_toggle_autostart(move |on| {
            let exe = std::env::current_exe().unwrap_or_default();
            let r = if on {
                quiet(Command::new("reg"))
                    .args([
                        "add",
                        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        "/v",
                        "v2ng-win",
                        "/t",
                        "REG_SZ",
                        "/d",
                        &format!("\"{}\"", exe.display()),
                        "/f",
                    ])
                    .output()
            } else {
                quiet(Command::new("reg"))
                    .args([
                        "delete",
                        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        "/v",
                        "v2ng-win",
                        "/f",
                    ])
                    .output()
            };
            let ok = matches!(&r, Ok(o) if o.status.success());
            if let Some(u) = ui_w.upgrade() {
                u.set_autostart(if on { ok } else { false });
                u.set_status(
                    if ok {
                        if on { "已加入开机自启" } else { "已取消开机自启" }
                    } else {
                        "自启注册失败"
                    }
                    .into(),
                );
            }
        });
    }

    // 日志等级循环
    {
        let ui_w = ui.as_weak();
        let rt2 = rt.clone();
        ui.on_cycle_log_level(move || {
            const LV: [&str; 4] = ["error", "warning", "info", "debug"];
            let mut rt = rt2.lock().unwrap();
            let cur = LV
                .iter()
                .position(|x| *x == rt.settings.log_level)
                .unwrap_or(1);
            let next = LV[(cur + 1) % LV.len()].to_string();
            rt.settings.log_level = next.clone();
            let sp = rt.dir.join("settings.json");
            let _ = rt.settings.save(&sp);
            drop(rt);
            if let Some(u) = ui_w.upgrade() {
                u.set_log_level(next.clone().into());
                u.set_status(format!("日志等级：{next}（重连生效）").into());
            }
        });
    }

    // 退出
    {
        let rt2 = rt.clone();
        ui.on_quit_app(move || {
            if let Ok(mut rt) = rt2.lock() {
                stop_core(&mut rt);
            }
            std::process::exit(0);
        });
    }

    ui.run()
}
