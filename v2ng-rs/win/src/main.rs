use slint::{ComponentHandle, ModelRc, VecModel};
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

/// 便携模式：exe 同目录放了 xray.exe，就把配置目录放在 exe 旁边（免安装、U 盘可带走）
fn store_dir() -> PathBuf {
    if let Some(d) = exe_dir() {
        if d.join("xray.exe").exists() {
            let _ = std::fs::create_dir_all(&d);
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
        push_nodes(&ui, &rt);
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
                let res = download(url.trim(), &p);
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

    ui.run()
}
