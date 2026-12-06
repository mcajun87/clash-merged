slint::include_modules!();

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use slint::{Model, ModelRc, SharedString, VecModel};
use v2ctl::{load_profile, settings::Settings, Node};

fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("V2NG_HOME") {
        return PathBuf::from(d);
    }
    std::env::var("HOME")
        .or_else(|_| std::env::var("APPDATA"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".v2ng-rs")
}

fn ss(v: &str) -> SharedString {
    SharedString::from(v)
}

struct Rows {
    list: Vec<SettingRow>,
}

fn switch_row(key: &str, section: &str, title: &str, desc: &str, value: bool) -> SettingRow {
    SettingRow {
        key: ss(key),
        section: ss(section),
        title: ss(title),
        desc: ss(desc),
        kind: 0,
        value,
        text: ss(""),
    }
}

fn value_row(key: &str, section: &str, title: &str, desc: &str, text: &str) -> SettingRow {
    SettingRow {
        key: ss(key),
        section: ss(section),
        title: ss(title),
        desc: ss(desc),
        kind: 1,
        value: false,
        text: ss(text),
    }
}

fn build_rows(s: &Settings) -> Vec<SettingRow> {
    vec![
        // 基础
        switch_row("traffic_probe", "基础", "启用流量探测", "从流量中探测域名（默认启用）", s.traffic_probe),
        switch_row("route_only", "基础", "启用 routeOnly", "将嗅探得到的域名仅用于路由，代理目标地址仍为 IP", s.route_only),
        switch_row("safe_browsing", "基础", "安全浏览", "连接时拦截已知的恶意软件、钓鱼和挖矿域名", s.safe_browsing),
        switch_row("boot_connect", "基础", "开机时自动连接", "开机时自动连接选择的服务器，可能会不成功", s.boot_connect),
        // 功能
        switch_row("auto_switch_on_fail", "功能", "连接失败自动切换", "连接失败时自动切换到其他服务器", s.auto_switch_on_fail),
        // VPN
        switch_row("ipv6", "VPN 设置", "启用 IPv6", "为 VPN 接口添加 IPv6 地址和路由", s.ipv6),
        switch_row("ipv6_prefer", "VPN 设置", "IPv6 优先", "解析域名时优先使用 IPv6 地址", s.ipv6_prefer),
        switch_row("local_dns", "VPN 设置", "启用本地 DNS", "DNS 请求由本地 core 模块处理", s.local_dns),
        switch_row("fake_dns", "VPN 设置", "启用虚拟 DNS", "本地返回虚构解析结果（减低延时 但个别应用可能无法使用）", s.fake_dns),
        switch_row("http_proxy_to_vpn", "VPN 设置", "追加 HTTP 代理至 VPN", "浏览器 / 一些支持的应用将直接使用 HTTP 代理", s.http_proxy_to_vpn),
        value_row("local_dns_port", "VPN 设置", "本地 DNS 端口", "", &s.local_dns_port.to_string()),
        value_row("vpn_dns", "VPN 设置", "VPN DNS（仅支持 IPv4/v6）", "", &s.vpn_dns),
        value_row("probe_site", "VPN 设置", "节点检测网站", "可选，每行一个网站", if s.probe_site.is_empty() { "默认" } else { &s.probe_site }),
        switch_row("bypass_lan", "VPN 设置", "VPN 是否绕过局域网", "绕过", s.bypass_lan),
        value_row("iface_addr", "VPN 设置", "VPN 接口地址", "", &s.iface_addr),
        value_row("mtu", "VPN 设置", "VPN MTU（默认 1500）", "", &s.mtu.to_string()),
        switch_row("new_tun", "VPN 设置", "启用新的 TUN 功能", "启用后 TUN 使用 hev-socks5-tunnel 否则使用 tun2socks", s.new_tun),
        switch_row("xray_tun", "VPN 设置", "使用 Xray 核心 TUN", "实验功能：把 VPN 流量直接交给升级后的核心处理", s.xray_tun),
        value_row("hevtun_log", "VPN 设置", "HevTun 日志级别", "", &s.hevtun_log),
        value_row("hevtun_timeout", "VPN 设置", "HevTun 读写超时 (ms)", "", &s.hevtun_timeout_ms.to_string()),
        // 显示
        switch_row("speed_display", "显示", "启用速度显示", "在通知中显示当前速度", s.speed_display),
        switch_row("delete_confirm", "显示", "删除配置确认", "删除配置是否需要用户二次确认", s.delete_confirm),
        switch_row("two_columns", "显示", "启用双列显示", "配置列表以双列显示，需要重启应用生效", s.two_columns),
        switch_row("show_all_groups", "显示", "启用显示所有组", "添加一个额外的“所有选项卡”页面", s.show_all_groups),
        switch_row("one_tap_hint", "显示", "显示新手一键优化提示", "在节点分组栏下方显示新手操作卡片", s.one_tap_hint),
        switch_row("home_diag", "显示", "显示首页诊断按钮", "在首页底部显示节点诊断按钮", s.home_diag),
        value_row("language", "显示", "语言", "", &s.language),
        value_row("theme", "显示", "界面颜色设置", "", &s.theme),
        // Mux / Fragment / 订阅
        switch_row("mux_enabled", "Mux 多路复用", "启用 Mux 多路复用", "TCP 复用子链接数", s.mux_enabled),
        value_row("mux_concurrency", "Mux 多路复用", "复用子链接数", "", &s.mux_concurrency.to_string()),
        switch_row("fragment_enabled", "分片 (Fragment)", "启用分片 (Fragment)", "分片包长（最小 - 最大）", s.fragment_enabled),
        value_row("fragment_range", "分片 (Fragment)", "分片包长", "", &s.fragment_range),
        switch_row("sub_auto_update", "订阅分组", "自动更新订阅", "自动更新间隔（分钟，最小值 15）", s.sub_auto_update),
        value_row("sub_update_interval", "订阅分组", "自动更新间隔（分钟）", "", &s.sub_update_interval_min.to_string()),
        // 核心
        switch_row("enable_local_proxy", "核心设置", "启用本地代理", "不开启时没有 socks 代理，无法通过代理更新订阅等", s.enable_local_proxy),
        switch_row("allow_lan", "核心设置", "允许来自局域网的连接", "其他设备可以使用 socks/http 协议通过您的 IP 地址连接", s.allow_lan),
        switch_row("allow_insecure", "核心设置", "跳过证书验证 (allowInsecure)", "传输层安全选 tls 时，默认跳过证书验证", s.allow_insecure),
        value_row("local_port", "核心设置", "本地代理端口", "", &s.local_port.to_string()),
        switch_row("dynamic_port", "核心设置", "启用动态本地代理端口", "每次生成 inbound 时随机生成一个本地代理端口", s.dynamic_port),
        value_row("proxy_user", "核心设置", "本地代理用户名（可选）", "", if s.proxy_user.is_empty() { "未设置" } else { &s.proxy_user }),
        value_row("proxy_pass", "核心设置", "本地代理密码（可选）", "", if s.proxy_pass.is_empty() { "未设置" } else { "已设置" }),
        switch_row("socks_udp", "核心设置", "SOCKS5 UDP", "使用 UDP 时，socks5 认证并不完全安全", s.socks_udp),
        value_row("remote_dns", "核心设置", "远程 DNS (udp/tcp/https/quic)", "", &s.remote_dns),
        value_row("domestic_dns", "核心设置", "境内 DNS（可选）", "", &s.domestic_dns),
        value_row("log_level", "核心设置", "日志级别", "", &s.log_level),
        // 进阶
        switch_row("crash_forensic", "进阶设置", "本地崩溃取证", "仅用于测试排障。在本机私有保存崩溃记录，不会自动上传", s.crash_forensic),
        value_row("test_url", "进阶设置", "真连接延迟测试网址 (http/https)", "", &s.test_url),
        value_row("test_concurrency", "进阶设置", "真连接延迟测试并发数量", "", &s.test_concurrency.to_string()),
        value_row("conn_info_url", "进阶设置", "当前连接信息测试网址", "", &s.conn_info_url),
        value_row("mode", "进阶设置", "模式", "", &s.mode),
    ]
}

fn apply_toggle(s: &mut Settings, key: &str) {
    match key {
        "traffic_probe" => s.traffic_probe = !s.traffic_probe,
        "route_only" => s.route_only = !s.route_only,
        "safe_browsing" => s.safe_browsing = !s.safe_browsing,
        "boot_connect" => s.boot_connect = !s.boot_connect,
        "auto_switch_on_fail" => s.auto_switch_on_fail = !s.auto_switch_on_fail,
        "ipv6" => s.ipv6 = !s.ipv6,
        "ipv6_prefer" => s.ipv6_prefer = !s.ipv6_prefer,
        "local_dns" => s.local_dns = !s.local_dns,
        "fake_dns" => s.fake_dns = !s.fake_dns,
        "http_proxy_to_vpn" => s.http_proxy_to_vpn = !s.http_proxy_to_vpn,
        "bypass_lan" => s.bypass_lan = !s.bypass_lan,
        "new_tun" => s.new_tun = !s.new_tun,
        "xray_tun" => s.xray_tun = !s.xray_tun,
        "speed_display" => s.speed_display = !s.speed_display,
        "delete_confirm" => s.delete_confirm = !s.delete_confirm,
        "two_columns" => s.two_columns = !s.two_columns,
        "show_all_groups" => s.show_all_groups = !s.show_all_groups,
        "one_tap_hint" => s.one_tap_hint = !s.one_tap_hint,
        "home_diag" => s.home_diag = !s.home_diag,
        "mux_enabled" => s.mux_enabled = !s.mux_enabled,
        "fragment_enabled" => s.fragment_enabled = !s.fragment_enabled,
        "sub_auto_update" => s.sub_auto_update = !s.sub_auto_update,
        "enable_local_proxy" => s.enable_local_proxy = !s.enable_local_proxy,
        "allow_lan" => s.allow_lan = !s.allow_lan,
        "allow_insecure" => s.allow_insecure = !s.allow_insecure,
        "dynamic_port" => s.dynamic_port = !s.dynamic_port,
        "socks_udp" => s.socks_udp = !s.socks_udp,
        "crash_forensic" => s.crash_forensic = !s.crash_forensic,
        _ => {}
    }
}

fn to_items(nodes: &[Node]) -> Vec<NodeItem> {
    nodes
        .iter()
        .map(|n| NodeItem {
            name: ss(&n.name),
            addr: ss(&n.addr()),
            proto: ss(n.proto.label()),
            latency: -1,
            usable: n.proto.xray_native(),
        })
        .collect()
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let home = data_dir();
    let settings_path = home.join("settings.json");
    let settings = Rc::new(RefCell::new(Settings::load(&settings_path)));

    let sub_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("V2NG_SUB")
                .ok()
                .map(PathBuf::from)
                .filter(|p| p.exists())
        })
        .unwrap_or_else(|| home.join("sub.txt"));

    let nodes: Vec<Node> = std::fs::read(&sub_path)
        .map(|b| load_profile(&b).0)
        .unwrap_or_default();
    let items = to_items(&nodes);

    let ui = AppWindow::new()?;
    let rows = Rc::new(VecModel::from(build_rows(&settings.borrow())));
    let node_model = Rc::new(VecModel::from(items));

    ui.set_nodes(ModelRc::from(node_model.clone()));
    ui.set_rows(ModelRc::from(rows.clone()));
    ui.set_routes(ModelRc::new(VecModel::from(vec![
        RouteRow { title: ss("Google cn"), body: ss("[domain:googleapis.cn, proxy]"), outbound: ss("proxy"), enabled: settings.borrow().rule_google_cn, builtin: true },
        RouteRow { title: ss("阻断udp443"), body: ss("443"), outbound: ss("block"), enabled: settings.borrow().rule_block_udp443, builtin: true },
        RouteRow { title: ss("绕过局域网IP"), body: ss("[geoip:private]"), outbound: ss("direct"), enabled: settings.borrow().rule_bypass_lan_ip, builtin: true },
        RouteRow { title: ss("绕过局域网域名"), body: ss("[geosite:private]"), outbound: ss("direct"), enabled: settings.borrow().rule_bypass_lan_domain, builtin: true },
        RouteRow { title: ss("绕过中国公共DNSIP"), body: ss("[223.5.5.5, 223.6.6.6, 2400:3200::1]"), outbound: ss("direct"), enabled: settings.borrow().rule_bypass_cn_dns_ip, builtin: true },
        RouteRow { title: ss("绕过中国公共DNS域名"), body: ss("[domain:alidns.com, domain:doh.pub]"), outbound: ss("direct"), enabled: settings.borrow().rule_bypass_cn_dns_domain, builtin: true },
        RouteRow { title: ss("绕过中国IP"), body: ss("[geoip:cn]"), outbound: ss("direct"), enabled: settings.borrow().rule_bypass_cn_ip, builtin: true },
        RouteRow { title: ss("绕过中国域名"), body: ss("[geosite:cn]"), outbound: ss("direct"), enabled: settings.borrow().rule_bypass_cn_domain, builtin: true },
    ])));

    {
        let ui_weak = ui.as_weak();
        let rows = rows.clone();
        let settings = settings.clone();
        let path = settings_path.clone();
        ui.on_toggle_row(move |idx| {
            let i = idx as usize;
            let mut model_row = rows.row_data(i).unwrap();
            apply_toggle(&mut settings.borrow_mut(), model_row.key.as_str());
            settings.borrow().save(&path).ok();
            model_row.value = !model_row.value;
            rows.set_row_data(i, model_row);
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_rows(ModelRc::from(rows.clone()));
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_navigate(move |p| {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_page(p);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_pick_node(move |i| {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_selected(i);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_toggle_connect(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let now = !ui.get_connected();
                ui.set_connected(now);
                ui.set_status_text(ss(if now { "已连接" } else { "未连接" }));
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let settings = settings.clone();
        ui.on_toggle_route(move |idx| {
            let i = idx as usize;
            let mut s = settings.borrow_mut();
            match i {
                0 => s.rule_google_cn = !s.rule_google_cn,
                1 => s.rule_block_udp443 = !s.rule_block_udp443,
                2 => s.rule_bypass_lan_ip = !s.rule_bypass_lan_ip,
                3 => s.rule_bypass_lan_domain = !s.rule_bypass_lan_domain,
                4 => s.rule_bypass_cn_dns_ip = !s.rule_bypass_cn_dns_ip,
                5 => s.rule_bypass_cn_dns_domain = !s.rule_bypass_cn_dns_domain,
                6 => s.rule_bypass_cn_ip = !s.rule_bypass_cn_ip,
                7 => s.rule_bypass_cn_domain = !s.rule_bypass_cn_domain,
                _ => {}
            }
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_page(2);
            }
        });
    }

    ui.run()?;
    Ok(())
}

#[cfg(target_os = "android")]
fn boot_log(msg: &str) {
    use std::io::Write;

    static DIRS: std::sync::OnceLock<Vec<std::path::PathBuf>> = std::sync::OnceLock::new();
    let dirs = DIRS.get_or_init(|| {
        let mut v = Vec::new();
        if let Ok(internal) = std::env::var("V2NG_HOME") {
            if !internal.is_empty() {
                v.push(std::path::PathBuf::from(&internal));
                let ext = internal
                    .replace("/data/user/0/", "/storage/emulated/0/Android/data/")
                    .replace("/data/data/", "/storage/emulated/0/Android/data/");
                if ext != internal {
                    v.push(std::path::PathBuf::from(ext));
                }
            }
        }
        v
    });

    for d in dirs {
        let _ = std::fs::create_dir_all(d);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(d.join("boot.log"))
        {
            let _ = writeln!(f, "    [native] {msg}");
        }
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub fn android_main(app: slint::android::AndroidApp) {
    if let Some(dir) = app.internal_data_path() {
        std::env::set_var("V2NG_HOME", dir);
    }
    boot_log("android_main: enter");
    std::panic::set_hook(Box::new(|info| {
        boot_log(&format!("PANIC: {info}"));
    }));

    match slint::android::init(app) {
        Ok(()) => boot_log("slint android init: ok"),
        Err(e) => {
            boot_log(&format!("slint android init: FAILED {e}"));
            return;
        }
    }
    boot_log("run: start");
    match run() {
        Ok(()) => boot_log("run: returned Ok (窗口已关闭)"),
        Err(e) => boot_log(&format!("run: returned Err {e}")),
    }
}
