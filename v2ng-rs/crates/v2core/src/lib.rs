//! JNI 核心：Kotlin 只把 tun fd 交进来，其余全在 Rust 里。
//!
//! 链路：tun fd -> hev-socks5-tunnel(C, dlopen) -> 127.0.0.1:socksPort
//!       -> Xray(独立进程, 由 Rust 生成配置并拉起) -> 远端节点

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::raw::c_int;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use libloading::Library;

use v2ctl::{config, load_profile, settings::Settings};

const OK: jint = 0;
const ERR_CONFIG: jint = -1;
const ERR_XRAY: jint = -2;
const ERR_TUN: jint = -3;

struct Hev {
    _lib: Library,
    quit: unsafe extern "C" fn(),
    stats: unsafe extern "C" fn(*mut usize, *mut usize, *mut usize, *mut usize),
    thread: Option<std::thread::JoinHandle<()>>,
}

struct Core {
    xray: Child,
    hev: Hev,
    log: PathBuf,
}

static CORE: OnceLock<Mutex<Option<Core>>> = OnceLock::new();

fn state() -> &'static Mutex<Option<Core>> {
    CORE.get_or_init(|| Mutex::new(None))
}

fn log_to(path: &Path, msg: &str) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{msg}");
    }
}

fn jstr(env: &mut JNIEnv, s: JString) -> String {
    env.get_string(&s).map(|v| v.into()).unwrap_or_default()
}

fn read_sub(data_dir: &Path) -> Option<Vec<u8>> {
    for p in [data_dir.join("sub.txt"), data_dir.join("sub").join("sub.txt")] {
        if let Ok(b) = fs::read(&p) {
            if !b.is_empty() {
                return Some(b);
            }
        }
    }
    None
}

unsafe fn sym<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
    lib.get::<T>(name)
        .map(|s| *s)
        .map_err(|e| format!("symbol {}: {e}", String::from_utf8_lossy(name)))
}

#[no_mangle]
pub extern "system" fn Java_app_v2ng_rs_V2RayVpnService_nativeVersion<'l>(
    env: JNIEnv<'l>,
    _c: JClass<'l>,
) -> jstring {
    let s = format!("v2core {}", env!("CARGO_PKG_VERSION"));
    env.new_string(s)
        .map(|v| v.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

/// 返回 0 成功；负数见 ERR_*。tun fd 来自 VpnService.establish()。
#[no_mangle]
pub extern "system" fn Java_app_v2ng_rs_V2RayVpnService_nativeStart<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
    fd: jint,
    index: jint,
    data_dir: JString<'l>,
    xray_path: JString<'l>,
    hev_path: JString<'l>,
    socks_port: jint,
    mtu: jint,
) -> jint {
    let data_dir = PathBuf::from(jstr(&mut env, data_dir));
    let xray_path = jstr(&mut env, xray_path);
    let hev_path = jstr(&mut env, hev_path);
    let log = data_dir.join("core.log");
    let _ = fs::create_dir_all(&data_dir);

    let mut guard = match state().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(mut c) = guard.take() {
        log_to(&log, "nativeStart: 已有实例，先停止");
        shutdown(&mut c, &log);
    }

    let settings_path = data_dir.join("settings.json");
    let mut settings = Settings::load(&settings_path);
    if socks_port > 0 {
        settings.local_port = socks_port as u16;
    }

    let sub = match read_sub(&data_dir) {
        Some(b) => b,
        None => {
            log_to(&log, "nativeStart: 找不到 sub.txt");
            return ERR_CONFIG;
        }
    };
    let (nodes, stats) = load_profile(&sub);
    log_to(&log, &format!("订阅解析 {} 条, 失败 {}", nodes.len(), stats.failed));
    let node = match nodes.get(index.max(0) as usize) {
        Some(n) => n.clone(),
        None => {
            log_to(&log, &format!("nativeStart: index {index} 越界"));
            return ERR_CONFIG;
        }
    };

    let cfg = match config::build_config(&node, &settings) {
        Ok(v) => v,
        Err(e) => {
            log_to(&log, &format!("nativeStart: 生成配置失败 {e}"));
            return ERR_CONFIG;
        }
    };
    let cfg_path = data_dir.join("xray.json");
    if fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap_or_default()).is_err() {
        return ERR_CONFIG;
    }
    log_to(&log, &format!("节点 {} [{:?}]", node.name, node.proto));

    let mut cmd = Command::new(&xray_path);
    cmd.arg("run")
        .arg("-c")
        .arg(&cfg_path)
        .env("XRAY_LOCATION_ASSET", &data_dir)
        .stdin(Stdio::null());
    match File::create(&log) {
        Ok(f) => {
            cmd.stdout(Stdio::from(f.try_clone().unwrap())).stderr(Stdio::from(f));
        }
        Err(_) => {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
    }
    let mut xray = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            log_to(&log, &format!("nativeStart: 拉起 Xray 失败 {e}"));
            return ERR_XRAY;
        }
    };
    std::thread::sleep(Duration::from_millis(500));
    if let Ok(Some(st)) = xray.try_wait() {
        log_to(&log, &format!("nativeStart: Xray 启动即退出 code={:?}", st.code()));
        return ERR_XRAY;
    }

    let lib = match unsafe { Library::new(&hev_path) } {
        Ok(l) => l,
        Err(e) => {
            log_to(&log, &format!("nativeStart: 加载 hev 失败 {e}"));
            let _ = xray.kill();
            return ERR_TUN;
        }
    };
    let main_fn: unsafe extern "C" fn(*const std::os::raw::c_char, c_int) -> c_int =
        match unsafe { sym(&lib, b"hev_socks5_tunnel_main\0") } {
            Ok(f) => f,
            Err(e) => {
                log_to(&log, &format!("nativeStart: {e}"));
                let _ = xray.kill();
                return ERR_TUN;
            }
        };
    let quit: unsafe extern "C" fn() = match unsafe { sym(&lib, b"hev_socks5_tunnel_quit\0") } {
        Ok(f) => f,
        Err(e) => {
            log_to(&log, &format!("nativeStart: {e}"));
            let _ = xray.kill();
            return ERR_TUN;
        }
    };
    let stats_fn: unsafe extern "C" fn(*mut usize, *mut usize, *mut usize, *mut usize) =
        match unsafe { sym(&lib, b"hev_socks5_tunnel_stats\0") } {
            Ok(f) => f,
            Err(_) => no_stats,
        };

    let hev_cfg = data_dir.join("hev.yaml");
    let yaml = format!(
        "tunnel:\n  mtu: {mtu}\nsocks5:\n  port: {socks_port}\n  address: '127.0.0.1'\n  udp: 'udp'\nmisc:\n  task-stack-size: 20480\n  log-level: warn\n"
    );
    if fs::write(&hev_cfg, yaml).is_err() {
        log_to(&log, "nativeStart: 写 hev.yaml 失败");
        let _ = xray.kill();
        return ERR_TUN;
    }
    let cfg_c = match std::ffi::CString::new(hev_cfg.to_string_lossy().as_bytes()) {
        Ok(c) => c,
        Err(_) => return ERR_TUN,
    };

    let log_path = log.clone();
    let thread = std::thread::spawn(move || {
        log_to(&log_path, &format!("hev main fd={fd}"));
        let rc = unsafe { main_fn(cfg_c.as_ptr(), fd) };
        log_to(&log_path, &format!("hev 退出 rc={rc}"));
    });

    guard.replace(Core { xray, hev: Hev { _lib: lib, quit, stats: stats_fn, thread: Some(thread) }, log });
    OK
}

unsafe extern "C" fn no_stats(_a: *mut usize, _b: *mut usize, _c: *mut usize, _d: *mut usize) {}

fn shutdown(c: &mut Core, log: &Path) {
    unsafe { (c.hev.quit)() };
    if let Some(t) = c.hev.thread.take() {
        let _ = t.join();
    }
    let _ = c.xray.kill();
    let _ = c.xray.wait();
    log_to(log, "已停止内核与隧道");
}

#[no_mangle]
pub extern "system" fn Java_app_v2ng_rs_V2RayVpnService_nativeStop<'l>(
    _env: JNIEnv<'l>,
    _c: JClass<'l>,
) {
    let mut guard = match state().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(mut c) = guard.take() {
        let log = c.log.clone();
        shutdown(&mut c, &log);
    }
}

/// [上行字节, 下行字节]
#[no_mangle]
pub extern "system" fn Java_app_v2ng_rs_V2RayVpnService_nativeTraffic<'l>(
    env: JNIEnv<'l>,
    _c: JClass<'l>,
) -> jni::sys::jlongArray {
    let mut tx_bytes = 0usize;
    let mut rx_bytes = 0usize;
    {
        let guard = match state().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(c) = guard.as_ref() {
            let (mut tp, mut rx_p) = (0usize, 0usize);
            unsafe { (c.hev.stats)(&mut tp, &mut tx_bytes, &mut rx_p, &mut rx_bytes) };
        }
    }
    let arr = match env.new_long_array(2) {
        Ok(a) => a,
        Err(_) => return std::ptr::null_mut(),
    };
    let vals: [jlong; 2] = [tx_bytes as jlong, rx_bytes as jlong];
    let _ = env.set_long_array_region(&arr, 0, &vals);
    arr.into_raw()
}
