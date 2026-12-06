// sing-box 引擎的运行时：进程管理、配置落盘、节点切换、TCP 延迟测量。

use super::v2core_logic::{self, UriNode};
use super::{CmdResult, CommandFailure};
use serde::{Deserialize, Serialize};
use std::sync::{Mutex, OnceLock};

pub const ENGINE_PORT: u16 = 7907;

#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
pub struct V2NodeView {
    pub index: usize,
    pub name: std::string::String,
    pub scheme: std::string::String,
    pub server: std::string::String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
pub struct V2ProfileInfo {
    pub uid: std::string::String,
    pub nodes: Vec<V2NodeView>,
    pub selected: usize,
    pub running: bool,
    pub port: u16,
    pub skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
pub struct V2Delay {
    pub index: usize,
    pub latency_ms: i64,
    pub error: Option<std::string::String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStore {
    selected: usize,
    nodes: Vec<UriNode>,
}

fn failure(detail: impl std::string::ToString) -> CommandFailure {
    CommandFailure {
        code: None,
        detail: detail.to_string(),
        operation: None,
    }
}

fn store_path(uid: &str) -> Result<std::path::PathBuf, CommandFailure> {
    let dir = crate::utils::dirs::app_profiles_dir().map_err(failure)?;
    Ok(dir.join(format!("{uid}.v2n.json")))
}

fn work_dir() -> Result<std::path::PathBuf, CommandFailure> {
    let dir = crate::utils::dirs::app_home_dir().map_err(failure)?.join("v2core");
    std::fs::create_dir_all(&dir).map_err(failure)?;
    Ok(dir)
}

/// 订阅原文如果是节点链接列表，就落盘节点、把 profile 换成指向本机引擎的壳配置。
/// 返回替换后的正文；不是链接列表时原样返回。
pub fn rewrite_profile(uid: &str, body: String) -> String {
    let nodes = match v2core_logic::parse_links(&body) {
        Ok(nodes) => nodes,
        Err(_) => return body,
    };
    let selected = read_store(uid).map(|store| store.selected).unwrap_or(0);
    let selected = if selected >= nodes.len() { 0 } else { selected };
    let store = NodeStore {
        selected,
        nodes: nodes.clone(),
    };
    write_store(uid, &store);
    if engine_idle() {
        let _ = start(uid, &store);
    }
    v2core_logic::mihomo_stub(ENGINE_PORT)
}

fn engine_idle() -> bool {
    engine_cell()
        .lock()
        .map(|guard| guard.is_none())
        .unwrap_or(false)
}

fn write_store(uid: &str, store: &NodeStore) {
    if let Ok(path) = store_path(uid) {
        if let Ok(text) = serde_json::to_string(store) {
            let _ = std::fs::write(path, text);
        }
    }
}

fn read_store(uid: &str) -> Option<NodeStore> {
    let path = store_path(uid).ok()?;
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

pub struct Engine {
    pub uid: std::string::String,
    pub child: Option<std::process::Child>,
}

static ENGINE: OnceLock<Mutex<Option<Engine>>> = OnceLock::new();

fn engine_cell() -> &'static Mutex<Option<Engine>> {
    ENGINE.get_or_init(|| Mutex::new(None))
}

fn binary() -> Result<std::path::PathBuf, CommandFailure> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("v2core.exe"));
            candidates.push(dir.join("v2core"));
        }
    }
    let triple = "x86_64-pc-windows-msvc";
    candidates.push(std::path::PathBuf::from(format!(
        "src-tauri/binaries/v2core-{triple}.exe"
    )));
    candidates.push(std::path::PathBuf::from(format!("binaries/v2core-{triple}.exe")));
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| failure("找不到 v2core 内核可执行文件"))
}

#[cfg(windows)]
fn spawn_hidden(path: &std::path::Path, config: &std::path::Path) -> std::io::Result<std::process::Child> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new(path)
        .arg("run")
        .arg("-c")
        .arg(config)
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
}

#[cfg(not(windows))]
fn spawn_hidden(path: &std::path::Path, config: &std::path::Path) -> std::io::Result<std::process::Child> {
    std::process::Command::new(path)
        .arg("run")
        .arg("-c")
        .arg(config)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
}

fn stop_locked(engine: &mut Option<Engine>) {
    if let Some(mut running) = engine.take() {
        if let Some(child) = running.child.take() {
            let mut child = child;
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub fn start(uid: &str, store: &NodeStore) -> Result<(), CommandFailure> {
    let node = store
        .nodes
        .get(store.selected)
        .ok_or_else(|| failure("没有选中的节点"))?;
    let config = v2core_logic::singbox_config(node, ENGINE_PORT).map_err(failure)?;
    let dir = work_dir()?;
    let config_path = dir.join("active.json");
    std::fs::write(
        &config_path,
        serde_json::to_vec(&config).map_err(failure)?,
    )
    .map_err(failure)?;
    let binary = binary()?;
    let mut guard = engine_cell().lock().map_err(failure)?;
    stop_locked(&mut guard);
    let child = spawn_hidden(&binary, &config_path).map_err(failure)?;
    *guard = Some(Engine {
        uid: uid.to_string(),
        child: Some(child),
    });
    Ok(())
}

/// 应用启动或切换订阅后，把当前订阅对应的内核拉起来。
pub fn ensure_active() {
    tauri::async_runtime::spawn(async {
        let draft = crate::config::Config::profiles().await;
        let snapshot = draft.data_arc();
        let Some(uid) = snapshot.current.clone() else {
            return;
        };
        if let Some(store) = read_store(uid.as_str()) {
            if is_running(uid.as_str()) {
                return;
            }
            let selected = if store.selected >= store.nodes.len() {
                0
            } else {
                store.selected
            };
            let store = NodeStore {
                selected,
                nodes: store.nodes,
            };
            let _ = start(uid.as_str(), &store);
        }
    });
}

pub fn is_running(uid: &str) -> bool {
    matches!(&*engine_cell().lock().unwrap_or_else(|e| e.into_inner()), Some(engine) if engine.uid == uid)
}

fn node_view(index: usize, node: &UriNode) -> V2NodeView {
    let mut server = std::string::String::new();
    let mut port = 0u16;
    if let Ok(outbound) = v2core_logic::uri_outbound(&node.link) {
        server = outbound
            .get("server")
            .or_else(|| {
                outbound
                    .get("peers")
                    .and_then(|peers| peers.get(0))
                    .and_then(|peer| peer.get("server"))
            })
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        port = outbound
            .get("server_port")
            .or_else(|| {
                outbound
                    .get("peers")
                    .and_then(|peers| peers.get(0))
                    .and_then(|peer| peer.get("server_port"))
            })
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
    }
    V2NodeView {
        index,
        name: node.name.clone(),
        scheme: node.scheme.clone(),
        server,
        port,
    }
}

fn info(uid: &str, store: NodeStore) -> V2ProfileInfo {
    let selected = if store.selected >= store.nodes.len() {
        0
    } else {
        store.selected
    };
    V2ProfileInfo {
        uid: uid.to_string(),
        nodes: store
            .nodes
            .iter()
            .enumerate()
            .map(|(index, node)| node_view(index, node))
            .collect(),
        selected,
        running: is_running(uid),
        port: ENGINE_PORT,
        skipped: 0,
    }
}

#[tauri::command]
#[specta::specta]
pub async fn v2_nodes(uid: std::string::String) -> CmdResult<V2ProfileInfo> {
    let store = read_store(&uid).ok_or_else(|| failure("这个订阅不是节点链接列表"))?;
    Ok(info(&uid, store))
}

#[tauri::command]
#[specta::specta]
pub async fn v2_select(uid: std::string::String, index: usize) -> CmdResult<V2ProfileInfo> {
    let mut store = read_store(&uid).ok_or_else(|| failure("这个订阅不是节点链接列表"))?;
    if index >= store.nodes.len() {
        return Err(failure("节点序号越界"));
    }
    store.selected = index;
    write_store(&uid, &store);
    start(&uid, &store)?;
    Ok(info(&uid, store))
}

#[tauri::command]
#[specta::specta]
pub async fn v2_ensure(uid: std::string::String) -> CmdResult<()> {
    let store = match read_store(&uid) {
        Some(store) => store,
        None => return Ok(()),
    };
    if is_running(&uid) {
        return Ok(());
    }
    let selected = if store.selected >= store.nodes.len() { 0 } else { store.selected };
    let store = NodeStore { selected, nodes: store.nodes };
    start(&uid, &store)?;
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn v2_stop() -> CmdResult<()> {
    let mut guard = engine_cell().lock().map_err(failure)?;
    stop_locked(&mut guard);
    Ok(())
}

fn probe(server: &str, port: u16, timeout: std::time::Duration) -> Result<u128, std::string::String> {
    use std::net::ToSocketAddrs;
    use std::time::Instant;
    let addr = (server, port)
        .to_socket_addrs()
        .map_err(|error| error.to_string())?
        .next()
        .ok_or_else(|| "解析不到地址".to_string())?;
    let start = Instant::now();
    std::net::TcpStream::connect_timeout(&addr, timeout).map_err(|error| error.to_string())?;
    Ok(start.elapsed().as_millis())
}

#[tauri::command(rename_all = "snake_case")]
#[specta::specta]
pub async fn v2_test_delay(
    uid: std::string::String,
    indices: Vec<usize>,
    timeout_ms: u16,
) -> CmdResult<Vec<V2Delay>> {
    let store = read_store(&uid).ok_or_else(|| failure("这个订阅不是节点链接列表"))?;
    let timeout = std::time::Duration::from_millis(timeout_ms.max(300) as u64);
    let targets: Vec<(usize, V2NodeView)> = indices
        .into_iter()
        .filter(|index| *index < store.nodes.len())
        .map(|index| (index, node_view(index, &store.nodes[index])))
        .collect();
    let results = tauri::async_runtime::spawn_blocking(move || {
        use std::sync::Arc;
        let queue = Arc::new(Mutex::new(targets));
        let sink: Arc<Mutex<Vec<V2Delay>>> = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::new();
        for _ in 0..24 {
            let queue = queue.clone();
            let sink = sink.clone();
            handles.push(std::thread::spawn(move || loop {
                let item = {
                    let mut guard = queue.lock().unwrap_or_else(|e| e.into_inner());
                    guard.pop()
                };
                let Some((index, node)) = item else { break };
                let result = if node.server.is_empty() || node.port == 0 {
                    Err("节点缺少地址".to_string())
                } else {
                    probe(&node.server, node.port, timeout).map(|ms| ms as i64)
                };
                let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
                guard.push(match result {
                    Ok(latency_ms) => V2Delay { index, latency_ms, error: None },
                    Err(error) => V2Delay { index, latency_ms: -1, error: Some(error) },
                });
            }));
        }
        for handle in handles {
            let _ = handle.join();
        }
        let mut list = Arc::try_unwrap(sink)
            .map_err(|_| ())
            .ok()
            .map(|cell| cell.into_inner().unwrap_or_else(|e| e.into_inner()))
            .unwrap_or_default();
        list.sort_by_key(|item| item.index);
        list
    })
    .await
    .map_err(failure)?;
    Ok(results)
}
