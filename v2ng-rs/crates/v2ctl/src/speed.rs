//! Latency probing: TCP handshake in parallel, plus the "one tap optimize" ranking.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::uri::Node;

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub index: usize,
    pub name: String,
    pub addr: String,
    pub latency_ms: Option<u32>,
}

impl ProbeResult {
    pub fn ok(&self) -> bool {
        self.latency_ms.is_some()
    }
}

fn probe_one(host: &str, port: u16, timeout_ms: u64) -> Option<u32> {
    let addr = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = addr.to_socket_addrs().ok()?.collect();
    let t = Duration::from_millis(timeout_ms);
    let mut best: Option<u32> = None;
    for sa in addrs.into_iter().take(2) {
        let start = Instant::now();
        if TcpStream::connect_timeout(&sa, t).is_ok() {
            let ms = start.elapsed().as_millis().min(60000) as u32;
            best = Some(best.map_or(ms, |b: u32| b.min(ms)));
            break;
        }
    }
    best
}

/// Probe every node with a bounded worker pool.
pub fn probe_all(nodes: &[Node], concurrency: usize, timeout_ms: u64) -> Vec<ProbeResult> {
    let total = nodes.len();
    let out: Arc<Mutex<Vec<ProbeResult>>> = Arc::new(Mutex::new(Vec::with_capacity(total)));
    let cursor = Arc::new(AtomicUsize::new(0));
    let workers = concurrency.clamp(1, 32).min(total.max(1));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let cursor = Arc::clone(&cursor);
            let out = Arc::clone(&out);
            scope.spawn(move || loop {
                let i = cursor.fetch_add(1, Ordering::SeqCst);
                if i >= total {
                    break;
                }
                let n = &nodes[i];
                let latency_ms = probe_one(&n.host, n.port, timeout_ms);
                out.lock().unwrap().push(ProbeResult {
                    index: i,
                    name: n.name.clone(),
                    addr: n.addr(),
                    latency_ms,
                });
            });
        }
    });

    let mut v = Arc::try_unwrap(out).unwrap().into_inner().unwrap();
    v.sort_by_key(|r| r.index);
    v
}

/// One-tap optimize: drop unreachable nodes, sort ascending, return the best index.
pub fn rank(results: &[ProbeResult]) -> (Vec<usize>, Option<usize>) {
    let mut alive: Vec<&ProbeResult> = results.iter().filter(|r| r.ok()).collect();
    alive.sort_by_key(|r| r.latency_ms.unwrap());
    let order: Vec<usize> = alive.iter().map(|r| r.index).collect();
    let best = order.first().copied();
    (order, best)
}
