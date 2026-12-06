pub mod config;
pub mod settings;
pub mod speed;
pub mod uri;

pub use settings::{RouteRule, Settings};
pub use speed::ProbeResult;
pub use uri::{Node, Proto};

/// Parse + dedupe, ready to hand to the UI list.
pub fn load_profile(bytes: &[u8]) -> (Vec<Node>, uri::SubStats) {
    let (mut nodes, stats) = uri::parse_subscription(bytes);
    uri::dedupe_names(&mut nodes);
    (nodes, stats)
}
