use std::time::{SystemTime, UNIX_EPOCH};

pub fn log_event(event: &str, nonce_id: &str) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    println!("[AUDIT] {} | nonce={} | ts={}", event, nonce_id, ts);
}