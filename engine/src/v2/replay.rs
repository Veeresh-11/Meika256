use std::collections::HashMap;
use std::time::{SystemTime, Duration};

pub struct ReplayStore {
    seen: HashMap<String, SystemTime>,
    ttl: Duration,
}

impl ReplayStore {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            seen: HashMap::new(),
            ttl: Duration::from_secs(ttl_secs),
        }
    }

    pub fn check_and_insert(&mut self, nonce: &str) -> bool {
        let now = SystemTime::now();

        // cleanup expired
        self.seen.retain(|_, &mut t| {
            now.duration_since(t).unwrap_or_default() < self.ttl
        });

        if self.seen.contains_key(nonce) {
            return false;
        }

        self.seen.insert(nonce.to_string(), now);
        true
    }
}