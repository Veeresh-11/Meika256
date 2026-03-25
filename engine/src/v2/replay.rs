use std::collections::HashSet;

pub struct ReplayGuard {
    seen: HashSet<String>,
}