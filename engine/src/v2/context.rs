use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize)]
pub struct IdentityContext {
    pub user_id: String,
    pub device_id: String,
    pub session_id: String,
    pub policy_version: u32,
}