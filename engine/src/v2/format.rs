use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize)]
pub struct MeikaHeaderV2 {
    pub timestamp: u64,
    pub nonce_id: String,
    pub kid: Option<String>,   // ✅ trusted key id
    pub version: String,
}