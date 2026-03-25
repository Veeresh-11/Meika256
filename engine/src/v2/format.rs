use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize)]
pub struct MeikaHeaderV2 {
    pub timestamp: u64,
    pub nonce_id: String,
    pub sender_pubkey: Option<String>,
    pub version: String,
}