use anyhow::{Result, ensure};
use super::errors::MeikaError;

pub fn read_u32_le(data: &[u8]) -> Result<u32> {
    ensure!(data.len() == 4, MeikaError::InvalidInput);

    let bytes: [u8; 4] = data
        .try_into()
        .map_err(|_| MeikaError::InvalidInput)?;

    Ok(u32::from_le_bytes(bytes))
}