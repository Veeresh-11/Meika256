use anyhow::{Result, Context};

/// Plugin execution stages
#[derive(Clone, Copy, Debug)]
pub enum PluginStage {
    PreEncrypt,
    PostDecrypt,
}

/// Trait all plugins must implement
pub trait Plugin: Send + Sync {
    /// Execute plugin logic
    fn execute(&self, data: &[u8]) -> Result<Vec<u8>>;

    /// Plugin name (for logging / debugging)
    fn name(&self) -> &'static str;
}

/// Plugin registry
pub struct PluginSystem {
    pre_encrypt: Vec<Box<dyn Plugin>>,
    post_decrypt: Vec<Box<dyn Plugin>>,
    enabled: bool,
}

impl PluginSystem {
    /// Create new plugin system (enabled by default)
    pub fn new() -> Self {
        Self {
            pre_encrypt: Vec::new(),
            post_decrypt: Vec::new(),
            enabled: true,
        }
    }

    /// Disable all plugins (recommended for production)
    pub fn disable(&mut self) {
        self.enabled = false;
    }

    /// Enable plugins
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Register plugin
    pub fn register(&mut self, stage: PluginStage, plugin: Box<dyn Plugin>) {
        match stage {
            PluginStage::PreEncrypt => self.pre_encrypt.push(plugin),
            PluginStage::PostDecrypt => self.post_decrypt.push(plugin),
        }
    }

    /// Apply pre-encryption plugins
    pub fn apply_pre_encrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        if !self.enabled {
            return Ok(data.to_vec());
        }

        let mut buf = data.to_vec();

        for p in &self.pre_encrypt {
            buf = p
                .execute(&buf)
                .with_context(|| format!("Plugin '{}' failed (PreEncrypt)", p.name()))?;
        }

        Ok(buf)
    }

    /// Apply post-decryption plugins
    pub fn apply_post_decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        if !self.enabled {
            return Ok(data.to_vec());
        }

        let mut buf = data.to_vec();

        for p in &self.post_decrypt {
            buf = p
                .execute(&buf)
                .with_context(|| format!("Plugin '{}' failed (PostDecrypt)", p.name()))?;
        }

        Ok(buf)
    }
}