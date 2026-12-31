use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::event::InstanceName;

const DEFAULT_QUEUE: NonZeroUsize = NonZeroUsize::MIN.saturating_add(4_095);
const DEFAULT_BATCH: NonZeroUsize = NonZeroUsize::MIN.saturating_add(511);
const DEFAULT_RING_CAPACITY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(65_535);
pub const DEFAULT_RING_MAX_BYTES: usize = 16 << 20;
const DEFAULT_REPLAY_IO_LIMIT: NonZeroUsize = NonZeroUsize::MIN.saturating_add(3);
const DEFAULT_CIRCUIT_BREAKER: u32 = 12;
const MAX_QUEUE: usize = 1_048_576;
const MAX_BATCH: usize = 65_536;
const MAX_RING_CAPACITY: usize = 16_777_216;
const MAX_RING_MAX_BYTES: usize = 1 << 30;
const MAX_REPLAY_IO_LIMIT: usize = 1_024;
const MAX_FLUSH_MS: u64 = 3_600_000;
const MAX_SHUTDOWN_MS: u64 = 3_600_000;
const MAX_RESTART_MS: u64 = 86_400_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("failed to read configuration: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Invalid(&'static str),
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub kernel: KernelConfig,
    #[serde(default)]
    pub modules: BTreeMap<InstanceName, ModuleConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct KernelConfig {
    pub queue: NonZeroUsize,
    pub batch: NonZeroUsize,
    pub flush_ms: u64,
    pub restart_min_ms: u64,
    pub restart_max_ms: u64,
    pub shutdown_ms: u64,
    pub ring_capacity: NonZeroUsize,
    pub ring_max_bytes: usize,
    pub replay_io_limit: NonZeroUsize,
    pub circuit_breaker_failures: u32,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleConfig {
    #[serde(rename = "use")]
    pub module: Option<String>,
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(flatten)]
    pub settings: Settings,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(transparent)]
pub struct Settings(toml::Table);

impl FromStr for Config {
    type Err = ConfigError;

    fn from_str(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text)?;
        config.kernel.validate()?;
        Ok(config)
    }
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            queue: DEFAULT_QUEUE,
            batch: DEFAULT_BATCH,
            flush_ms: 200,
            restart_min_ms: 500,
            restart_max_ms: 60_000,
            shutdown_ms: 10_000,
            ring_capacity: DEFAULT_RING_CAPACITY,
            ring_max_bytes: DEFAULT_RING_MAX_BYTES,
            replay_io_limit: DEFAULT_REPLAY_IO_LIMIT,
            circuit_breaker_failures: DEFAULT_CIRCUIT_BREAKER,
        }
    }
}

impl KernelConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.flush_ms == 0 || self.flush_ms > MAX_FLUSH_MS {
            return Err(ConfigError::Invalid("flushMs out of allowed range"));
        }
        if self.shutdown_ms == 0 || self.shutdown_ms > MAX_SHUTDOWN_MS {
            return Err(ConfigError::Invalid("shutdownMs out of allowed range"));
        }
        if self.restart_min_ms == 0
            || self.restart_max_ms == 0
            || self.restart_max_ms > MAX_RESTART_MS
        {
            return Err(ConfigError::Invalid("restart delays out of allowed range"));
        }
        if self.restart_min_ms > self.restart_max_ms {
            return Err(ConfigError::Invalid(
                "restartMinMs must not exceed restartMaxMs",
            ));
        }
        if self.queue.get() > MAX_QUEUE {
            return Err(ConfigError::Invalid("queue exceeds maximum"));
        }
        if self.batch.get() > MAX_BATCH {
            return Err(ConfigError::Invalid("batch exceeds maximum"));
        }
        if self.ring_capacity.get() > MAX_RING_CAPACITY {
            return Err(ConfigError::Invalid("ringCapacity exceeds maximum"));
        }
        if self.ring_max_bytes > MAX_RING_MAX_BYTES {
            return Err(ConfigError::Invalid("ringMaxBytes exceeds maximum"));
        }
        if self.replay_io_limit.get() > MAX_REPLAY_IO_LIMIT {
            return Err(ConfigError::Invalid("replayIoLimit exceeds maximum"));
        }
        Ok(())
    }

    pub(crate) fn flush(&self) -> Duration {
        Duration::from_millis(self.flush_ms)
    }

    pub(crate) fn grace(&self) -> Duration {
        Duration::from_millis(self.shutdown_ms)
    }

    pub(crate) fn delay(&self, failures: u32, salt: u64) -> Duration {
        let factor = 1u64.checked_shl(failures).unwrap_or(u64::MAX);
        let base = self
            .restart_min_ms
            .max(1)
            .saturating_mul(factor)
            .min(self.restart_max_ms.max(1));
        if salt == 0 {
            return Duration::from_millis(base);
        }
        let mixed = mix(salt ^ u64::from(failures));
        let percent = 80 + (mixed % 41);
        let jittered = base.saturating_mul(percent) / 100;
        Duration::from_millis(jittered.max(1).min(self.restart_max_ms.max(1)))
    }
}

impl Settings {
    pub fn parse<T: DeserializeOwned>(&self) -> Result<T, ConfigError> {
        Ok(self.0.clone().try_into()?)
    }

    pub fn table_mut(&mut self) -> &mut toml::Table {
        &mut self.0
    }
}

const fn enabled() -> bool {
    true
}

fn mix(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pool {
        pool: String,
    }

    #[test]
    fn instances_keep_only_their_own_settings() {
        let config: Config = "[modules.spare]\nuse = 'relay'\nenabled = false\npool = 'b'"
            .parse()
            .unwrap();
        let spare = &config.modules[&InstanceName::try_from("spare").unwrap()];
        assert_eq!(spare.module.as_deref(), Some("relay"));
        assert!(!spare.enabled);
        assert_eq!(spare.settings.parse::<Pool>().unwrap().pool, "b");
    }

    #[test]
    fn mistakes_are_refused() {
        for text in [
            "[kernel]\nqueue = 0",
            "[kernel]\nflushMs = 0",
            "[kernel]\nshutdownMs = 0",
            "[kernel]\nrestartMinMs = 5000\nrestartMaxMs = 1000",
            "[modules.'A/B']",
            "[other]",
        ] {
            assert!(text.parse::<Config>().is_err(), "{text}");
        }
    }

    #[test]
    fn delays_grow_and_jitter_within_bounds() {
        let config = KernelConfig::default();
        assert_eq!(config.delay(0, 0), Duration::from_millis(500));
        assert_eq!(config.delay(2, 0), Duration::from_secs(2));
        let jittered = config.delay(2, 42);
        assert!(jittered >= Duration::from_millis(1_600));
        assert!(jittered <= Duration::from_millis(2_400));
    }

    #[test]
    fn ring_max_bytes_defaults_parses_and_validates() {
        let defaults = KernelConfig::default();
        assert_eq!(defaults.ring_max_bytes, DEFAULT_RING_MAX_BYTES);
        assert_eq!(defaults.ring_max_bytes, 16 << 20);

        let custom: Config = "[kernel]\nringMaxBytes = 4194304".parse().unwrap();
        assert_eq!(custom.kernel.ring_max_bytes, 4 << 20);

        let disabled: Config = "[kernel]\nringMaxBytes = 0".parse().unwrap();
        assert_eq!(disabled.kernel.ring_max_bytes, 0);

        let too_large = format!("[kernel]\nringMaxBytes = {}", MAX_RING_MAX_BYTES + 1);
        assert!(too_large.parse::<Config>().is_err());
    }
}
