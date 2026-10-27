//! One browser Host generation and its lifecycle-admitted Run holder.
//!
//! These are coordinates, not credentials. Only the private lifecycle owner
//! may install/activate them. An ordinary hello can compare with an already
//! activated holder; it can never create or reactivate one.

use serde::{Deserialize, Serialize};

use super::frame::ChannelId;

/// Fixed by the lifecycle launch, before the provider has observed its view.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BootHost {
    pub(crate) id: String,
    pub(crate) tenant_id: String,
    pub(crate) profile_id: String,
    pub(crate) generation: String,
    pub(crate) authority_epoch: String,
}

impl BootHost {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if [&self.id, &self.tenant_id, &self.profile_id]
            .iter()
            .any(|id| ChannelId::parse(id).is_none())
            || !positive_decimal(&self.generation)
            || !positive_decimal(&self.authority_epoch)
        {
            return Err("The browser Host launch coordinates are invalid.");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct HostGeneration {
    pub(crate) id: String,
    pub(crate) tenant_id: String,
    pub(crate) profile_id: String,
    /// PostgreSQL bigint coordinates remain canonical decimal strings.
    pub(crate) generation: String,
    pub(crate) authority_epoch: String,
    pub(crate) window_ref: String,
}

impl HostGeneration {
    pub(crate) fn boot(&self) -> BootHost {
        BootHost {
            id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            profile_id: self.profile_id.clone(),
            generation: self.generation.clone(),
            authority_epoch: self.authority_epoch.clone(),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        self.boot().validate()?;
        if !self
            .window_ref
            .starts_with(&format!("browser-view:bh-{}:", self.id))
            || self.window_ref.len() > 512
            || self.window_ref.chars().any(char::is_control)
            || self.window_ref.ends_with(':')
        {
            return Err("The browser Host generation coordinates are invalid.");
        }
        Ok(())
    }
}

/// A private provider connection captures this once. Public control command
/// deserialization never supplies it, and an old connection never refreshes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Binding {
    pub(crate) host: HostGeneration,
    pub(crate) holder: Holder,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Holder {
    pub(crate) id: String,
    pub(crate) user_id: String,
    pub(crate) run_id: String,
    pub(crate) grant_id: String,
    pub(crate) window_ref: String,
}

impl Holder {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if [&self.id, &self.user_id, &self.run_id, &self.grant_id]
            .iter()
            .any(|id| ChannelId::parse(id).is_none())
            || self.window_ref.is_empty()
            || self.window_ref.len() > 512
            || self.window_ref.chars().any(char::is_control)
        {
            return Err("The browser holder coordinates are invalid.");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Active,
    Draining,
    Clean,
}

/// Only `Clean` permits a successor. A failure remains draining and cannot
/// be converted into success by a retry, elapsed time or a missing channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Status {
    pub(crate) host: HostGeneration,
    pub(crate) holder: Option<Holder>,
    pub(crate) phase: Option<Phase>,
    pub(crate) pending_channels: usize,
    pub(crate) error: Option<String>,
}

fn positive_decimal(value: &str) -> bool {
    !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<i64>().is_ok_and(|number| number > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bigint_coordinates_keep_canonical_string_identity() {
        for value in ["1", "9007199254740993", "9223372036854775807"] {
            assert!(positive_decimal(value));
        }
        for value in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1.0",
            "1e3",
            "9223372036854775808",
            "１２",
        ] {
            assert!(!positive_decimal(value), "{value:?}");
        }
    }
}
