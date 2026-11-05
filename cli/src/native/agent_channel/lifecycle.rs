//! The Host-local lifecycle plane. Public Frames/MCP/control commands never
//! enter here. Kernel credentials admit a Host-OS UID, not a claimed process
//! role: the runtime/provider must keep untrusted executables out of that OS
//! plane. Coordinates and JSON headers cannot establish that upstream trust.

use serde::Deserialize;

use super::holder::{Binding, BootHost, Holder, HostGeneration};

pub(crate) const BOOT_ENV: &str = "AMBIT_BROWSER_HOST_GENERATION";
pub(crate) const SOCKET_EXTENSION: &str = "lifecycle.sock";
pub(crate) const FEATURE: &str = "browser-host-lifecycle-v1";
pub(crate) const MAX_LINE_BYTES: usize = 65_536;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Attach {
        host: HostGeneration,
    },
    Status {
        host: HostGeneration,
    },
    Activate {
        host: HostGeneration,
        holder: Holder,
        #[serde(
            rename = "expectedPreviousHolderId",
            deserialize_with = "previous_holder"
        )]
        expected_previous_holder_id: Option<String>,
    },
    Quiesce {
        host: HostGeneration,
        holder: Holder,
    },
    #[serde(rename = "control.bind")]
    ControlBind {
        binding: Binding,
    },
}

fn previous_holder<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(input)
}

/// Read once by the daemon constructor, never from a request or model args.
pub(crate) fn boot_from_env() -> Result<Option<BootHost>, &'static str> {
    let value = match std::env::var(BOOT_ENV) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(_) => return Err("The browser Host launch identity is invalid."),
    };
    if value.len() > 4096 {
        return Err("The browser Host launch identity is invalid.");
    }
    let host: BootHost =
        serde_json::from_str(&value).map_err(|_| "The browser Host launch identity is invalid.")?;
    host.validate()?;
    Ok(Some(host))
}

pub(crate) fn allowed_peer(peer_uid: u32, daemon_uid: u32) -> bool {
    peer_uid == daemon_uid || peer_uid == 0
}

#[cfg(unix)]
pub(crate) fn listener(
    home: &crate::connection::SessionFiles,
) -> Result<tokio::net::UnixListener, String> {
    use std::os::unix::fs::PermissionsExt;
    let path = home.path(SOCKET_EXTENSION);
    let listener = tokio::net::UnixListener::bind(&path)
        .map_err(|_| "The private Host lifecycle listener could not start.".to_owned())?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|_| {
        "The private Host lifecycle listener permissions could not be set.".to_owned()
    })?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_peer_admission_uses_kernel_uid_not_request_claims() {
        assert!(allowed_peer(1000, 1000));
        assert!(allowed_peer(0, 1000));
        for other in [1, 999, 1001, 65534] {
            assert!(!allowed_peer(other, 1000));
        }
        let mut valid = serde_json::json!({"op":"status","host":{"id":"11111111-1111-4111-8111-111111111111","tenantId":"22222222-2222-4222-8222-222222222222","profileId":"33333333-3333-4333-8333-333333333333","generation":"1","authorityEpoch":"1","windowRef":"browser-view:bh-11111111-1111-4111-8111-111111111111:view"}});
        assert!(serde_json::from_value::<Request>(valid.clone()).is_ok());
        valid["trusted"] = serde_json::json!(true);
        assert!(serde_json::from_value::<Request>(valid).is_err());
    }

    #[test]
    fn activation_requires_an_explicit_predecessor_and_string_coordinates() {
        let host = serde_json::json!({"id":"11111111-1111-4111-8111-111111111111","tenantId":"22222222-2222-4222-8222-222222222222","profileId":"33333333-3333-4333-8333-333333333333","generation":"1","authorityEpoch":"9007199254740993","windowRef":"browser-view:bh-11111111-1111-4111-8111-111111111111:view"});
        let holder = serde_json::json!({"id":"44444444-4444-4444-8444-444444444444","userId":host["id"],"runId":host["tenantId"],"grantId":host["profileId"],"windowRef":host["windowRef"]});
        let valid = serde_json::json!({"op":"activate","host":host,"holder":holder,"expectedPreviousHolderId":null});
        assert!(serde_json::from_value::<Request>(valid.clone()).is_ok());
        let mut missing = valid.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("expectedPreviousHolderId");
        assert!(serde_json::from_value::<Request>(missing).is_err());
        for pointer in ["/host/generation", "/host/authorityEpoch"] {
            let mut numeric = valid.clone();
            *numeric.pointer_mut(pointer).unwrap() = serde_json::json!(1);
            assert!(
                serde_json::from_value::<Request>(numeric).is_err(),
                "{pointer}"
            );
        }
        for field in ["trusted", "binding", "token", "action"] {
            let mut extra = valid.clone();
            extra[field] = serde_json::json!(true);
            assert!(serde_json::from_value::<Request>(extra).is_err(), "{field}");
        }
    }
}
