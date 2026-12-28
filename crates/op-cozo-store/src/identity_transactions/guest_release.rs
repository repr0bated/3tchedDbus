//! The release a guest runs is laid over an unmodified distribution root as
//! read-only mounts of one received payload. The host release owns them, not
//! the identity: a new release changes only the payload version in `source`.
//! They are therefore left out of the committed binding comparison, but only
//! in exactly this shape. Any other device still has to match the binding.
use serde_json::Value;

const PAYLOADS: &str = "/var/lib/incus/storage-pools/3tched-pool/guest-payloads/";

/// Device name, path below the payload's `rootfs`, path in the guest.
pub const GUEST_RELEASE_MOUNTS: &[(&str, &str, &str)] = &[
    ("release-programs", "usr/local/libexec/op-dbus", "/usr/local/libexec/op-dbus"),
    ("release-ui", "usr/local/share/op-browser-ui", "/usr/local/share/op-browser-ui"),
    // systemd reads this directory on every Debian and Ubuntu guest, so the
    // release's units need no copy in the distribution's own /etc.
    ("release-units", "etc/systemd/system", "/usr/local/lib/systemd/system"),
    ("release-zcall", "usr/local/bin/zcall", "/usr/local/bin/zcall"),
    ("release-accept", "usr/local/bin/op-identity-accept", "/usr/local/bin/op-identity-accept"),
    ("release-nextdns", "usr/bin/nextdns", "/usr/bin/nextdns"),
];

/// The payload version a release mount shows, or `None` when the device is
/// not exactly one of the approved mounts.
pub fn guest_release_version<'a>(name: &str, device: &'a Value) -> Option<&'a str> {
    let (_, below, path) = GUEST_RELEASE_MOUNTS.iter().find(|mount| mount.0 == name)?;
    let fields = device.as_object()?;
    let version = device["source"]
        .as_str()?
        .strip_prefix(PAYLOADS)?
        .strip_suffix(below)?
        .strip_suffix("/payload/rootfs/")?;
    (fields.len() == 5
        && device["type"] == "disk"
        && device["path"] == *path
        && device["readonly"] == "true"
        && device["shift"] == "true"
        && version.len() == 16
        && version.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    .then_some(version)
}

/// Remove the approved release mounts from a device map or typed device list.
pub(super) fn strip_release_mounts(devices: &mut Value) {
    if let Some(map) = devices.as_object_mut() {
        map.retain(|name, device| guest_release_version(name, device).is_none());
    } else if let Some(list) = devices.as_array_mut() {
        list.retain(|entry| {
            entry["name"]
                .as_str()
                .is_none_or(|name| guest_release_version(name, &entry["device"]).is_none())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn programs(version: &str) -> Value {
        json!({"type":"disk","source":format!("{PAYLOADS}{version}/payload/rootfs/usr/local/libexec/op-dbus"),
            "path":"/usr/local/libexec/op-dbus","readonly":"true","shift":"true"})
    }

    #[test]
    fn only_the_exact_readonly_release_mounts_are_recognized() {
        let good = programs("b4d303f00b79efab");
        assert_eq!(guest_release_version("release-programs", &good), Some("b4d303f00b79efab"));
        assert_eq!(guest_release_version("release-ui", &good), None);
        assert_eq!(guest_release_version("host", &good), None);
        for version in ["", "B4D303F00B79EFAB", "../../../images/@", "b4d303f00b79efab/x"] {
            assert_eq!(guest_release_version("release-programs", &programs(version)), None);
        }
        for (key, value) in [("readonly", "false"), ("shift", "false"), ("path", "/usr"),
            ("source", "/"), ("propagation", "rshared")] {
            let mut changed = good.clone();
            changed[key] = value.into();
            assert_eq!(guest_release_version("release-programs", &changed), None, "{key}");
        }
    }

    #[test]
    fn stripping_keeps_every_other_device_in_both_forms() {
        let root = json!({"type":"disk","path":"/","pool":"3tched-pool"});
        let good = programs("b4d303f00b79efab");
        let mut map = json!({"root":root,"release-programs":good});
        strip_release_mounts(&mut map);
        assert_eq!(map, json!({"root":root}));
        let mut writable = good.clone();
        writable["readonly"] = "false".into();
        let mut list = json!([{"name":"root","device":root},{"name":"release-programs","device":good},
            {"name":"release-programs","device":writable}]);
        strip_release_mounts(&mut list);
        assert_eq!(list, json!([{"name":"root","device":root},
            {"name":"release-programs","device":writable}]));
    }
}
