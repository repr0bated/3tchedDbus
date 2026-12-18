//! Container storage for op-dbus.
//!
//! Each native container is a writable copy-on-write snapshot of an admitted
//! read-only image, with the selected runtime installed before exchange. The
//! seed has the Incus volume layout (`metadata.yaml` + `rootfs/`), so the
//! snapshot *is* the container volume `containers/<name>`: one flat
//! subvolume per container that shares the seed's extents and stores only
//! that container's own changes.
//!
//! Native Btrfs ioctls only; no subprocesses.

mod btrfs;
pub mod runtime;
pub use runtime::{
    GuestRuntimePin, current_guest_runtime, inspect_distro, verify_container_runtime,
    verify_guest_runtime,
};
pub mod seed;
mod upgrade;
pub use upgrade::{RootUpgradeReceipt, inspect_upgrade, upgrade_from_distro, upgrade_from_seed};

pub use seed::{
    SeedContainer, SeedLocation, create_from_distro, inspect_container, inspect_seed,
};
