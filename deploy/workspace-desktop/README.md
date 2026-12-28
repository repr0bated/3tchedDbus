# Optional guest desktop packaging

## Gnoppix: restricted attachment agent

This is an opt-in **offline image input**, not a desktop installer, a mode
switch or a deployment. Omit it for chat-only images. It installs no software,
chooses no session and grants no desktop access. Do not run the Ubuntu steps
below on Gnoppix.

For a separately authorized **new** composition, use a protected, exclusive
build directory `W` from [`prepare-gnoppix-template.sh`](../lxd/prepare-gnoppix-template.sh).
Use only its unbooted, unmounted `img/rootfs`, never a container, accepted
seed or identity-bearing root. The archive already emitted by that preparation
does **not** contain the overlay. Keep all inputs fixed through composition.

1. Use a reviewed checkout at the clean GNU build's commit. `RECEIPT_SHA256`
   must come independently from the approved release's
   `/opt/op-build/execution-receipt.json`, **not** from the guest. The
   [template finisher](../lxd/finish-resolute-template.sh) stores a copy at
   `/usr/local/libexec/op-dbus/template-build-receipt.json` in the image.
2. The operator must have selected the [current received runtime](../seed/README.md).
   The staging helper uses the native provisioning owner's verified selection,
   not a runtime path or digest from the caller. The bridge and 3tchedFS
   must both match the independently approved execution receipt.
3. As the offline image builder, stage the two files, then merge only the
   successful new overlay into the checked, still-private template tree:

   ```sh
   bash deploy/workspace-desktop/stage-agent.sh --gnoppix "$W" "$RECEIPT_SHA256" &&
     cp -RT --no-clobber -- "$W/desktop-agent-overlay" "$W/img/rootfs"
   ```

   The guest account must uniquely map `gnoppix` to UID 1000. Require both
   `/etc/systemd/system/desktop-agent.service` and
   `/usr/share/dbus-1/system.d/desktop-agent.conf` as root-owned 0644 files
   matching the overlay. For a separately approved Gnoppix image use
   the [offline distro import and runtime pins](../seed/README.md); the
   work directory is not a deployable seed. Never patch a retained seed
   or copy a binary into a guest.

The shared guest runtime (`deploy/provisioning/15-publish-guest-runtime.sh`)
carries the unit and the D-Bus policy from `deploy/seed/rootfs`, so every
guest root that receives it, including a rebuilt one, keeps the agent.
Do not install passwordless sudo on the desktop account. During development,
use the granted guest command path in Developer mode. Select another mode to
stop new privileged requests. The owner must revoke temporary development
access when development ends; the chatbot cannot change its own grants.

**Activation is separate.** A matching guest release must already provide
the root `op-grpc-bridge.service` MainPID running
`/usr/local/libexec/op-dbus/bin/op-grpc-bridge guest-ui`. The bare bridge
units in historical LXD templates are insufficient. Staging neither changes
their mode nor proves the guest door, mount or session is usable. There is
no boot enablement or D-Bus activation file. Only after admitted `Prepare`
does the door request `StartUnit("desktop-agent.service", "fail")` from guest
PID 1. This starts the agent, not a desktop.

The guest needs its own bridge-hosted `ContainerBound` projection at
`/run/mounts/3tchedFS`, with `.3tchedfs.json` and `view.json` readable by
UID 1000. The socket-backed `GuestKernel` mount is insufficient. Do not
add grants or widen sled permissions.

The guest system bus limits `Attach(hht)` to root and two FDs
([dbus-daemon](https://dbus.freedesktop.org/doc/dbus-daemon.1.html),
[dbus-broker v36](https://github.com/bus1/dbus-broker/blob/v36/src/bus/policy.c#L915-L960)).
Require a bus supporting both FD bounds. UID policy alone cannot identify
a service. The peers must pin unique bus owners to the respective service
MainPIDs; the receiver must independently check the two descriptors (its
own mount's guard and one local socket endpoint) and monotonic deadline.
Keep the guest's real namespaces and session bus; never forward a host bus.

## Future Gnoppix remote desktop: Hyprland with Omarchy dotfiles

This is a **guest home overlay**, not a session launcher or an OS installer.
It does not replace the managed XFCE/Xorg workspace. From the repository root,
stage it in a new directory in a private, offline image work area:

```sh
bash deploy/workspace-desktop/omarchy/prepare.sh "$W/remote-home"
```

Use only a successful output. It contains `.config/` and `.local/` relative
to the future guest user's home. Merge into a fresh profile with the guest
account's ownership, not the host's HOME, a live identity or a retained seed.
Do not overwrite existing user files. The staged `~/.config/hypr/hyprland.conf`
loads `remote-bindings.conf` last, after upstream defaults, user bindings and
toggle files. For an existing compatible Omarchy profile, the only required
configuration change is to install [that override](omarchy/remote-bindings.conf)
in the guest's `~/.config/hypr/` and source it once at the end of `hyprland.conf`.

- **Super+L** and **Ctrl+Super+L** both run `omarchy-hyprland-workspace-layout-toggle`.
- The old **Ctrl+Super+L** lock binding is removed. **Ctrl+Super+Alt+Shift+F24**
  runs the original `omarchy-system-lock`. Idle and before-sleep locks are
  unchanged. F24 may not exist on the client keyboard, and browser or OS
  shortcuts may not reach the guest. Keep an accessible manual lock action.

[Source pin](omarchy/source.pin): [basecamp/omarchy v3.8.4](https://github.com/basecamp/omarchy/tree/8fcc9d6048af4cb0e3af8512c78049857a3b53dd)
([MIT](omarchy/upstream/LICENSE)). `omarchy/upstream/` preserves the original
paths and contents from that Git commit: `config/hypr/`, its referenced
`default/hypr/` files including app rules and the empty toggle marker, three
`default/themed/` templates and the Tokyo Night palette. Refresh only from a
reviewed pin, checking the source chain and the L/F24 chords again. No
Omarchy scripts, executables or wallpapers are bundled. The preparer renders
the theme files locally and deliberately leaves `xdph.conf` out of the
overlay so this shortcut change does not set screen-sharing permissions.

Provision a compatible Hyprland **`.conf`** session (0.53+ rule syntax, not
Lua-only), the matching Omarchy helpers on PATH, UWSM, Hypridle, Hyprlock
and the applications referenced by the defaults separately. Supply a
guest-owned background at `~/.config/omarchy/current/background`. Review
upstream autostart and its environment imports before activation; do not
run the Arch installer on Gnoppix. A private guest compositor, authorized
capture and remote input support are still separate requirements. This
overlay alone cannot serve a desktop or guarantee keyboard delivery.

## Debian and Ubuntu: optional XFCE installation

The base includes XFCE for possible future workspace use. It must boot in text
mode, with LightDM installed but disabled, and without a graphical session or automatic login.

`prepare.sh NEW_DIRECTORY` downloads commit-pinned Dracula and Papirus archives
from their official repositories, validates required files and relative links,
and prepares an asset-only filesystem overlay. It preserves the complete
Dracula GTK/XFWM tree and both Papirus and Papirus-Dark: Dark contains links to
shared Papirus assets. Download hashes and commits are recorded in the manifest.
It never modifies a user's HOME or runs `xfconf-query`.

`install-xfce.sh OFFLINE_ROOT THEME_ASSET_ROOT` installs XFCE, a terminal, D-Bus
session support, Xorg components, LightDM and its GTK greeter into an externally prepared writable
Debian or Ubuntu root. It checks the target distribution and dpkg vendor before
installation and records both the distribution ID and package family in the
manifest. [Gnoppix 26 Core](https://gnoppix.org/downloads) is Debian-based.
The installer keeps the image's own package sources. If neither the ID nor
vendor identifies a supported family, search the distribution's official
documentation for the specific edition and release before adding support.
Conflicting metadata stops installation. It runs package operations inside a private mount/PID namespace,
uses a temporary `policy-rc.d` returning 101, and sets `SYSTEMD_OFFLINE=1` so
package hooks cannot start services. Package downloads currently use the
existing host proxy at `127.0.0.1:13128`; this is image preparation, not proof of
container internet access.

The installer selects `multi-user.target` as the default and masks
`display-manager.service`, LightDM, GDM, SDDM and XDM. No display manager is
started. It then reapplies the theme assets under `/usr/share`, sets XFCE's
system defaults to Dracula/Papirus-Dark, and applies the same theme to the
LightDM GTK greeter. Personal XFCE overrides remain effective. Graphical-session
testing has not occurred; this installer does not open a session. LightDM's
mask must be deliberately removed before it can be started manually.

The storage owner must verify there are no dependent leaves before modifying
an unaccepted base, and must restore the Btrfs seed flag, block read-only flag
and read-only mount afterward. These scripts do not clear filesystem flags,
mount the base, create root copies/snapshots, or reprovision existing containers.
Once any leaf depends on an accepted base, never update that base in place.

## Client launcher

[`client/gnoppix-desktop`](client/gnoppix-desktop) opens a native Linux window
on the viewing computer, not in the guest. Build the matching GNU binaries
from a reviewed checkout in the build environment (SDL2 runtime soname
`libSDL2-2.0.so.0` required on the viewing computer, not the build host):

```sh
CXXFLAGS="-include cstdint" cargo build --locked --release --target x86_64-unknown-linux-gnu \
  -p op-linux-desktop --features native-viewer --bin op-desktop-mount --bin op-gnoppix-viewer
```

The administrator must provision the [Linux desktop mount service](../linux-desktop/systemd/op-desktop-mount.service)
with the matching `/usr/libexec/op-desktop-agent/op-desktop-mount`, FUSE mounts,
trusted CA, root-owned `OP_DESKTOP_OWNER`, `OP_DESKTOP_DOOR` and
`OP_DESKTOP_BRIDGE_KEY` settings under `/etc/op-dbus/env`, and the existing
connector-private perspective signer. No key belongs in the user package.
The service and viewer must share the Linux network namespace. The local
abstract Unix socket `@3tched.gnoppix-desktop.v1.<owner_uid>` authenticates
both peer UIDs; `/run/op-desktop-mount` remains private. The identity
container needs the matching native gRPC door and guest desktop agent.

On the client, place the built `op-gnoppix-viewer` beside the executable
`gnoppix-desktop` script. As the configured **desktop owner**, run:

```sh
./gnoppix-desktop --install                 # or --install --tunnel NAME
```

This installs both files in `~/.local/bin` and the application menu entry.
`--check` checks Decoy reachability only. Open the menu entry to sign in over
WireGuard (local or router). The launcher passes the Decoy session to the
viewer through a private pipe for comparison only. For each Open the mount
creates a fresh TLS/h2 channel separate from its FUSE connection. It proves
its identity with `Challenge`/`Attach`, checks `identity_sled.get_own_identity`
against the pinned `Our` view and requires the bound Gnoppix instance. Only
after a match does it open `threetched.mount.v1.RemoteMount/Desktop` once on
that dedicated connection. Local SDL2 supports X11 and Wayland.
Pixels and input travel in that bidirectional gRPC stream, never through chat
or a browser. No sign-in grants self-read, desktop view, start or control.

Click inside the painted image to request control. The title shows its
status. **Escape**, focus loss or leaving the image releases control; click
again to request it. Some shortcuts remain local. Close to disconnect without
ending guest applications. Relaunch for fresh admission after interruption.
The first target is the guest's XFCE/Xorg display, not a local display share.
