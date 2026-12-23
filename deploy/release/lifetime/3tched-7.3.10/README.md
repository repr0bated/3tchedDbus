# 3tched XanMod kernel 7.3.10

Candidate release: `7.3.10-x64v3-3tched-lifetime2-xanmod2`.
Source: XanMod `7.3.10-xanmod2`, commit `5e1366baef5e1147be761bf8779ff2d08d027691`.
Build completed 2026-12-23 22:10:13 UTC on antix1, with both Btrfs and full kernel/module compilation successful, then staged module installation and artifact manifest creation. The running kernel remains `6.18.57-x64v3-op-release-lifetime1-xanmod1`.

The lifetime ioctl patch is rebased onto the pinned kernel: the original eight-file base and post-patch hashes were verified before the rebase. The port uses the new inode-state locking API, preserves upstream checksum/shutdown ioctls and the original 96-byte lifetime ioctl ABI, and uses the upstream permission and allocation semantics. No live mount, runtime or regression tests were performed.

The final effective config promotes ublk, NBD and CUSE to built-ins, retains Btrfs, ext4, FUSE/DAX/passthrough/io_uring, virtio-fs, Open vSwitch, WireGuard, BPF/BTF/LSM/XDP, and VM guest support. KVM/vhost are modules, because nested acceleration is not exposed by the current VPS. Kernel support for ublk batch and shared-memory zero-copy does not alone enable them in the userspace backend.

Staged output (not installed): `/srv/git/xanmod-3tched-7.3.10-20261223/staging`. Contains bzImage, System.map, effective kernel config, 4,805 modules under the matching release directory, module dependency indexes and build provenance. Core artifact hashes and module inventory were verified against the manifest. The build result, full-manifest digest and input hashes are captured here without checking binaries or signing keys into Git.

To repeat the build, use Debian clang/LLD 19.1.7, pahole 1.30, GNU make, standard kernel build dependencies (including libelf, OpenSSL, flex, bison, bc, kmod), Python 3 and Git. Run `./rebuild.sh /absolute/path/to/new/workspace`. It pins and checks the source and input hashes, applies the ported patch, compiles and stages at low priority with four build jobs. This reproduces the source/config/build procedure; auto-generated signing keys and build environment can change artifact bytes. The original invocation is retained as build-original.sh.

Installation, initramfs/bootloader setup, boot and runtime checks are separate authorized operations. Keep the existing release as recovery fallback.
