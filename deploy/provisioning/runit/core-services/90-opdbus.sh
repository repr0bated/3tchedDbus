# runit stage 1 (sourced by /etc/runit/1): runtime layout the services need.
# Replaces the systemd seed's tmpfiles.d/opdbus-sockets.conf.
install -d -m 0755 /run/mounts/opdbus
# The identity-roots profile mounts the bus directly. Never replace a mount.
if [ ! -e /run/opdbus ] && [ ! -L /run/opdbus ]; then
  ln -s /run/mounts/opdbus /run/opdbus
fi
mkdir -p /run/mounts/3tchedFS /run/mounts/threetched
install -d -m 0755 /dev/shm/opdbus/state
# hostname = session id (provisioning also sets lxc.uts.name to it)
[ -s /etc/hostname ] && hostname "$(cat /etc/hostname)" 2>/dev/null || true
