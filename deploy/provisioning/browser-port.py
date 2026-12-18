"""Publish one verified identity's guest-local UI listener. Host root only."""
import os
from pathlib import Path
import sys
import tempfile
import uuid


def publish(path, text, mode):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text + '\n')
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


def assign(session, target, volume):
    if os.geteuid() != 0 or str(uuid.UUID(session)) != session:
        raise ValueError('host root and a canonical session id required')
    sled = Path(volume).resolve(strict=True)
    allowed = [Path('/var/lib', runtime, 'storage-pools', pool, 'custom', 'default_identity-' + session)
               for runtime, pool in [('incus', '3tched-pool'), ('lxd', 'lxd-pool')]]
    if sled not in allowed or (sled / 'session_id').read_text().strip() != session:
        raise ValueError('unexpected host identity volume')
    if target != '127.0.0.1:8443':
        raise ValueError('guest-ui requires 127.0.0.1:8443')
    # The mounted browser carrier delivers the stream; no per-identity port.
    publish(sled / 'OP_UI_LISTEN', target, 0o644)
    (sled / 'browser_port').unlink(missing_ok=True)
    return target


if __name__ == '__main__':
    print(assign(*sys.argv[1:]))
