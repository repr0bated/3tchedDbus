# ADR: Schema-backed container socket readiness

## Status

Accepted

## Context

An Incus instance can report `RUNNING` while its workload service, Unix socket,
or TCP listeners never materialized. Identity containers may also be NIC-less,
so provisioning cannot rely on package or Git access from inside the instance.

## Decision

- Declare artifacts, owner services, Unix sockets, TCP ports, and ordering
  dependencies in a machine-readable container socket contract.
- Treat service activity plus actual declared listeners as the minimum readiness
  proof. Container state alone is insufficient.
- For plugin calls, `op-session-bus` owns the shared `dbus-daemon`. Incus
  exposes `/run/opdbus/bus` read-only. The bridge must own `org.opdbus.v1.plugins`
  on `unix:path=/run/opdbus/bus/plugins.sock`. Do not install a guest listener.
- Require both mounted views and a granted, receipted operation from the
  guest’s own namespace. A socket alone does not prove caller admission.
- Fail provisioning when the owner service or declared socket is absent.

## Trade-offs

The host supervises one bus. A guest needs its own FUSE views and an
active committed identity, not network access to install a service.

## Consequences

Existing drift becomes visible immediately. A failed audit is actionable state,
not a successful provision with a warning. A missing grant and an unavailable
transport are distinct failures; neither permits an alternative caller.
