# Perspective

"Perspective" means two related things. This page keeps them apart.

## 1. The perspective key (owner's term)

The owner named the container's signing key the **perspective key**
(2026-12-09). It is bound to the container's WireGuard key and signs what the
identity says. The name was chosen so the key is not confused with speech; it
is never called a voice key.

**Unconfirmed in this repository.** The binding between the signing key and the
WireGuard key, and the signing of identity statements, were designed in the
Open Agentic Web build work. A search of `3tchedDbus` on 2026-12-14 found no
code for it. See [What this book could not confirm](../unconfirmed.md).

## 2. Perspective TLS in 3tchedDbus

In the code, Perspective is the host's wildcard TLS identity and the UI domain.

- `crates/op-network/src/browser_label.rs` sets `DEFAULT_UI_DOMAIN` to
  `perspective.3tched.com`.
- The runit service `op-perspective-tls-projector` publishes the host
  Perspective wildcard TLS identity into idmapped runtime directories. Its
  selection authority is the container's 3tchedFS mount,
  `/run/mounts/by-container/<name>/3tchedFS`.
- The runit service `perspective-cert-renew` renews that certificate.

Both services are listed under `deploy/runit/`. Whether they were running was
not checked for this page. See [antix1](../operations/antix1.md).
