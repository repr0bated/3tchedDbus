# Browser desktop and Perspective TLS deployment, 2026-12-23

Host bridge source hotfix: 7c4a1ca6 (native workspace binding for
CallerV1.ReadPublication), built against the live base 34305629 with only the
two-file patch applied. Cargo build --locked --offline, jobs=1, exit 0.
Installed as versioned guest-desktop-7c4a1ca6-4960d9d47d07 release, SHA-256
4960d9d47d07710599acbe0ca9b56e223e5f1f437faeac9f8929d7dbed608034.
Previous release was retained. Host ready and native private desktop
subscription confirmed at 23:24:09 and 23:27:14 UTC. This establishes the
subscription, not rendered frames.

The browser path was serving the guest's self-signed door certificate
(CN=127.0.0.1), while op-perspective-tls-projector had already projected a valid
Let's Encrypt wildcard identity. The Gnoppix guest's two guest UI settings,
OP_UI_TLS_CERT_FILE and OP_UI_TLS_KEY_FILE, now both refer to
/run/mounts/opdbus/browser/perspective.pem (protected root-owned bundle).
A copy of the previous settings was retained locally. Guest bridge restarted
without changing the binary, frontend, database, grants, identity binding,
or internal gRPC certificates. The guest loopback and user's actual browser
network route both negotiated TLS 1.3 with hostname and trust-chain verification
OK. HTTPS request returned HTTP/2 200. No trust bypass, self-signed acceptance,
or key copy to an unprotected path was used. Malkovich was inspected and has
the old settings; its running services were not changed during this Gnoppix
deployment.

Do not replace the deployed Grok frontend with a build from an older checkout.
The existing provisioning form is a separate UI issue; do not enter an operator
plan hash for an already attached identity. Preserve explicit provisioning
authority for genuine operator-directed provisioning.
