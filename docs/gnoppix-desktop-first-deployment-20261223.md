# Gnoppix desktop-first browser landing (2026-12-23)

Recovered the deployed GB69 renderer from Jeremy's Grok source export:
original frontend base 09ea2bf, original Grok commit 35987bd, reconstructed
commit 91f0158, reapplied to VPS 3tched.com dev as 4368d6a. The 12-file
recovery was obtained by static extraction of source literals and exact
replacement anchors; transcript commands were not executed.

Landing fix ea28069 makes an authenticated session desktop-first. Candidates
and other gallery/tools appear only when opened; operator provisioning is
an explicit action and remains subject to its original permission checks.
Preserves the existing configured-principal, revision-zero auto-initialize
gate and all saved desktop settings. The build used the authenticated
Gnoppix own-identity response to establish the target had the existing
configure/view/start capabilities. No identity or grant was changed.

Guest frontend built on VPS with bounded resources, exit 0. Asset archive
7dc92eb05918ea9d64d5722690ca685d151de6be7b64b09941c0bc7c83e4bdb0.
New main node 2.CrvFxM0h.js. Guest index hash
09d012e5d866a9d397d96ad119467291eae2633b4cc8107b4b7ab4be34e12f9a.
Prior guest assets retained at /usr/local/share/op-browser-ui.pre-ea28069.
Restarted only Gnoppix guest UI service so index and CSP bootstrap hash were
recomputed together. Guest endpoint AND laptop HTTPS browser route returned
the exact new index hash. Both use the protected Perspective TLS identity.
The desktop stream's actual rendering remains for user confirmation after
reload.

Frontend commits remain on local VPS dev pending direction about publishing
recovered source to the public frontend repository. No private source archive
was pushed. The backend fix and TLS receipt are already in the private
backend repository.
