@AGENTS.md

AGENTS.md above is mandatory for every agent in this repository. Read it in full and load every skill it lists as required before any other work, at every session start, without being reminded.

## Rules the owner has had to repeat

Work from this checkout, `/srv/git/3tchedDbus` on antix1, on `dev`. Always use the local repo, not GitHub. Stale clones such as `~/odbus-combined` have no CLAUDE.md; don't start there.

- **The container is the identity.** WireGuard key → identity sled → container. A call carries that identity (SID1 from the sled) to the door `10.0.0.2:8090`. A mount is not how you pick who is calling.
- **Find containers by reading the identity sled**, not by inferring from Incus device config.
- **For the Gnoppix work, act as Gnoppix** ("i am gnoppix now"). Never call as jeremy through the host mount (session `fb86888e…`): "you are impersonating me".
- **Never print** SID1 (`/agent/user/sealed_id`) or the sled `genesis`, not even part of it.
- **No lungs socket**; everything is FUSE/identity. Container mounts run without it. The host mount `/run/mounts/3tchedFS` keeps `--lungs-socket` during development (owner, 2026-12-18: "I'm going to keep it for development, and then when we ship Knoppix, we'll pull it"); remove it when Gnoppix ships.
- **No caches of sealed state.** SHM is the one source of truth.
- **threetched (zeroclaw) is never modified.**
- **Dev releases use `./dev-release.sh`** (`--apply` to release). `./activate-golden.sh` is client delivery only; never use it for development.
- **No checks or verification before deployment**: "if we run into a problem, we'll run the checks. But if we don't run into a problem, then we won't." Exception: "if something's very complicated... then we'll do the checks."
- **Commit after every task, and push after every task** ("push after every turn"). On antix1 push with `git -c 'credential.helper=!gh auth git-credential' push origin dev`. Never bypass the gitleaks pre-push hook.
- **No stubs or placeholders.** When something is wrong, fix it in place; don't build a new thing beside it.
- Results only: "just tell me the result of whatever you did". No step-by-step narration.
