# Changelog

What has been built, changed and fixed here since the Nebius AI Builder
Hackathon opened on December 18, 2026 at 1:00 PM Eastern. The project existed
before that date. Everything on this page was committed after it.

**What the project is.** 3tched is a control plane for Linux servers, written
mostly in Rust. Each person has a container that is also their identity, and so
does the chatbot that runs the system. Everything they can do is a plugin with
one sealed description of its inputs, outputs and permissions. Every call goes
through the same gate, is checked against the caller's permissions, and leaves
a receipt on a hash-chained ledger.

**What was there before December 18.** The gate, the sealed plugins, the
filesystem through which an identity makes its calls (3tchedFS), the ledger
(Snowball), containers as identities, and a chat that draws its own screens.

**Names used below.** Malkovich is the chatbot that runs the system. Gnoppix is
the first user, on the Gnoppix Linux distribution. Jev is the outside judge that
is asked whether a call or a drawing is appropriate. Zerolang programs are small
routines written directly as machine code and checked before they run.

## In short

- **Agents that last.** An agent now owns a part of the system, learns it, and
  answers for it. Before, one was made for each question.
- **A real Linux desktop** in the browser, behind the chat, over the connection
  the person already signed in on.
- **Risky actions wait for a person**, who approves the exact action once.
- **Signed records.** Reports on the ledger carry the signature of the identity
  that made them.
- **A chatbot that draws the whole interface**, checks its drawing, and keeps
  earlier versions.

## Built

### Agents, workflows and search (December 27 and 28)

- **Lasting agents.** Each has a record, the parts of the system it owns, and
  notes taken from their source, documents and history. One is made when a part
  first needs it. `1652e313` `4156edd5` `9cadc1c9`
- **Agents that improve themselves, within limits.** A short Zerolang program
  decides an agent's next step. An agent may propose a better one, which must do
  no worse on recorded cases and at least 2% better overall. If it then does
  worse in use, the old one comes back. `19c92f35`
- **Builder, search and chatbot agents** that think with their own models. One
  that keeps failing is rested, then tried one request at a time. `178212d4`
  `62f3078f`
- **Workflows.** Any plugin can be a step in a graph. Runs are saved at
  checkpoints, can wait for approval, and share one budget. `ed8dd363`
  `6987d416` `e709d5a9` `4a6e7487`
- **One search** over the system's collections, with the results merged by
  rank. `1a33b42e` `6eb3963d`

### The Linux desktop (December 22 to 27)

- **In the browser.** A person's running XFCE desktop appears on their page, and
  the chat opens over it. `bdd974f3` `aa515f70`
- **On a Linux machine.** An optional package connects a Gnoppix desktop to its
  owner's identity. The person turns it on or off at the machine, and off
  survives a restart. `6e7a335c` `0490904f` `61941d9e` `0b65773d`
- **Apps and remote view.** The chatbot can play, pause, open and raise approved
  media players. A native viewer shows the desktop and carries keyboard and
  mouse. `508a4b7f` `01cbdbfd` `f189f4eb`

### Permission and approval (December 22 to 28)

- **Approve the exact action, once.** A request that would disrupt a host
  service becomes a private proposal. If the person accepts, everything is
  checked again and it runs one time. A "yes" typed in chat releases nothing.
  `da395555` `2a83ba0d` `477ca7c7`
- **Password for protected tasks**, through the system's own sign-in. `df5f25b1`
- **Permission changes by signed script.** The tool no longer changes
  permissions. It writes a script that runs only with an approver's signature,
  and with two once a second approver is listed. `2204389d` `1738fd3c`
- **Refused calls are logged** with the missing permission. `666ff1f5`

### The ledger (December 22 to 27)

- **Signatures.** Each identity has a signing key tied to its network key, and
  the ledger view shows every report as verified, unsigned or invalid.
  `a65b698f` `be2b591e`
- **Comments and a live log.** People can comment on an entry without changing
  it, and watch work and entries arrive. `51997470` `ebfb4e05`
- **Memory of tool use.** The chatbot can recall what it did earlier, with
  inputs and results, by meaning. Credentials are left out. `d1e75fb0`

### Screens and content (December 23 to 28)

- **Drawing.** When the chatbot needs a screen element that doesn't exist, it
  searches for one, makes it, repairs it within a limit, and publishes it with a
  receipt. Earlier versions can be restored. `002cf068` `bb17ad92` `5db44695`
- **Judging.** Jev can score a drawing from its screenshot. `2ada2133`
- **Content management.** A plugin for content types, drafts and review, with a
  workspace the chatbot builds from the plugin's own description. `6b401553`
  `52f06c4a` `624cf473`

### Data, storage and setup (December 22 to 28)

- **Every field labeled.** All 107,484 field locations in the sealed plugins are
  marked for type, secret, personal and restricted, each with how sure the label
  is. `1755aa7b` `d19c255f`
- **Data that describes itself.** New database stores keep each cell with its own
  description and a check for damage. Older stores can be converted offline.
  `4b96266c` `e43b9307` `b2d7440b`
- **Private registration, first part.** Keys for new people are made and stored
  encrypted, and the settings file is handed over once. `f4831dc9` `1071f06e`
- **Containers on an unmodified distribution.** A release is laid over Debian or
  Ubuntu read-only, with nothing copied in. `527c8a65`
- **A relay for coding agents** working on this repository: messages, shared
  memory, one build at a time, and tests when the server is idle. `a0f8067d`
  `6c3f21e9` `ebd2a6b9`

## Changed

- **Faster calls.** The container manager was asked again dozens of times in one
  call, which the commits measured at 4 to 7 seconds. A proof is now reused
  while the container keeps running. `5d61a211` `1f5c553c` `645b7e59` `dcb5d295`
- **Shorter prompts.** A user's chat agent lists a few tools and looks up the
  rest. The full list cost about 78,000 input tokens a turn. `41df4a72`
- **Renamed.** The control plane is called Malkovich everywhere. `343bcab6`
- **Fewer identities with access.** The permission list now names two. `c6c66cd1`
- **Removed.** Chat and identity endpoints that weren't tied to a caller, and a
  sign-up mailer that was added and withdrawn within two days. `10c70273`
  `218ab17d`
- **Kernel.** The server's custom XanMod 7.3.10 build is recorded with its patch
  and recipe. `8f80db1d` `0fbc6401`

## Fixed

- **Security pass, December 25.** 38 fixes in one evening. Ledger reads and
  comments are limited to their owner, chat tools to the caller, general
  containers to isolated work, and receipts are tied to the call that made them.
  `7a888296` `e2f2572e` `49ced4b4` `c0d27606`
- **The ledger after a restart.** Entries written after the last checkpoint are
  counted again, and finished entries can be read. `be2b591e` `0bd9df31`
  `f8714cf8` `b333f53b`
- **Chat.** Conversations are kept across modes and clients, replies stream as
  they are written, and a provider's rate limit is shown. `a4326946` `3271f1d9`
  `44865f8b` `3dc5b6e3`
- **Browser sign-in.** The connection a person signed in on is handed to their
  container whole, and in order. `01e85030` `280842e2` `373ec0ab`
- **Desktop.** It opens again after an unfinished start or a bridge restart.
  `67cb1052` `42ecc8eb` `ba417f62`
- **Releases.** A release no longer hangs on a call in progress, oversized
  descriptions are caught before going live, and a switch cut off by a reboot
  can be undone. `ce111d55` `5bd6ba3e` `b62204e1`

## Not finished on December 28

- **Agents** have not yet answered a real request on the live server. The first
  try stopped on two faults, which `d7fe8d1a` fixes.
- **Running services on a user's Linux machine** is described but answers
  "unavailable". 6 of that specification's 33 tasks are open.
- **Laying a release over a distribution** has not been used on a real container.
- **Sign-up** is closed until registration is finished.

## How to read this page

The letters and numbers are commits in this repository. "Live" means part of
the release running on the project's server. It does not mean that every path
has been tried there. Tests run when the server is idle, after a release and
not before it. The web page itself is kept in the public `3tched.com`
repository, and `vendor/3tched-ui/source.pin.json` names the version used here.

<!-- summary-through: b62204e1910c1be145cebc868939e496ef0c6087 -->
<!-- generated below by scripts/changelog.sh; edit above this line -->
<!-- live: 31afe1c87d7434facc9106adf36bf1ffd1241932 -->

## Newest work

Added by itself after each commit. The sections above do not cover these yet.

**Built**

- Launch bounded Zero routines from the pinned release (agents) `cb80fc22` *dev only*
- Pin a distribution for the shared builder only (provisioning) `d5b157bd` *dev only*
- Bind private planner and search callbacks to the active chat turn (agents) `d07f7b71` *dev only*
- Read public links shared in the active turn (chat) `aa9d4c28` *dev only*
- Warn when $ROOT lacks a capability the new catalog needs (release) `7ea54301` *dev only*
- Add a changelog of the work since December 18 that updates itself (docs) `a27b0cb3` *dev only*
- Select the base image and issue a service container identity (provisioning) `65e1eb52` *dev only*

**Fixed**

- Gate retained workflow progress on proven catalog outcomes (op-grpc-bridge) `12c66870` *dev only*
- Route pending builder call handles to owner review (op-grpc-bridge) `f3ec0eea` *dev only*
- Require owner checkpoints for resolved builder validation (op-agents) `09d6300f` *dev only*
- Match retired agent manager filenames literally (release) `ef8ba9df` *dev only*
- Remove stray markers from agent contract declarations (bridge) `eb383a26` *dev only*
- Pin scoped agent inventory and catalog request projections (seal) `61c10063` *dev only*
- Enforce episode requester scope before reads and error readback (chat) `0db14f6c` *dev only*
- Bind episode embeddings to the current control-plane caller (chat) `978e7c63` *dev only*
- Keep native canvas composition with the creator (chat) `e9e33c56` *dev only*
- Pin opt-in chat search and tool discovery metadata (seal) `2c95ac10` *dev only*
- Scope executor operations and revalidate live role authority (agents) `9265d401` *dev only*
- Scope nightly canvas review to the chatbot (agents) `c20785a6` *dev only*
- Attribute workflow children to their admitted lead (op-grpc-bridge) `288ec681` *dev only*
- Preserve workstack correlation on mounted workflow dispatch (op-grpc-bridge) `d04532cf` *dev only*
- Mount tracked cognitive children and use the shared builder role (op-grpc-bridge) `d6457b09` *dev only*

**Changed**

- Route exact catalog intents through scoped agent requests and workflow receipts `f7d588e3` *dev only*
- Cover scoped read history and sequence thresholds (op-grpc-bridge) `8a321312` *dev only*
- Fence timer wakes by deadline, turn and admitted callback (op-grpc-bridge) `b09044be` *dev only*
- Gate agent steps against independent public orchestration cases `2950c4ec` *dev only*
- Allow explicitly named read-only reasoning without a repository selector `db664f56` *dev only*
- Project authorized external agent inventory through scoped mounted reads `b1e0a090` *dev only*
- Keep agent submission outside the mounted canvas callback `71e16868` *dev only*
- Measure owner-selected work by settled root transitions, never by spending limits `4319143f` *dev only*
- Measure actual scoped memory retrieval against each eligible chat plan `c2896d6f` *dev only*
- Limit native canvas handoffs to scoped, read-only builder proposals `54b76196` *dev only*
- Run admitted agent work from durable inboxes and fenced workflow events `f80cc37a` *dev only*
- Limit contextual suggestions to a verified Search hit instead of background retrieval `4229f896` *dev only*
- Resolve native Search hits through the current scoped Cozo graph `70bd84e9` *dev only*
- Pin the fixed chatbot preparation leaf and admit only bounded offered handles `1bee8a1c` *dev only*
- Specify opt-in corpus and private excerpt for planned chat search `28c72d4a` *dev only*
- Expose scored caller-scoped recall and drawing references without replacing their fixed budgets `a60c22c6` *dev only*
- Point the tool canvas at current actor discovery, not component indexes `4afe1328` *dev only*
- Ground chat in its verified actor and page the live tool catalog `b08749ca` *dev only*

## Live, and only on dev

Work is committed to the `dev` branch first and goes live with the next release.
This page was last brought up to date at `12c66870` (December 28, 2026 at 11:58 PM Eastern).
The release running then was built from `31afe1c8`: 493 of the 537 changes on this page are in it, and 44 are only on `dev`.

Only on `dev`:

**Built**

- Launch bounded Zero routines from the pinned release (agents) `cb80fc22` *dev only*
- Pin a distribution for the shared builder only (provisioning) `d5b157bd` *dev only*
- Bind private planner and search callbacks to the active chat turn (agents) `d07f7b71` *dev only*
- Read public links shared in the active turn (chat) `aa9d4c28` *dev only*
- Warn when $ROOT lacks a capability the new catalog needs (release) `7ea54301` *dev only*
- Add a changelog of the work since December 18 that updates itself (docs) `a27b0cb3` *dev only*
- Select the base image and issue a service container identity (provisioning) `65e1eb52` *dev only*

**Fixed**

- Gate retained workflow progress on proven catalog outcomes (op-grpc-bridge) `12c66870` *dev only*
- Route pending builder call handles to owner review (op-grpc-bridge) `f3ec0eea` *dev only*
- Require owner checkpoints for resolved builder validation (op-agents) `09d6300f` *dev only*
- Match retired agent manager filenames literally (release) `ef8ba9df` *dev only*
- Remove stray markers from agent contract declarations (bridge) `eb383a26` *dev only*
- Pin scoped agent inventory and catalog request projections (seal) `61c10063` *dev only*
- Enforce episode requester scope before reads and error readback (chat) `0db14f6c` *dev only*
- Bind episode embeddings to the current control-plane caller (chat) `978e7c63` *dev only*
- Keep native canvas composition with the creator (chat) `e9e33c56` *dev only*
- Pin opt-in chat search and tool discovery metadata (seal) `2c95ac10` *dev only*
- Scope executor operations and revalidate live role authority (agents) `9265d401` *dev only*
- Scope nightly canvas review to the chatbot (agents) `c20785a6` *dev only*
- Attribute workflow children to their admitted lead (op-grpc-bridge) `288ec681` *dev only*
- Preserve workstack correlation on mounted workflow dispatch (op-grpc-bridge) `d04532cf` *dev only*
- Mount tracked cognitive children and use the shared builder role (op-grpc-bridge) `d6457b09` *dev only*
- Remount the OS aliases when a reboot interrupted the switch (release) `b62204e1` *dev only*
- Accept the installed XanMod 7.3.10 BTF and preserve the host fallback (release) `0fbc6401` *dev only*
- Let an agent answer a request, and create its tables at startup (agents) `d7fe8d1a` *dev only*

**Changed**

- Route exact catalog intents through scoped agent requests and workflow receipts `f7d588e3` *dev only*
- Cover scoped read history and sequence thresholds (op-grpc-bridge) `8a321312` *dev only*
- Fence timer wakes by deadline, turn and admitted callback (op-grpc-bridge) `b09044be` *dev only*
- Gate agent steps against independent public orchestration cases `2950c4ec` *dev only*
- Allow explicitly named read-only reasoning without a repository selector `db664f56` *dev only*
- Project authorized external agent inventory through scoped mounted reads `b1e0a090` *dev only*
- Keep agent submission outside the mounted canvas callback `71e16868` *dev only*
- Measure owner-selected work by settled root transitions, never by spending limits `4319143f` *dev only*
- Measure actual scoped memory retrieval against each eligible chat plan `c2896d6f` *dev only*
- Limit native canvas handoffs to scoped, read-only builder proposals `54b76196` *dev only*
- Run admitted agent work from durable inboxes and fenced workflow events `f80cc37a` *dev only*
- Limit contextual suggestions to a verified Search hit instead of background retrieval `4229f896` *dev only*
- Resolve native Search hits through the current scoped Cozo graph `70bd84e9` *dev only*
- Pin the fixed chatbot preparation leaf and admit only bounded offered handles `1bee8a1c` *dev only*
- Specify opt-in corpus and private excerpt for planned chat search `28c72d4a` *dev only*
- Expose scored caller-scoped recall and drawing references without replacing their fixed budgets `a60c22c6` *dev only*
- Point the tool canvas at current actor discovery, not component indexes `4afe1328` *dev only*
- Ground chat in its verified actor and page the live tool catalog `b08749ca` *dev only*
- Pin the page that draws saved headings, text, cards and grids (ui) `3094d8b5` *dev only*

## Every change, newest day first

The 537 changes since the hackathon opened, in the words of their commits.

### December 28

**Built**

- Launch bounded Zero routines from the pinned release (agents) `cb80fc22` *dev only*
- Pin a distribution for the shared builder only (provisioning) `d5b157bd` *dev only*
- Bind private planner and search callbacks to the active chat turn (agents) `d07f7b71` *dev only*
- Read public links shared in the active turn (chat) `aa9d4c28` *dev only*
- Warn when $ROOT lacks a capability the new catalog needs (release) `7ea54301` *dev only*
- Add a changelog of the work since December 18 that updates itself (docs) `a27b0cb3` *dev only*
- Select the base image and issue a service container identity (provisioning) `65e1eb52` *dev only*
- Need the second approver only once one is listed (owner) (grants) `1738fd3c`
- Write a two-person script instead of changing grants (grants) `2204389d`
- Log every call refused before execution (op-grpc-bridge) `666ff1f5`
- Lay the guest release over an unmodified distribution (provisioning) `527c8a65`
- Run the tester agent (op-agent-relay) `0459b205`
- Count codes that point to a person as personal data (op-plugins) `f8fb14f9`
- Seal version 2 field labels (op-blob) `d19c255f`
- Add an agent that tests and lints in idle time (op-agent-relay) `ebd2a6b9`
- Seal remaining operation-dashboard-ui-07 subjects as design-free UI surfaces (threetched) `c1bf2567`
- Rest an agent that keeps failing and try it one request at a time (agents) `62f3078f`
- Builder, search and chatbot agents that think with their own model (agents) `178212d4`
- Add cognitive.search with a Zerolang routing step (op-grpc-bridge) `6eb3963d`
- Search the corpus and merge results by rank (op-cognitive) `1a33b42e`
- Index conversations as they come in (op-agent-relay) `69ccd6bd`
- Make specialists on first need, from the committed graph (op-grpc-bridge) `9cadc1c9`
- Offer consented compliance search for CMS generation through orchestration (canvas) `b21a6ffb`
- Seal one plugin-derived CMS workspace surface (canvas) `624cf473`
- Combine CMS generation and editing around granted plugin contracts (canvas) `52f06c4a`
- Index conversations as they come in, and let a queued build run a release (op-agent-relay) `af1ab1c8`
- Leave the same Cozo record for every vector (op-cozo-store) `d49ee9ed`
- Expose admitted dashboard subjects as layout-free purpose surfaces (canvas) `173721a7`

**Fixed**

- Gate retained workflow progress on proven catalog outcomes (op-grpc-bridge) `12c66870` *dev only*
- Route pending builder call handles to owner review (op-grpc-bridge) `f3ec0eea` *dev only*
- Require owner checkpoints for resolved builder validation (op-agents) `09d6300f` *dev only*
- Match retired agent manager filenames literally (release) `ef8ba9df` *dev only*
- Remove stray markers from agent contract declarations (bridge) `eb383a26` *dev only*
- Pin scoped agent inventory and catalog request projections (seal) `61c10063` *dev only*
- Enforce episode requester scope before reads and error readback (chat) `0db14f6c` *dev only*
- Bind episode embeddings to the current control-plane caller (chat) `978e7c63` *dev only*
- Keep native canvas composition with the creator (chat) `e9e33c56` *dev only*
- Pin opt-in chat search and tool discovery metadata (seal) `2c95ac10` *dev only*
- Scope executor operations and revalidate live role authority (agents) `9265d401` *dev only*
- Scope nightly canvas review to the chatbot (agents) `c20785a6` *dev only*
- Attribute workflow children to their admitted lead (op-grpc-bridge) `288ec681` *dev only*
- Preserve workstack correlation on mounted workflow dispatch (op-grpc-bridge) `d04532cf` *dev only*
- Mount tracked cognitive children and use the shared builder role (op-grpc-bridge) `d6457b09` *dev only*
- Remount the OS aliases when a reboot interrupted the switch (release) `b62204e1` *dev only*
- Accept the installed XanMod 7.3.10 BTF and preserve the host fallback (release) `0fbc6401` *dev only*
- Let an agent answer a request, and create its tables at startup (agents) `d7fe8d1a` *dev only*
- Keep only Malkovich and Gnoppix, both root (owner) (grants) `c6c66cd1`
- Refuse to drop identity sessions without an explicit keep list (op-cozo-store) `743ec357`
- Give the tester the real cargo and show its errors (op-agent-relay) `4282bfc4`
- Admit sealed schemas up to 16 MiB and check them when sealing (op-plugins) `5bd6ba3e`
- Keep hosted mounts until admitted calls finish (op-grpc-bridge) `ce111d55`
- Log child exit status and stderr on invoke failures (op-agent-relay) `0e994344`
- Keep label comments on their field's line (op-plugins) `1376d436`
- Pin the cognitive contract that adds search (seal) `fb66a63a`
- Separate component reconciliation from workstack control (agents) `13b242d2`
- Resume a conversation from the last memory sent (op-agent-relay) `fe6e55f2`
- Remove replaced catalogs, keeping the newest (release) `c34d0ca6`
- Remove views and objects that nothing refers to (_3tched-fs) `74b23bf6`
- Keep each message until the Snowball ledger has it (op-agent-relay) `863c12ce`
- Keep the crate graph current after pulls and before a release (release) `450f7a01`
- Bind unified picker seal and require linked evidence for chat controls (cms) `e07fad43`
- Keep indexed text out of the ledger entry (op-grpc-bridge) `dbe20377`
- Expose granted promotion and share the five checks across chat paths (canvas) `6755b2d6`
- Bind authoring guidance to the new seal and recover prior canvas projections (json-render) `7bfdef3e`
- Distinguish drawing from native source work and receipt-backed promotion (chat) `eea42d41`
- Stream descendants before parents and repair dangling IDs before component creation (canvas) `f9581fdf`
- Reject text-only judgments for explicit screenshot requests (jev) `7e99ef60`

**Changed**

- Route exact catalog intents through scoped agent requests and workflow receipts `f7d588e3` *dev only*
- Cover scoped read history and sequence thresholds (op-grpc-bridge) `8a321312` *dev only*
- Fence timer wakes by deadline, turn and admitted callback (op-grpc-bridge) `b09044be` *dev only*
- Gate agent steps against independent public orchestration cases `2950c4ec` *dev only*
- Allow explicitly named read-only reasoning without a repository selector `db664f56` *dev only*
- Project authorized external agent inventory through scoped mounted reads `b1e0a090` *dev only*
- Keep agent submission outside the mounted canvas callback `71e16868` *dev only*
- Measure owner-selected work by settled root transitions, never by spending limits `4319143f` *dev only*
- Measure actual scoped memory retrieval against each eligible chat plan `c2896d6f` *dev only*
- Limit native canvas handoffs to scoped, read-only builder proposals `54b76196` *dev only*
- Run admitted agent work from durable inboxes and fenced workflow events `f80cc37a` *dev only*
- Limit contextual suggestions to a verified Search hit instead of background retrieval `4229f896` *dev only*
- Resolve native Search hits through the current scoped Cozo graph `70bd84e9` *dev only*
- Pin the fixed chatbot preparation leaf and admit only bounded offered handles `1bee8a1c` *dev only*
- Specify opt-in corpus and private excerpt for planned chat search `28c72d4a` *dev only*
- Expose scored caller-scoped recall and drawing references without replacing their fixed budgets `a60c22c6` *dev only*
- Point the tool canvas at current actor discovery, not component indexes `4afe1328` *dev only*
- Ground chat in its verified actor and page the live tool catalog `b08749ca` *dev only*
- Pin the page that draws saved headings, text, cards and grids (ui) `3094d8b5` *dev only*
- Check the grant once a second while a receipt is read (3tched-fs) `54989679`
- Classify changed plugin field contexts with DeepSeek V4.1 Flash `cbd28cd8`
- Index completed seals and avoid full ledger scan in list_seals (op-grpc-bridge) `3156bf7a`
- Prove a login once, then only watch its records (op-grpc-bridge) `dcb5d295`
- Keep one bound connection for grant questions (_3tched-fs) `18f10f05`
- Filter only the new ledger reference (op-grpc-bridge) `ca2d60c0`
- Prove a live bus caller without asking Incus on every check (op-grpc-bridge) `645b7e59`
- Prove a live container binding without asking Incus on every check (bridge) `1f5c553c`
- Pin the single chat canvas and desktop viewport (ui) `d2eff0f6`

**Documented**

- Point the handoff at the release_status tool `31afe1c8`
- Put the GUI first in the handoff `65e0c14f`
- Handoff now has the grants script done `d1ecbbd4`
- Hand off to Claude Duet (owner) `ec92f0a7`
- Drop the ban on overlays for containers (agents) `f0ea97fb`
- Separate the hybrid chatbot stream from conversation history (browser-desktop) `cbd3da15`
- Agents are made on first need; fix the search request and answer fields (spec) `7715e56c`
- One container for all agents, told apart by agent ID (spec) `45ef9a31`
- Decide the permissions of the search and builder containers (spec) `13a21b57`
- Record approval of the chatbot and old-features specs (spec) `a4caa837`
- The chatbot cutover task leaves thinking with the chatbot (spec) `201de2b1`
- Carry the old orchestration features in Zerolang, and let the chatbot learn (spec) `049bf64d`
- Add the design assistant and its nightly review (spec) `7564b8a5`
- The chatbot thinks for itself and assistants only advise (spec) `8b972ad8`
- Give search its own role container (spec) `3c888148`
- Improve the search step on the Grok subscription without a spending limit (spec) `56c7a14e`
- Record approval of the search agent (spec) `453c1150`
- Record the third Voyage model and the empty plugin index (spec) `eac078a1`
- One Cozo record for every vector, and the library corpora as sources (spec) `89cb14cc`
- Propose the search agent as a delta of agent orchestration (spec) `625aa8c5`
- Require zerolang in every session preload (agents) `d03f18e7`

### December 27

**Built**

- Share session memory between all agents (op-agent-relay) `6c3f21e9`
- Connect OpenCode, Muse, Kiro, Antigravity and Grok (op-agent-relay) `554cd068`
- Share messages, build turns and idle-time linting between agents (op-agent-relay) `a0f8067d`
- Keep full tool use in session memory (op-grpc-bridge) `d1e75fb0`
- Add user-identity perspective.binding issuance and install (op-identity) `c2ecb4e3`
- Resolve missing elements through mounted discovery, bounded repair and receipted publication (chat) `bb17ad92`
- Keep live reference selection and design reviews in the sealed SHM projection (json-render) `506cbc5f`
- Add canvas rubrics and opt-in screenshot judging (jev) `2ada2133`
- Seal a canonical Svelte canvas and interactive contract (json-render) `002cf068`
- Curate and search the admitted generator corpus (cognitive) `8c5af72a`
- Persist validated composite versions and restore predecessors (json-render) `5db44695`
- Commit split/merge measurements, tie-break and workflow lead wake (agents) `0e456f78`
- Expand step gate, watch rollback, improve path and audit fixes (agents) `3a0e4c96`
- Share root budgets and slots, dispatch ready nodes and gate rollback (agents) `b3d0b6db`
- Add shared root budget, slot leases, lead node control, legacy activity and shutdown drain (workflows) `4a6e7487`
- Wire component pieces, study lifecycle and Jev lead selection (agents) `0ec6be60`
- Add component ownership, component pieces and measured tie-break policy (agents) `4156edd5`
- Materialize orchestration graphs, runs and activity in Cozo (workflows) `e709d5a9`
- Dispatch approved step effects through identity-bound FUSE (agents) `37299d55`
- Expose typed agent views and durable activity tracking (op-agents) `186685b3`
- Expose every sealed plugin as a workflow node (workflows) `6987d416`
- Add lasting agent records, controller, agents plugin and Zerolang step (op-agents) `1652e313` `ee92a693`
- Add object-graph contracts, controller and durable checkpoints (workflows) `ed8dd363`
- Name the agent on delegated ledger entries (op-execution-tracker) `9a4cb291`
- Add a client launcher that signs in through the identity sled (desktop) `1198ffb7`
- Gate protected tasks and grant administration with host polkit (op-grpc-bridge) `df5f25b1`

**Fixed**

- Bind privileged Gnoppix calls to Developer mode and drop blanket guest sudo (auth) `f3226731`
- Retrieve before developer drawings and retain state across edits (canvas) `d497e668`
- Make step self-improvement work and serve messages between agents (agents) `19c92f35`
- Give viewer admission time to replicate the identity view (op-linux-desktop) `64f15074`
- Allow fusermount3 to enter the desktop mountpoints (linux-desktop) `522c11e4`
- Use the pinned host API client for granted mounted judgments (jev) `31ff2f8d`
- Bind mounted rendering subcalls to verified turn checkpoints (canvas) `7a908251`
- Read the provider attachment output from the engine receipt (op-grpc-bridge) `d97c6dd3`
- Normalize the retained canvas against the same sealed rules as previews (chat) `a1ee29ea`
- Pin container UI to the Canvas and GalleryControls parse fix (ui) `e7dba137`
- Pin six captured contracts and admit only known predecessor projections (seal) `da116f71`
- Keep the study-note locator after recording it (bridge) `6fd17f09`
- Serve the qdrant plugin over gRPC (op-plugins) `d4179961`
- Compile runtime_agents against current step and orchestration types (bridge) `bf30052b`
- Verify top-level dispatched call path for carrier proofs (op-grpc-bridge) `50505495`
- Record ask activity against the current message (bridge) `b68fb566`
- Compile the agent dispatcher and its workflow binding pattern (bridge) `2449e410`
- Restore op-grpc-bridge compilation for the Developer release (bridge) `3817c1f0`
- Include embedded canvas design and reference data in build receipts (release) `ef7c847a`
- Default legacy actions to empty and stage the chat-owned container UI (canvas) `4d1288f2`
- Preserve live generator context during recovery and catalog refreshes (bridge) `6f510899`
- Keep map records with integer formats representable (plugins) `01887a2d`
- Read anonymous layout counts from SHM for the design partner (canvas) `a8abb592`
- Drop unused op-workflows lockfile dependencies (workflows) `18b6d959`
- Keep Developer guest root after later native upgrades (identity) `a93386b6`
- Convert JsonSchema field contracts to serde_json values (agents) `5c99f049`
- Give Developer mode current grants and guest shell (chat) `21c2dda1`
- Require a live human identity for task approval (op-grpc-bridge) `7457af99`
- Default gateway agents and routes to Cheaper Inference (deploy) `bb0bb222`
- Pin the chatbot-rendered home with reference pre-render (ui) `11e5019e` `6f2ac402`
- Pin the identity-bound workspace welcome page and navigation (ui) `566d2e55` `cc5a9795`
- Return RuntimeError from step and release checks (agents) `e25404a0`
- Repair step input fields, key registration and budget guard (agents) `c6a584cc`
- Atomic budget accounting, truthful ownerless states, stable activity cursors and real drain (workflows) `a7969e3e`
- Expose capability grants, link workstack roots, rebuild drifted projections (workflows) `e0063dee`
- Run Gnoppix chat on DeepSeek V4.1 Flash 1214 via Cheaper Inference (gateway) `670f4a48` `28c1e726`
- Expose ready facts and harden Cozo reconciliation (workflows) `6f365bad`
- Keep private state subscriptions across viewer transitions (desktop) `5f0a4abe` `3ea4dcd6`
- Provide AgentOrigin default and unix OpenOptions import (op-agents) `fbc451d2`
- Use string slices for JSON lookups (workflows) `d9e499b8`
- Pin the page that pauses the desktop when its window is not drawn (ui) `070ce667`
- Pin the page that redraws desktop controls once per frame (ui) `b1a79f19`
- Pin the page that starts with the chat drawer closed (ui) `862308be`
- Re-pin elevation and threetched to their grant-editor contracts (op-plugins) `00b461dd`
- Pin the page that keeps slow screen connections open (desktop) `f74e9d60`
- Let the identity sled decide when the router holds the key (desktop) `4a5db34c`
- Read the sled session in the client launcher (desktop) `eabe5fbf`

**Changed**

- Pin the last-render workspace home (ui) `4727a207`
- Borrow the sealed schema when recording a study note (bridge) `d065e9db`
- Rank sealed surface purposes and structural reference groups for free-form canvas turns `9d9ff76d`
- Stop asking Incus for every piece of a stream (op-grpc-bridge) `5d61a211`
- Stream the Gnoppix guest desktop over the authenticated native mount `f189f4eb`
- Propose native Gnoppix remote desktop V1 requirements on the identity door `ed04c61c`
- Stage pinned Omarchy Hyprland dotfiles and guest-only lock shortcut `6d504813`

**Documented**

- Define chat-owned rendering and automatic promotion (canvas) `5cc9cc19`
- Record Gnoppix guest 677 journal recovery (signals) `8e403eec` `cd97b62f`
- Make agent orchestration agent-centric (specs) `8b3a6357`
- One orchestration spec, with decisions in Zerolang (specs) `c713111b`
- Correct how the desktop screen is carried (desktop) `0524f5ab`
- Propose unified authorization design for review (auth) `27a145f8`
- Preserve confirmed consent across ordinary logout (auth) `aaffb418`
- Allow 180 seconds for independent ROOT confirmation (auth) `91785818`
- Require personal PAM credentials and two humans for ROOT actions (auth) `54090703`
- Clarify PAM, audit exclusions, ticket lifetime and admin surface (auth) `46db0da1`
- Specify unified authorization V1 and approved capability map (auth) `cfdb2bfb`

### December 26

**Built**

- Pin Gnoppix Developer inference to the ChatGPT subscription (chat) `7bc2f9e2`
- Apply per-conversation exchange budgets and raise Gnoppix tool iterations (chat) `b057f435`
- Pin the Gnoppix member model to its identity agent (threetched) `0b6b9273`

**Fixed**

- Admit fresh opens on a live carrier after the previous exchange ends (desktop) `62d5761b`
- Keep TLS login and connection reads with their mounted owners (chat) `30b68280`
- Surface the mounted self read and distinguish browser XFCE from native apps (chat) `6a6370b4`
- Allow mounted confirmation within the original opening window (desktop) `78a32ffe`
- Admit a verified warm viewer while retaining an unresolved start (desktop) `ba417f62`
- Let tracked mounted tools execute during gateway turns (chat) `a14e13cb`
- Keep duplicate closes from waiting on an in-flight call (3tched-fs) `4d32be74`
- Allow Gnoppix to decide its own chat proposals (grants) `d0878693`
- Start confirmation when the receipt becomes readable (desktop) `51836f1a`
- Pin confirmed mode selection in the chat drawer (chat) `f8e88120`
- Surface provider rate limits on failed turns (chat) `3dc5b6e3`
- Pin the on-demand Gnoppix desktop UI (desktop) `5a6aa3e3`
- Render the admitted native XFCE screen behind chat (desktop) `aa515f70`
- Seal mode labels and preserve existing project projections (project) `e95e0b24`
- Publish role-specific mode labels with the mounted context (chat) `64e5acc6`
- Keep the native display attached across X11 notifications (desktop) `ccda40bf`
- Verify the approved Gnoppix identity before installing its member key (provisioning) `84ff3868`
- Keep the authenticated workspace stream independent of chat (desktop) `a3ce4cf8`
- Keep initial mount capacity available for chat (ui) `409e12cb`
- Publish the compact chat drawer and visible composer (ui) `b395d393`
- Ship chat mode hydration with the container shell (ui) `c10330df`
- Restore managed desktop cold boot in a staged guest (provisioning) `c246a890`
- Honor carrier and stream shutdown ioctl layouts (3tched-fs) `b077dd4a`
- Keep live FUSE mounts out of reconciliation probes (op-grpc-bridge) `e15205bf`
- Replace legacy UI assets in the private guest snapshot (provisioning) `9f45193d`
- Allow mounted browser login to finish admission (op-grpc-bridge) `766066f4`
- Pin the chatbot background frame build (ui) `2bb2a1e3`
- Seal the updated chat contracts and recover existing projections (op-plugins) `a03a4636`

### December 25

**Built**

- Render live XFCE desktop in the chat SSE stream (desktop) `bdd974f3`

**Fixed**

- Use owner receipts for firewall and guest bus readiness (runit) `106d0943`
- Select the managed root pool without an extra native request (incus) `5e56765d`
- Bind consent and charge recovery to mounted kernel evidence (desktop) `6a59beb1`
- Retire the unused signup relay and direct SMTP sender (mail) `218ab17d`
- Remove the added socket client and credential exchange (egress) `69ade9f4`
- Remove the extra gateway probes and callback protocol (chat) `fff92c56`
- Hold gateway policy stable through agent construction (chat) `cb2d6c3b`
- Separate protected history collection from user-owned journal access (notebook) `63db6b4d`
- Isolate recovery reservations and verify retained mount ownership (identity) `455ea67c`
- Bind consent and provider lifetime to the current grant and stop fence (desktop) `4da5f392`
- Authenticate the proxy and carry DNS over its verified connection (egress) `13c18e65`
- Index conversation episodes for bounded memory cleanup (memory) `ee5a1e3a`
- Restrict the local threetched listener to the host bridge user (gateway) `35621a1a`
- Restrict proposal disclosure to the confirmation reader (state) `c61276c0`
- Restore compatible rollback and stage reachable guest bus addresses (release) `6111e5c8`
- Bind tool dispatch and audit receipts to their originating calls (runtime) `c0d27606`
- Route the sealed inspect method to its native owner (service) `0c552673`
- Honor the current own-container execution grant for Malkovich (identity) `c5db4abb`
- Restrict signup submission to the private Postfix socket (mail) `a7e75221`
- Create user directories without root authority (notebook) `22fba945`
- Authorize progress against the live scoped execution (bus) `6d9637cd`
- Revalidate caller and renderer at stream disclosure (state) `7826adc7`
- Restrict generic instances to isolated owner-bound workloads (incus) `49ced4b4`
- Bind model changes to the verified agent owner (picker) `f8e38d90`
- Enforce caller-bound chat tools and constrain provider discovery (gateway) `e2f2572e`
- Scope ledger seal reads and comments to their owner (snowball) `7a888296`
- Retire unscoped chat and identity endpoints (op-web) `10c70273`
- Pin verified guest directories before creating children (runit) `94302e95`
- Bind partial builds and MCP policy to verified inputs (release) `6a29bc84`
- Extract the same private ISO copy that passed validation (lxd) `1806d6af`
- Pin identity configuration writes to private staging (provisioning) `387a62e3`
- Parse guest release metadata as data (provisioning) `1e8cd614`
- Create both recovery mount points before startup (runit) `b36f0a21`
- Stage the sled deletion marker (cozo) `a4efd4a5`
- Package only from the recorded source commit (desktop) `64300a15`
- Retire the fixed-session carrier signer (interface) `48bbc4be`
- Require a held feature-session lock (workflow) `aea8a468`
- Isolate generated commits from the developer worktree (docs) `1ab0367e`

**Changed**

- Pin JsonWindowSurface desktop client (ui) `27f374ea`

**Documented**

- Describe the mounted graph refresh calls (bridge) `ffd3be3e`

### December 24

**Built**

- Add output-only standalone stream probe (desktop) `8504f2ca`
- Stream the desktop tabs in the turn (door) `97ccb4ca`
- Stand-in Perspective entry that mints the BRC1 carrier (interface) `abf1a28d`
- Define the guest desktop-agent unit (desktop) `40a164cc`
- Bind derived WG peer and add one-time config delivery (op-identity) `1071f06e`
- Add encrypted WG registration credential core (op-identity) `f4831dc9`
- Send the sign-up link through a host mailer that keeps no address (op-web) `f63b92a6`
- Sign-up keeps no email by default and stays closed until it can finish (op-web) `f6c7b921`
- Seal the routing UI surface (threetched) `f071b2d9`

**Fixed**

- Probe emits SSE data-xfce and fails on no evidence (desktop) `c6d0eded`
- Reconcile a verified warm workspace over stale Starting (desktop) `76d50de5`
- Do not revoke the claim while replacing a stale start (desktop) `c4006182`
- Identify the desktop call by inode for direct bind (fuse) `43d8443e`
- Keep desktop pairing open through call admission (fuse) `f934f333`
- Release a stale Starting generation on a fresh launch (desktop) `42ecc8eb`
- Carry the mounted browser into the desktop turn (door) `96a1696b`
- Pin the container UI that carries the desktop turn (release) `1ecf6941`
- Admit the login owner to the container-bound call (fuse) `71ef1324`
- Restore persistence and watchdog work lost to a reset (core) `38551d95`
- Borrow the action headers and pin the browser before the move (door) `a52aacda`
- Match a terminal's publication by its own plugin too (snowball) `5f1e72d8`
- Make completed publications readable (snowball) `b333f53b` `f8714cf8`
- Send the carrier push notice (interface) `a072514a`
- Publish the guest payload for Gnoppix (release) `085aa4e4`
- Compliance is the only static surface, and repair three compile breaks (door) `466c1ba9`
- Select the mode and keep the denial (accountability) `428b0cc1`
- Complete the EmailConfig initializer (op-web) `334e2cb1`
- Reach the door on loopback and retire the mux from the entry path (web-entry) `18d930e6`
- Pin the classification contract the routing surface seals to (threetched) `a38c02c0`

**Changed**

- Do not adopt a warm workspace over an unproven Starting (desktop) `7d9e0d73`
- Disable ZeroClaw pairing; bind the call directly to the carrier (desktop) `4ef00cfb`
- Verified worker-edit preservation: staging cleanup + guest payload invariants; desktop_turn.rs desktop streaming wire `19b608ca`
- Take the render prompt from the library (chat) `ca59a940`
- The host listener is not the chat interface (door) `a6066e0f`
- Rename the control plane to Malkovich (repo) `343bcab6`
- Forward explicitly selected clean source checkout to dev release engine `ff339759`
- Separate browser and native desktop views within the same identity `0cdf640f`
- Recover Grok browser desktop stream and both lifecycle timing fixes `8713b533`

**Documented**

- Verify the list_seals read path (memory) `ee81566e`
- Overlay delivery audit (release) `27546632`
- Compare our render pipeline against the library APIs it re-implements (xfce) `6e232071`
- The quadrant is not in the send set (memory) `a06975e5`
- Containers have no NIC; reach them by carrier and mount (agents) `36d288ca`
- Durability proof (memory) `8b3def27`
- Check before creating; fix or delete the old one (agents) `280706b9`
- Record the control-plane contract and its two-human gap (xfce) `660ce6c1`
- Say where memory lives so the next agent does not re-derive (xfce) `7336936c`
- The desktop is hybrid; pixels live in PixelViewport, never the shell (xfce) `a365a98f`
- Gnoppix identity, read from their type and palette (xfce) `2ec95586`
- Demo by the 1st; pin opencode/deepseek-v4.1-flash, defer the picker (xfce) `f718aa07`
- The default model is a shipped Gnoppix open-weight base model (xfce) `08c56eaa`
- Drop the env-var gate, defer the picker split (xfce) `452ce28e`
- Settings page with model+provider fields, mode on the composer (xfce) `10aa1683`
- Mark the Desktop rename provisional on the SDK name check (xfce) `0e6c394c`
- Follow the Desktop rename `7eabd251`
- Rename the shell component to Desktop.svelte (xfce) `b75b076e`
- The desktop must just load; gates only decide drawer contents (xfce) `f89d4223`
- Btrfs cache NUMA pinning; OpenFlow is routing (agents) `37da7671`
- Transport is runtime; sharing is intended, decisions awaited (xfce) `3c32f574`
- Parallel dev for two desktops sharing one identity (xfce) `c73d1b76`
- Name 3tched as the one backend across all shapes (xfce) `1b9e0602`
- List all four shapes, only one with a canvas (xfce) `a4d17e4f`
- Name the two other shapes, neither a desktop stream (xfce) `e09cdf43`
- Scope the desktop as the new surface and the demo path (xfce) `aada0fec`
- Rebase the entry on the chat stream; config read via pass-through (agents) `73472488`
- The AI SDK stream is the delivery (xfce) `1e20ccda`
- Deprecate config.toml, read the picker from the pass-through (xfce) `553d241c`
- Tier the rule and mirror the mount (xfce) `9dee543e`
- Copies, caches and polling by tier (agents) `3b371090`
- Copies, caches and polling verdicts (agents) `24818327`
- Hold the doc to the plugin-is-truth rule (xfce) `d4c0ac5d`
- State the canvas-and-drawer model (xfce) `8bb0cba8`
- Browser entry map and retirement order (agents) `c0f9f2d1`
- JEV sweep of deprecated mechanisms with deletion risk (agents) `134e0df7`
- Correct the repoint path and record the restored provider (chat) `cea70052`
- Trace the provider failure behind the collapsed error line (chat) `2761e9a9`
- Record that the desktop is the homepage and name its gates (xfce) `09803bf1`
- Render-loop root cause and the Malkovich rename inventory (xfce) `a7a8554c`
- Add the browser-desktop json-render handoff (kiro) `6ea3a78f`
- Design approved independent entropy registration boundary (op-identity) `9c8a9784`
- Scope registration to fresh identities (op-identity) `49cea848`
- Specify private registration and WG identity issuance (op-identity) `7bee539e`
- Release worktree umask and unset routing policy owner (signals) `246965d8`

### December 23

**Built**

- Seal the four managed-installation operations (op-plugins) `2aa43885`
- Mount the identity on the Gnoppix box (linux-desktop) `0b65773d`
- Serve the desktop mount through the identity door (linux-desktop) `7038a5c3`
- Carry the desktop mount's operations to its identity over gRPC (linux-desktop) `87479685`
- Sign every provider record with perspective keys (linux-desktop) `cf0ab63b`
- Package the optional desktop integration for Gnoppix (linux-desktop) `61941d9e`
- Operate the selected player without toggles or duplicate launches (linux-desktop) `01cbdbfd`
- Discover approved players and read their state locally (linux-desktop) `d1b26a2c`
- Seal the six typed native player operations (media-player) `508a4b7f`
- Expose native access and enforce one live app operation (linux-desktop) `ee744692`
- Add isolated sparse CBLK recovery pool services (storage) `dd15b0ee`
- Live log plugin for handoffs, every ledger entry and procfs (livelog) `ebfb4e05`

**Fixed**

- Use the software component type in method subids (media_player) `b354bfab`
- Condition discovery and mounted admission on installation binding (linux-desktop) `562d1eed`
- Use the software component type in method subids (linux_desktop) `25f2307d`
- Keep the classification contract the release capture produces (threetched) `ee494bc4`
- Re-pin routing_decision, schema_tag_registry and threetched classifications (opblob) `5a2616ac`
- Re-pin field classifications to the 3tched.mount.v1 schema (browser_carrier) `72876c9e`
- Drop the doubled visibility and mount_door module from 23b (op-grpc-bridge) `236a55a3`
- Retain native workspace binding for desktop publication (guest-fuse) `7c4a1ca6`
- Compare package contents in byte order (linux-desktop) `08b67981`
- Read the Accountability context in process for search_own_events (snowball) `6823750b`

**Changed**

- Record custom XanMod 7.3.10 kernel build provenance and recipe `8f80db1d`
- Resolve routing tags directly from sealed schema field paths `0faba6af`
- Seal precise semantic field subtypes, preserving all sensitivity and context judgments `6ba40039`
- Seal compact self-contained semantic field subtypes without changing state contracts `95fd7849`
- Apply uncertainty-only Jev context, PII/IP confidence and supported field decisions `d2d4ae7c`
- Preserve typed context routing and PII/IP likelihood confidence without changing state contracts `fcd0f8e5`
- Verify actual classified schema-only catalog capture `abfe8cb0`
- Classify all sealed plugin fields with source-owned grounded Jev contexts `1755aa7b`
- Support source-owned grouped contexts and exact sealed field targets `7d0e1e96`
- Apply three source-ordered grounded Jev pilot field annotations `2a9a0ab1`
- Seal typed semantic field classifications without changing state authority `f07e33f3`
- Record verified canonical chunked pools and native host bridge rollout `eec9f48a`
- Recover the exact legacy Snowball projection pin after signing schema update `34305629`
- Stream verified single transport blobs with bounded staging `bc2b05e6`
- Enable native cell stores for fresh deployments without altering legacy data `b2d7440b`
- Document verified native Cozo migration and reboot gates `7275e5d4`
- Preserve seed parent identity in incremental transport blobs `6b58e1d2`
- Migrate offline legacy Cozo stores into verified native cell blobs `e43b9307`
- Include verified vendored Cozo storage engines `7563a236`
- Bound and throttle read-only Btrfs blob staging `5796cd79`
- Implement opt-in native Cozo schema-bearing per-cell persistence `4b96266c`
- Prepare grounded CMS generation and private accountability acceptance trial `b9244405`
- Encode and verify portable schema-bearing Cozo cells before disk placement `9cabf9fa`
- Use one verified Btrfs transport blob per subvolume `1ee2f992`
- Validate schema-bearing Btrfs transport with actual LXD image recovery `37b9802d`

**Documented**

- Record verified Gnoppix desktop-first frontend deployment `f84d0f62`
- Record verified browser desktop publication and TLS deployment `c35e3d1f`
- The desktop mounts its identity's own namespace (spec) `e54d7059`
- Tick linux-desktop-integration task 22 (spec) `b9e5837b`

### December 22

**Built**

- Add typed native Cozo-backed content management plugin (cms) `6b401553`
- Make disablement durable without persisting permission (linux-desktop) `0490904f`
- Verify the graphical agent before admitting the connector (linux-desktop) `6e7a335c`
- Bind provider channels to the mounted door connection (linux-desktop) `c0653039`
- Add the bounded provider wire codec (linux-desktop) `9ec8ab06`
- Show a receipt summary when the model writes no answer (chat) `016ac19b`
- Bound host pilot lifecycle inside the runit provider (service) `43d11b68`
- Make lifecycle status an optional, authorized readback (service) `f05f2050`
- Add the read-only host service inspection (service) `c933ce86`
- Keep each host service observation with its admitted resource (runtime) `c2ecdc2a`
- Release an accepted proposal once by re-admission (runtime) `477ca7c7`
- Bind the human proposal decision to its live mounted carrier (ui) `2a83ba0d`
- One private proposal for a disruptive request from either origin (ui) `da395555`
- Enforce the resolved action at every execution boundary (runtime) `deb1fbb3`
- Resolve one action scope and host resource in preflight (runtime) `9027a7dd`
- Owner-scoped desktop resources with sealed owner operations (identity) `09e4a94f`
- Exact-principal resource grants and a fail-closed projection (grants) `521c8820`
- Non-authoritative comments linked to seals (snowball) `51997470`
- Sign Snowball seals with the identity's perspective key (identity) `a65b698f`
- Carry the guest desktop agent in the shared guest runtime (provisioning) `c0b2be6b`
- Call the mounted handoff once per verified login (tls) `7e1e4b8d`
- Give the control-plane chatbot execution (grants) `8a34149b`

**Fixed**

- Serialize sealed method argument schemas (mcp) `089061cf`
- Fold the restart tail with each line's stored edge (snowball) `0bd9df31`
- Fold the ledger tail on restart; sign non-WireGuard callers' seals with Malkovich's key (snowball) `be2b591e`
- Serve the desktop readback when its committed snapshot is unreadable (op-grpc-bridge) `fc4a841d`
- Serve current desktop state instead of refusing a stale snapshot (op-grpc-bridge) `67cb1052`
- Stream a bus-routed call's live progress to its reader (3tched-fs) `44865f8b`
- Dispatch the verified mounted TLS login over PluginV1 (op-grpc-bridge) `8e6358ce`
- Stop polling closed TLS carriers on the browser route (op-grpc-bridge) `373ec0ab`
- Reserve each TLS notice before dispatching its claim (3tched-fs) `e6c95f46`
- Bind each browser claim to its open subscription (3tched-fs) `280842e2`
- Preserve the original TLS stream on the verified container route (op-grpc-bridge) `01e85030`
- Commit the live grants (repo ∪ host) (grants) `4a52fafc`
- Keep Malkovich's picker read, container exec and snowball seal (grants) `67023889`
- Grant the re-provisioned Malkovich principal (grants) `70ad3a7c`

**Changed**

- List a short tool set to a user identity's chat agent (op-grpc-bridge) `41df4a72`
- Restore the file modes the desktop integration commits dropped (repo) `a844fcac`
- Pin agent-free login, chat and native-absence regressions (bridge) `4a145e80`
- Restore wiki pages swept into c0b2be6b (docs) `d209b9ba`

**Documented**

- Note where bridge checks can run (signals) `8ea449ee`
- Record design approval and plan native Linux integration (desktop) `9da918c3`
- Align connector ownership and canonicalize signed provider records (desktop) `3b131c9d`
- Specify pilot trust, confirmation, grant and Linux provider contracts (desktop) `faabd069`
- Bind the app connection to the verified local session owner (desktop) `99e6e9a1`
- Record requirements approval and design the native Gnoppix integration (desktop) `b215173b`
- Define non-subsidiary Gnoppix pilot and privilege acceptance cases (desktop) `79ed1d14`
- Bind each operation to one authorized execution location (desktop) `01066e17`
- Limit initial governance to the running Linux installation (desktop) `2f895d73`
- Require 3tched governance for privileged Linux changes (desktop) `1408615f`
- Scope native-first Gnoppix pilot and isolate desktop authorities (desktop) `6d9c15a2`
- Define local sudo ownership and privilege boundaries (desktop) `7855b532`
- Specify session trust, service inspection and safe administration (desktop) `ce0ff4f7`
- Include backend administration from Linux (desktop) `64355889`
- Draft Linux desktop integration requirements (desktop) `e4800c9c`
- Live grants come from host-local /etc/opdbus, not the release (signals) `f5303b3a`
- Chatbot execution is temporary; no-execution returns last (agents) `d485233b`

### December 21

**Built**

- Desktop-policy operator bin for workspace desktop mode (tools) `9e543a8e`
- Scope Forma design guidance to ordinary chatbot render calls (chat) `a385a6c5`

**Fixed**

- Start-lock new containers instead of holding runit owners (provisioning) `773be8ee`
- Hold runit owners while a new container is composed (provisioning) `a36f6ad1`
- 3tchedfs stands down when the host already serves the mount (guest) `aa9d5aef`
- Push-only state flow — no per-event re-admission or re-parse (bridge) `9e63dda1`
- Query placeholder without the --project wrapper; add identity repair tools (provisioning) `19710728`
- Pin door CA to the Malkovich opdbus-run source (web) `efef7c88`
- Require current instance name for chatbot runtime binds (identity) `5383354e`
- Restore source file modes after the carrier commit (carrier) `8b43cf42`
- Push admitted browser connections to the guest (carrier) `f3b386ef`
- Allow only UI Render to opt out of retained threads and reject empty turns (chat) `31f707ce`
- Deliver the render contract to UI mode and pin the login canvas (chat) `b80688e2`
- Preserve sealed schema pins across thread policy changes (chat) `0dae46ff`
- Keep every non-Personal thread by mode across gateway clients (chat) `3271f1d9`
- Retain kept control-plane turns and recall authorized non-vector history (chat) `a4326946`
- Feed filtered tracker activity into shared context without requiring vector uptime (memory) `e7a0c0d5`
- Count scoped memory keys and bound recent recall in Cozo (op-cognitive) `0a491ead`
- Finalize filtered sled work for all tracked sessions and recover pending ledgers (op-grpc-bridge) `fede8149`

**Changed**

- Add op-plugin-bus runit source; ignore local session artifacts (repo) `96ddbb80`

### December 20

**Built**

- Distinguish Debian and Ubuntu offline package roots (workspace-desktop) `ac947228`

**Fixed**

- Bind the model picker to the active identity agent (op-grpc-bridge) `3ae639ee`

**Changed**

- Pin the desktop login and workspace initialization release (ui) `58feab13`

### December 19

**Built**

- Serve scoped session bus reads over the verified runtime socket (op-grpc-bridge) `261e26d9`
- Declare typed read methods for the session bus (op-plugins) `353243b4`

**Fixed**

- Isolate each guest session bus from the shared plugin transport (runit) `79eca8c2`
- Give notebook capture the configured readiness window (release) `6ec50db8`
- Verify retained native roots and completed guest bus cutover on distro start (identity) `64581afb`
- Retain digest verification for pre-retirement runtime archives (op-container) `d240eb97`
- Bound guest catalog restarts and release stranded browser reads (release) `7ea3b13b`
- Identify refused startup checks without logging native identity data (op-grpc-bridge) `e432e70a`
- Resolve the configured service and invoke zcall inside its container (dev) `c3135a7c`
- Restrict isolated guest startup to the bound session and pin its live init (op-grpc-bridge) `6438b9ee`
- Project TLS into the attested runtime disk after a chatbot rename (op-grpc-bridge) `0970a9d0`
- Retain the configured chatbot lifecycle mount across stop and rename (op-grpc-bridge) `7a833e7e`
- Allow the control plane to read its own session bus (grants) `38652e34`
- Defer view reattachment for a verified stopped guest (dev-release) `fd5eac70`
- Retain native attachment proofs and runtime paths across chatbot renames (op-grpc-bridge) `dd3529ea`
- Expose the per-container session bus through the existing runtime mount (provisioning) `ce9079f4`
- Use localhost for the guest door and retire opdbus-lo (op-container) `7396e8f4`
- Reconcile the configured chatbot name on the same verified sled and UUID (op-grpc-bridge) `c77b987c`

**Changed**

- Use the current zbus connection authentication type (op-grpc-bridge) `8e962ca2`

**Documented**

- Record Muse catalog and regional access failures on antix1 (signals) `d38abc50`

### December 18

**Built**

- Let memory_store ask for semantic mirroring (cognitive) `526bbba5`
- Port remaining cognitive MCP tools to sealed methods (cognitive) `0720ad5a`
- Add upgrade-from-distro for clean snapshot + btrfs runtime exchange (op-container) `feeb1790`
- Apply one received guest runtime to native distro roots and upgrades (provisioning) `0f5c2803`

**Fixed**

- Allow pending TLS projection when all guests are stopped (golden) `6b0d6e4f`
- Accept shifted and unshifted plugins-bus during rollout (identity) `07795e52`
- Shift plugins-bus so opdbus-run does not cover it (provisioning) `ec1b3590`
- Match all five UUID groups in host-session mount helper (runit) `b56c8374`
- Use mut subid category for seal mutation methods (snowball) `b5971232`
- Attest guest catalogs with installed mount client when zcall is absent (golden) `2ac3a554`
- Journal pending guest TLS across offline bus cutover (golden) `c007251f`
- Keep explicit host FUSE and implicit bridge sessions independent (runit) `798a24d2`
- Refresh both stopped guest clients before plugins bus cutover (provisioning) `afd38af4`
- Label Cursor and OMP transcripts that name no model by their tool (notebook-sync) `a08c014d`
- One copy per transcript and read opencode session_v2 (notebook-sync) `dd472502`
- Capture all outside LLM chats and install the service on release (notebook-sync) `36f039f6`

**Changed**

- Remove unused human Lungs session file (deploy) `c5bfa600`
