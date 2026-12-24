# Gnoppix identity — what our shell must echo, 2026-12-24

Read from `https://www.gnoppix.org` (home), `/about/`, `/downloads/`, `/solutions/`,
`/ai/` and the stylesheets those pages load (`media/css/augen-pro.css?v=3`,
`media/css/fonts.css`), on 2026-12-24. Text read first; the CSS was then read raw for
colour, type and shape. No code changes here — the styling edits follow once the
shell renders.

**Gnoppix is the launchpad and the coupling is meant to be perfect.** Their identity
is not decoration to borrow; it is the surface our infrastructure sits behind.

## Positioning this serves, in the owner's words

> I built 3tched around the same belief that drives Gnoppix: sovereignty should
> extend beyond where an AI model runs to the data, applications and decisions it
> touches. Gnoppix provides the sovereign operating system and domain-specialized
> intelligence; 3tched is designed to provide the infrastructure that turns that
> intelligence into real business applications and workflows. By bringing identity,
> schema, privacy and authoritative compliance knowledge together from the ground
> up, 3tched gives organizations a foundation they can own, inspect and adapt
> without surrendering control of their data or becoming dependent on a particular
> AI provider. I see the two projects as naturally complementary, with the potential
> to make sovereign AI practical across entire organizations.

Three consequences, and they decide every row below:

- the shell must read as **infrastructure for their sovereignty** — so the visual
  language is theirs: system, restraint, no theatre. The proof is ours and stays
  visible: identity, schema, receipts, compliance.
- the words are theirs: **own, inspect, adapt, never surrender, not dependent on one
  provider.** Copy that contradicts one of those five is wrong even when it looks
  better.
- we may only claim what our own surfaces actually do. Their claims are about their
  services; ours must be about ours.

---

## 1. Their positioning (sovereign first)

Their whole site is organised around sovereignty, and the sovereign page is the
one to match. `/sovereign` and `/sovereignty` both 301 to the home page; the
sovereignty section lives there under **"Sovereign Infrastructure v2.6 → Our Digital
Ecosystem"**, and its featured service is **Sovereign AI**, which has the dedicated
page `/ai/`.

The home page frames it as decoupling, not features:

> Gnoppix provides more than just an OS. We maintain a suite of global,
> privacy-hardened services designed to decouple your digital life from centralized
> surveillance.

> Zero Telemetry: No pings to home servers. / Zero Tracking: No IDFA, no cookies, no
> fingerprints. / Pure Local: Your AI interactions stay on your disk.

> Local Execution: Models run on your silicon. No cloud data leakage. /
> Transparency: All AI scripts and integration layers are open-source and auditable.
> / Opt-In Future: Automated features are disabled by default. You own the toggle.

The thesis they state on `/about/`:

> In a world where governments follow your every step and hunt your most private
> data, we stand as a sanctuary.

> We even left the EU due to non-acceptable requests. … We refuse to compromise on
> your right to access raw, unfiltered intelligence.

`/ai/` carries the enterprise version of the same idea, and it is the page our
positioning answers:

> Clone it Own it

> We design, build, and deploy SLLMs (Specialized Large Language Models) in
> partnership with our customers — tailored to their mission-critical environments.
> Our models run entirely on-premise or in private clouds, ensuring **zero data
> egress** and full sovereignty over proprietary knowledge.

> We bridge the gap between generative AI and operational workflows — delivering
> models that understand domain-specific terminology, compliance frameworks, and
> real-time data pipelines.

And the contrast table they use to sell it: *Data Egress* ("Zero bytes leave
perimeter"), *Compliance* ("Air-Gapped / SOC2 / HIPAA"), *Cost Structure* ("Fixed
infrastructure investment" vs "Unpredictable API token pricing").

**Read against us:** the sovereignty half is theirs and already true. The half we
supply and must show is the operational one — *workflows, identity, schema,
compliance knowledge, own/inspect/adapt, provider independence*. That is the gap
the shell has to close, and it closes it by evidence, not by adjectives.

## 2. Voice

Measured, declarative, no exclamation, no emoji. Short declaratives with a colon and
a noun phrase ("Zero Telemetry: No pings to home servers."). Weight carried by
concrete numbers and jurisdiction rather than by enthusiasm (`+200 users`,
`Multi-terabyte`, `90%`, `Panama and the United States`, `since 2002`). Founder voice
is warm and once-only, never a running tone:

> Welcome to Gnoppix! Nice to have you here. Let's build something that lasts and
> let's make it an experience worth living.

> Sovereign AI you can trust to act responsibly.

> Indestructible. Private. Sovereign. Choose your edition.

Registers to copy: the triad ("Clone it Own it"), the colon-definition, the
sector sentence. Registers to avoid: hype superlatives, "revolutionary", emoji,
second-person cheerleading.

## 3. Visual identity

Read from `augen-pro.css`, whose own header states the system: *"Clinical white
canvas, monochrome + Signal Blue, weight-350 whisper type, pill shapes, hairline
borders, zero shadows, 1200px measure."*

### Palette (exact, from `:root`)

| Token | Hex | Use |
|---|---|---|
| off-black | `#0f1012` | body text, dark bands |
| pure-black | `#020201` | max-contrast text |
| off-white | `#f2f2f4` | page canvas |
| pure-white | `#fdfdfd` | cards, nav, chips on white |
| steel-gray | `#5e5e5e` | secondary text |
| ash-gray | `#8f8f8f` | counts, meta |
| **signal blue** | `#0071e3` | the only accent: links, focus, status |
| hairline | `rgba(0,0,0,0.06)` | every border |
| selection | `rgba(0,113,227,0.16)` | text selection |
| blue border (status pill) | `rgba(0,113,227,0.45)` | status chips |

### Type

`Inter` with `PP Neue Montreal` then the system stack; **nothing else**. Weight
`350` by default — their `fonts.css` only ships Inter 300, so 350 resolves to the
300 face — `400` for `strong`/bold, headings also `350`. Tracking `-0.02em`
everywhere (`-0.01em` at 15px in cards); monospace families reset tracking to
normal. Line heights tight: 1.2, 1.3, 1.45, 1.5. Their scale is small and flat —
30px is the largest heading, 18px the body-large, 16px base, 15/14/13 for cards,
11px pills. Nothing below 11px.

### Shape, spacing, elevation

Radii are a closed set: `10px` nav pills and small cards, `26px` buttons and inputs,
`54px` large cards and media, `9999px` tags and links, `8px` icon tiles, `1.8px`
checkboxes/radios. Spacing is 6px rhythm with card padding `clamp(28px,5.5vw,69px)`
and a 1200px measure. **Zero shadows, zero blur, no backdrop-filter, no gradients,
no patterns** — depth is tone plus a `0.5px` hairline at 6–14% black. The one
dark band is the footer, bookending the page in `#0f1012`.

### Icons, motif, logo

Icons are inline SVG, 18px, `stroke-width:1.5`, inside a 34px square tile with an
`8px` radius and a 0.5px hairline — outline only, never filled, never coloured.
The logo is a white **G** in a rounded tile at the opposite corner to their type.
Their markup still ships a blue→indigo gradient tile, but the override kills
gradients, so the shipped look is a flat dark tile; read it as monochrome.

### Focus

`:focus-visible` is `1.5px solid #0071e3`, offset 2px, 2px radius (`2px` outline on
cards). Focus is the accent's main job.

## 4. Information architecture and vocabulary

Flat and noun-led: *Downloads, Wiki, Forum, Services, Hire an Expert, About,
Support*, then a *Member* affordance. Services are a single filterable catalogue
(`All (16)` + four categories) with one-line descriptions, an availability chip per
item, and a separate **R&D Labs** band for "Testing" items. Download is editioned
(*Core Desktop*, *Member $2.50/mo*, *Member $19.99/yr*, *Mail PRO*), each with a
four-bullet promise and an explicit "how to order anonymously" path. Footer splits
into *Product / Resources / Project / Legal* and ends on a status line.
Trust devices: jurisdiction named, `since 2002`, `All systems operational`,
`Status: Tokyo Virginia`, a privacy modal and an AI-ethics modal with three pillars.

Their nouns: *sovereign, sovereignty, privacy-hardened, decouple, air-gapped,
post-quantum, zero telemetry, zero tracking, pure local, zero data egress,
on-premise, private cloud, mission-critical, compliance frameworks, domain-specific,
verifiable, local-first, open-weights, opt-in, own the toggle*.

### Terms we may use

*sovereign, sovereignty, privacy-hardened, decouple, own, inspect, adapt, zero data
egress, on-premise, private cloud, mission-critical, compliance, domain-specific,
verifiable, opt-in, local-first, open-weights, provider-independent.*

### Terms we may not

| Term | Why not, yet |
|---|---|
| *air-gapped* | true of their offline OS, not of a container that has a network |
| *post-quantum* | theirs, and about their crypto; only claim it where we actually do it |
| *zero telemetry* | only if no ping survives; ours currently has bridge telemetry to check |
| *SOC2 / HIPAA* | their certifications; we may say "cites" only if the receipt does |
| *indestructible* | a mindset word; safe as a headline, not as a guarantee |
| *quantum-resistant* | as above — pin to the mechanism if used |
| *unfiltered / uncensored* | theirs about their model bundle; ours depends on the shipped model |

## 5. Styling spec against our own primitives

Their look and ours are the same *family* already — flat colour, heavy outline,
restraint about shadow — but ours is comic pop art and theirs is clinical. The
move is to keep our structure and take their system in the token layer, so the shell
reads as their sibling while our proof surfaces stay ours.

| Token / surface | Today (`comic.css`) | Change to |
|---|---|---|
| `--paper` | `#f7faff` (blue-white) | `#f2f2f4` — their canvas; the desktop bleeds it |
| `--ink` | `#141414` | `#0f1012` — their off-black |
| `--pop-red` (their accent slot) | `#1f5fd6` | `#0071e3` signal blue, **accent only** |
| `--pop-blue` | `#0b1f4d` | `#0f1012`; keep a real second tone at `#5e5e5e` for secondary text |
| `--pop-yellow` | `#ffd60a` | retire to status/selection only — flat blue replaces it as accent |
| `--outline` | `4px solid var(--ink)` | `0.5px solid rgba(0,0,0,0.06)` on chrome; keep a 1.5px ink outline on the one primary action so the comic still reads |
| panel shadow | `6px 6px 0 var(--ink)` | drop to `none` for shell chrome; keep the hard offset **only** on canvas cards that must pop off the desktop |
| `--dot-size` / `.ben-day` | 7px dots | 12px pitch at 1.75px radius, blue at low alpha — a whisper, or remove on chrome and keep it under the canvas only |
| radius | none declared | `10px` chrome · `26px` buttons/inputs · `54px` cards · `9999px` tags · `8px` icon tiles · `2px` focus |
| `--font-body` | Comic Neue | Inter (bundle it; weights 350/400 only) |
| `--font-display` | Bangers | Inter 350, `-0.02em`, sentence case; Bangers survives only inside canvas card titles |
| type scale | display-led | 30 / 18 / 16 / 15 / 14 / 13 / 11; nothing below 11 |
| `:focus-visible` | `3px dashed var(--pop-red)` | `1.5px solid #0071e3`, offset 2px, radius 2px |
| links | ink underline | inherits ink; hover blue `#0071e3`, no underline |
| drawer chrome (`ChatDock`) | yellow tab, 3px ink, offset shadow | `#fdfdfd` window, 0.5px hairline, `26px` top radius, tab as a `9999px` pill in signal blue on white |
| drawer body | panel border + offset shadow | hairline only; the pull tab is the only coloured thing |
| desktop canvas background | paper | `#f2f2f4`, no dots, no gradient — the window content carries the colour |
| status/availability | none | the blue hairline pill, 11px, `rgba(0,113,227,0.45)` border |
| selection | default | `rgba(0,113,227,0.16)` |

Two composition rules from their layout: the 1200px measure caps reading width (our
canvas keeps full bleed, but any text column inside a card takes the cap), and dark
bands bookend rather than punctuate — one at the foot, never mid-page.

## 6. What not to do

- **No gradients, blurs or backdrop-filters** in shell chrome — including on the
  drawer. Their override layer exists to delete them.
- **Do not restyle canvas content with Inter/Bangers indiscriminately**: canvas
  elements come from the sealed catalog and json-render, so the type change lives in
  tokens the components inherit; a component that hardcodes its own font becomes a
  tier-1 drift (see `docs/xfce-render-loop-handoff-20261224.md` §0.2).
- **No shadow stack on nested chrome** — one offset shadow maximum, and only on a
  card that must separate from the desktop.
- **No second accent.** Yellow stays only where it already means something; every
  new accent competes with signal blue.
- **No new radius.** The set is closed at 8/10/26/54/9999; a seventh value is drift.
- **No icon fills or coloured icons** — outline, 1.5px, in a tile.
- **Do not claim their certifications or their cryptography** (§4's second table).
- **Do not let the copy drift to marketing.** If a sentence is not about own,
  inspect, adapt, not surrendering, or provider independence, cut it.
- **Do not adopt a word they never use** for sovereignty — *sanctuary*, *fortress*,
  *bunker* and *battle* are not theirs.
