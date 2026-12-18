---
version: alpha
name: Aurora Glass, charcoal SOC (v4 Phase 2)
description: The v4 Aurora Glass Shell restored at the user request (2026-12-16, the dry solid v5 surface was rejected) with the v5 human touches kept where they do not fight the glass: bundled IBM Plex Sans/Mono instead of a generic AI font, and plain sentence-case copy. One big frosted-glass shell over dark-navy aurora blobs; glass sidebar, icon KPI cards with honest percentages, glowing charts, donut and bars, all from real DB data.
# Source v3: user reference image 2026-12-16 (glass shell, sidebar, KPI
# icon tiles, multi-line chart, donut, bars) + old-dashboard screenshot. All color/size values below are APPROXIMATE, read from that image
# at the user's explicit request for this look; they are not measured from
# the old code (unavailable) and may be corrected by the user.
colors:
  bg-base: "#07090c"
  bg-navy: "#0b0f14"
  glow-teal: "#134e4a"
  glow-slate: "#164e63"
  glass-fill: "rgba(148, 184, 205, 0.045)"
  glass-fill-strong: "rgba(148, 184, 205, 0.075)"
  glass-shell: "rgba(120, 160, 180, 0.04)"
  glass-border: "rgba(180, 220, 230, 0.16)"
  glass-highlight: "rgba(255, 255, 255, 0.07)"
  text: "#f2f7f7"
  text-muted: "#b7c5c9"
  text-faint: "#8fa3a8"
  teal: "#2dd4bf"
  teal-bright: "#5eead4"
  blue: "#67b7dc"
  violet: "#9db8c8"
  green: "#4ade80"
  amber: "#fbbf24"
  red: "#fb7185"
  red-deep: "#f43f5e"
typography:
  display:
    fontFamily: '"IBM Plex Sans", "Segoe UI", system-ui, sans-serif'
    fontSize: 2.35rem
    fontWeight: 800
    lineHeight: 1.12
    letterSpacing: -0.02em
  heading:
    fontFamily: '"IBM Plex Sans", "Segoe UI", system-ui, sans-serif'
    fontSize: 1.22rem
    fontWeight: 750
    lineHeight: 1.25
  body-md:
    fontFamily: '"IBM Plex Sans", "Segoe UI", system-ui, Tahoma, sans-serif'
    fontSize: 0.95rem
    lineHeight: 1.55
  label-caps:
    fontFamily: '"IBM Plex Sans", "Segoe UI", system-ui, sans-serif'
    fontSize: 0.72rem
    fontWeight: 700
    letterSpacing: 0.09em
  data-mono:
    fontFamily: '"IBM Plex Mono", Consolas, ui-monospace, "SF Mono", monospace'
    fontSize: 0.84rem
    lineHeight: 1.5
rounded:
  sm: 10px
  md: 16px
  lg: 20px
  xl: 26px
  pill: 999px
spacing:
  xs: 6px
  sm: 10px
  md: 16px
  lg: 22px
  xl: 30px
motion:
  reveal:
    duration: 620ms
    timingFunction: cubic-bezier(0.22, 1, 0.36, 1)
  state-change:
    duration: 180ms
    timingFunction: ease
components:
  glass-panel:
    backgroundColor: "{colors.glass-fill}"
    rounded: "{rounded.lg}"
    padding: 22px
  button-primary:
    backgroundColor: "{colors.teal}"
    textColor: "#04231f"
    rounded: "{rounded.sm}"
    padding: 10px 18px
  button-ghost:
    backgroundColor: "{colors.glass-fill}"
    textColor: "{colors.text}"
    rounded: "{rounded.sm}"
    padding: 10px 18px
  pill-status:
    rounded: "{rounded.pill}"
    padding: 4px 12px
---

## Overview — the philosophy: Frosted SOC Glass

A security operations center is a dark room full of lit glass. Frosted SOC
Glass treats every surface as a pane suspended over a deep-navy aurora field:
teal light breathing in from the upper right, violet pooling along the floor,
and the data itself glowing through frosted layers. Nothing sits flat on the
background; every panel floats, catches a hairline of light on its top edge,
and casts a soft, deep shadow, so the eye reads depth before it reads words.
This is a meticulously crafted surface — the product of painstaking attention
to blur, border alpha, and shadow falloff, labored over until the glass feels
physical rather than decorative.

Color is signal, never decoration. Teal is the living system: connected,
streaming, healthy. Violet is intelligence: the AI story, the guardrails.
Amber is caution that must be read, red is attack and criticality, green is
confirmation. Each hue appears only where its meaning is true, with master-level
restraint — a pill glows because the state it names is real, derived from
actual context, never invented for effect. The aurora behind the glass shifts
hue slowly across the page so severity colors always sit against a calm,
dark field and stay legible at a glance across a room.

Typography carries the hierarchy the way an instrument panel does. One huge,
tight-tracked display line names the system; small caps labels whisper what a
number means; the number itself is enormous and unmissable. All telemetry —
timestamps, addresses, event types, evidence — is set in monospace, because
machine data should look machine-made, aligned in dense, quiet tables where a
single teal pill can be found in a field of gray. Text is sparse and essential;
the composition, not paragraphs, explains the state of the network.

Motion is a single orchestrated breath, not scattered tricks. On load, panels
rise and settle in a staggered cascade, as if the glass were being laid down
pane by pane — expert craftsmanship in timing, each delay a deliberate beat.
After that, only state changes move: a card lifts a breath on hover, a pill
pulses its dot while connected, focus rings bloom teal. Anyone who prefers
reduced motion gets the same glass, perfectly still.

## Colors

- **bg-base / bg-navy** — the near-black navy field everything floats over.
- **glow-teal / glow-violet** — aurora light sources behind the glass; large,
  blurred radial gradients only, never flat fills.
- **glass-fill / glass-fill-strong** — translucent panel fills; always paired
  with `backdrop-filter: blur(18px) saturate(150%)`.
- **glass-border / glass-highlight** — 1px light border plus an inset top
  highlight; together they sell the physical pane edge.
- **text / text-muted / text-faint** — near-white primary; muted stays
  readable on glass (never below ~4.5:1 against the panel fill).
- **teal / teal-bright** — live, connected, primary action, chart line.
- **blue** — secondary links and gradient partner for primary buttons.
- **violet** — AI/intelligence accents. **green** — confirmed/connected.
  **amber** — caution, LAB_MODE, synthetic-fixture labels.
  **red / red-deep** — critical/high severity, attack state.

## Typography

IBM Plex Sans/Mono are bundled locally as woff2 in static/fonts (SIL OFL 1.1, LICENSE.txt beside them); no CDN, CSP-safe. Segoe UI/system fallbacks only. Display stack
for the hero title and panel headings; body stack for prose and labels;
monospace for all telemetry and table data. KPI numbers use the display stack
at ~2.1rem/800 with tabular figures where available.

## Layout

Centered column, max-width 1280px, 22px gutters. Hero glass panel first,
then amber banner strip, then pill navigation, then content panels with 18px
rhythm. KPI row: 4 glass cards (auto-fit, min 210px). Tables scroll
horizontally inside their panel on narrow screens; cards stack below 720px.

## Elevation & Depth

Three depths only: aurora field (background), glass panel (blur 18px,
shadow `0 24px 60px rgba(0,0,0,.45)`), raised element (KPI hover, primary
button: teal-tinted shadow). Every panel: 1px `{colors.glass-border}`,
inset top highlight `{colors.glass-highlight}`.

## Shapes

Panels `{rounded.lg}`, inner cards/inputs/buttons `{rounded.sm}`–`{rounded.md}`,
pills and nav tabs fully round. No sharp corners anywhere; glass is cut soft.

## Motion & Micro-interaction

Staggered fade-up reveal on load (60ms steps, `{motion.reveal}`), hover lift
on KPI cards, pulsing dot on live/connected pills, teal focus-visible rings.
`prefers-reduced-motion: reduce` disables all of it.

## Voice & Content Strategy

Honest states only: status pills show real context (role, LAB_MODE, counts
actually queried). Empty states say the list is genuinely empty. Synthetic
data is always labelled. Never invent a live value for visual effect.

## Components

Hand-rolled CSS in `siem_dashboard/static/style.css` (no design library in
this repo). Components: hero panel, status pill, banner strip, pill nav,
KPI card, glass panel, glass table, severity pill, filter bar, glass
input/select/textarea, primary/ghost buttons, login card, timeline table,
chart panel (inline SVG from real event buckets).

## Do's and Don'ts

- Do keep every panel translucent with backdrop blur over the aurora field.
- Do derive every status pill and number from real queried data.
- Do keep monospace for telemetry and small-caps labels above big numbers.
- Do respect `prefers-reduced-motion` and visible focus rings.
- Don't use flat opaque panels (tried in v5, rejected by the user), CDN assets, or Inter/Roboto/Poppins.
- Don't use purple-on-white or any light theme; this system is dark glass.
- Don't invent status values (no fake "UNDER ATTACK" without real incidents).
- Don't hard-code colors/radii/spacing outside these tokens.


## Aurora Glass Shell (v3, 2026-12-16)

Philosophy: the whole product is one transparent glass instrument floating
over a dark aurora field. Panels are barely lighter than the background;
depth comes from blur (22px, saturate 160%), thin bright borders, inset
top highlights and colored glow, never from opaque fills. Color is signal
only: teal = live/events, blue = incidents, violet = AI/targets/failed
logins, coral/red = errors/critical, amber = caution/LAB, green = confirmed.

Layout grammar (from the user's reference): left glass sidebar (logo orb,
icon+label nav with gradient active pill, user at bottom), top bar with
search pill + status pills + avatar orb, 4 KPI glass cards (colored icon
tile, huge number, honest labelled percentage, progress bar, sparkline),
glowing smooth multi-line chart (2fr) beside a severity donut with %
legend (1fr), events table (2fr) beside bars + failed-login wave (1fr).

Statistics rule: every percentage/statistic is computed server-side from
the real database and labelled with its exact definition (e.g. "% of open
incidents critical/high", "parse-error rate"). No invented deltas, no
fake series; empty states stay honest. Charts are inline SVG, smooth
Catmull-Rom paths, shared axis, adaptive window always labelled.

Do: keep glass translucent enough that aurora blobs show through; keep
text near-white; respect prefers-reduced-motion; collapse sidebar to a
top bar on mobile. Don't: opaque panels, CDN assets, generic AI fonts (Inter etc.), emoji icons
(inline SVG only), decorative numbers without a definition.

## SOC Overview (v4, 2026-12-16)

Competitor-informed density inside the same Aurora Glass Shell (research in
`docs/COMPETITOR_NOTES.md`: Wazuh, Elastic Security, Splunk ES, Microsoft
Sentinel, Graylog, Datadog Cloud SIEM, CrowdStrike Falcon, Security Onion).
The Live page is now a working SOC overview, sectioned as: control bar
(time window 15m/1h/24h/all that really filters every statistic,
auto-refresh polling `/api/stats` with live/paused indicator, quick-filter
chips) → critical ticker → KPI row → Security posture (overall risk gauge
with documented formula, severity donut, incident-operations funnel +
aging) → velocity + stacked severity trend → Threat picture (MITRE ATT&CK
tactic heatmap of techniques *observed* in incidents, top IPs/users/
targets, entity risk, authentication panel, detector hits) → Data &
pipeline (database activity, events by type, ingest health, weekday×hour
heatmap, events stream, target health).

Rules unchanged and binding: every number from real DB rows in the selected
window, labelled with its definition; synthetic labelled; honest empty
states; no GeoIP/countries, no MITRE "coverage" claim, no MTTR without a
closed-at timestamp, no invented deltas. Dynamic widths/intensities are
SVG attributes or intensity classes (CSP `style-src 'self'`); auto-refresh
is an external JS file. Heatmap/MITRE intensity uses the existing signal
colors (teal→blue→violet→amber→red) as levels 0–4.


## v6 note — glass restored, human type (2026-12-16)

The user rejected the v5 "Quiet SOC" solid surface ("keep the previous
glass shape, it is better") and asked for the v4 glass back. v6 therefore
restores the v4 visual layer exactly — transparent frosted shell and
panels, aurora blobs, glass sidebar, glowing accents, KPI icon tiles,
pill nav, rounded panels, chart glow — and keeps only the v5 changes
that do not fight the glass:

- **Type:** IBM Plex Sans (400–700) + IBM Plex Mono (400–600), bundled
  woff2, tabular numbers, mono for timestamps/IPs/event types/IDs.
- **Copy:** plain human wording, sentence case ("Overview", "Critical,
  still open:", "What happened", "Recent events"), factual microcopy,
  no marketing hero line. Disposition values stay uppercase (stored data).
- **Restraint inside the glass:** axis labels stay on the event-rate
  chart, section headings are sentence case, severity colour stays
  functional. Everything else is glass again.

Research that informed the kept parts: docs/HUMAN_DESIGN_NOTES.md.
Competitor widget research: docs/COMPETITOR_NOTES.md.


## v4 Phase 2 — charcoal Aurora glass, grouped SOC shell (2026-12-18)

User-approved refinement of the restored glass system, implemented in
`style.css` and reflected in the tokens above: dark charcoal/near-black
field (`#07090c`/`#0b0f14`), subtle transparent surfaces, controlled blur
(`blur(14px) saturate(125%)`), thin borders, cyan/teal accents, red for
critical, amber for warning, green for healthy. Excessive glow,
gradients and oversized cards are removed: KPI hover lift and icon-tile
shadows are gone, chart/donut/bar drop-shadows are gone, aurora blobs are
dimmer and more blurred, radii are tighter (8/12/16/20px), and cards use
17px padding. Glass remains glass — translucent panels over the aurora
field — it is simply quieter, so severity colour reads first.

Shell: grouped sidebar navigation (Monitor, Investigate, Detect,
Manage, System) with accessible names on every link, including the
icon-only narrow layout; no per-page hero, banner or footer duplication
(only the no-targets-assigned notice, flash messages, lab-mode pill and
required geo attribution remain). The Overview leads with separate SOC
indicators — critical/active incidents, total events, ingestion rate,
AI anomaly alerts, incident risk, security visibility and detection
health — and an explicit "Insufficient Security Visibility" state when
telemetry is missing, so blindness never reads as safety. English-only
UI and user-facing docs from this phase; historical bilingual stored
records are presented English-only without modifying stored data.

## Restored v3 card design, v4 colors kept (2026-12-18)

Owner request after reviewing before/after screenshots: card shapes and
design like the old v3 version, colors stay the new v4 charcoal palette.
Restored shape language (tokens above updated): radii 10/16/20/26px, card
padding 20px (KPI 18px), KPI hover lift `translateY(-4px)` with corner
glow, gradient icon tiles with colored shadows, glowing donut/bars/chart
lines, gradient primary buttons and active chips with hover lift, deeper
panel shadows, `blur(22px) saturate(160%)` glass, roomier sidebar/main
padding and 21px nav icons. Kept from v4: charcoal/near-black field,
cyan/teal accents, red/amber/green semantics, grouped sidebar navigation
(Monitor, Investigate, Detect, Manage, System), English-only UI, and all
v4 pages/functionality. This supersedes the "quieter glass" shape notes in
the v4 Phase 2 section above; its color and shell decisions still stand.
Follow-up (same day): the stat boxes (SOC priority, analytics, cases,
training, lab) also take the old KPI card shape — `rounded.lg`, 18px
padding, glass surface, deep shadow, corner glow in v4 hues, hover lift,
big display number — instead of the flat small-radius boxes, which read
as a different card shape next to the KPI row.

## Exact v3 design parity (2026-12-18)

Owner request: the design and icons are exactly the old v3 design; only the colors differ (v4 charcoal/cyan-teal palette above). Hero, pill row, banner, footer, sidebar geometry (196px), old nav glyphs, and KPI icon tiles on every stat card are v3. Grouped nav content and English-only text remain; new pages use the same v3 icon family and card shapes. Text is organised (clear headings, grouped fields and panels) without changing the v3 shapes. This is the final v4 design, landed in commits `3e6d4cf` (v3 card design, v4 colours), `e1489c9` (stat cards take the old KPI card shape in v4 colours) and `9d9b2b0` (exact v3 design and icons in v4 colours, organised text), and merged to `main` via PR #1 (merge `6f7717e`). The solid-design experiment in `docs/HUMAN_DESIGN_NOTES.md` is historical and rejected — do not implement it.
