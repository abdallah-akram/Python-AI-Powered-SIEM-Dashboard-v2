# Human design notes (v5)

> **Historical document — superseded by v4.** This describes the
> solid-design experiment, which the owner rejected; the final UI
> keeps the glass design: exact v3 design, icons and cards in v4
> charcoal/cyan colours with organised text. See `DESIGN.md`
> (final sections) and `docs/DECISIONS.md` #52. Do not implement
> the solid panels described below.

Why v5 changed the surface but kept the layout: the v3/v4 dashboard worked,
but it read as machine-made. Aurora blobs, glow on every chart, gradient
buttons, coloured icon tiles, all-caps micro-labels, huge radii and a
marketing hero line are the usual tells. The user asked for the same panels
with a human hand: calmer, plainer, a font people actually ship.

## What human-built products do

- **IBM Carbon** uses "productive" type for product UI: fixed sizes, tight
  line heights, hierarchy from size and weight, sentence case, and IBM Plex,
  a humanist family drawn for enterprise software rather than a default
  geometric sans. Colour is a semantic token, used rarely.
  Sources: https://www.carbondesignsystem.com/building-blocks/foundations/typography/style-strategies
  and https://plaktoz.github.io/kb/research/ibm-carbon-design-system/lessons/0003-typography-spacing.html
- **Grafana dashboards** that people keep using: thin lines, little or no
  fill, zero-based axes with units, at most a few series per panel, plain
  legends, and semantic colour (red is bad, amber is warning, green is
  good, grey is neutral) instead of a rainbow palette.
  Source: https://wikitech.wikimedia.org/wiki/Performance/Guides/Grafana_dashboards
- **GOV.UK** interface writing: short direct copy, one idea per sentence,
  sentence case everywhere including headings and labels, headings that
  describe what follows, and the same words the user uses.
  Source: https://www.gov.uk/service-manual/design/writing-for-user-interfaces
- **Plausible and Fathom** are the restraint reference: a stat row, one
  chart, ranked lists, very few controls. The lesson taken here is not to
  delete panels (the SOC overview needs its density) but to stop decorating
  them. Calm surfaces, ranked lists with plain bars, numbers you can read
  in seconds.
  Source: https://www.saasfactor.co/blogs/best-client-dashboard-design-saas-analytics

## Applied here

- IBM Plex Sans (400/500/600/700) and IBM Plex Mono (400/500/600) bundled
  in `siem_dashboard/static/fonts/` as woff2, SIL Open Font License 1.1
  (`fonts/LICENSE.txt`, Copyright IBM Corp, Reserved Font Name "Plex").
  No CDN, so the CSP and offline use still hold. Mono is only for
  timestamps, IPs, event types and IDs; everything else is Plex Sans with
  tabular numbers.
- Solid ink-navy panels, 1px borders, 6 to 10px radii, one steel-blue
  accent. Severity colours are desaturated and only appear where severity
  is the meaning. No aurora, no glow filter, no gradients, no coloured
  icon tiles, no pulsing dots, no hover lift. A hint of the old shape
  stays: same shell, sidebar, panel order and widgets.
- Sentence-case labels and headings. The hero is now just "Overview" with
  one factual line. Empty states say what is empty and stop. The footer
  reads like a note from the person who built it.
- Charts: 1.6px lines, flat 10% area fill, hairline gridlines, axis labels
  (peak and 0, with the unit), plain legends with square swatches.
- Motion is a 250ms fade on load and nothing else. Reduced-motion still
  turns it off.

## Not changed

Layout, panels, widgets, data, routes, forms, CSRF, roles, LAB_MODE,
statistics definitions, search and auto-refresh are exactly as v4. Every
number still comes from the database and synthetic data is still labelled.
