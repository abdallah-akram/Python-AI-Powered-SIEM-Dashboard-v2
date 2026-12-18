# Entity risk scoring (Risk-Based Alerting, RBA-lite)

Many small warning signs for one user, IP or service can mean a slow
attack that no single rule would catch on its own. Phase 5 adds
**Risk-Based Alerting (RBA)**: every detection adds risk points to
its entities, points decay over time, and crossing a threshold
opens one **risk incident** per entity that lists exactly which
signals produced the number. Nothing is ever blocked automatically;
the score informs, the analyst decides.


## How points are awarded

Every incident/hit passes through the single detection choke point
(`detection._upsert_incident`), so all current and future rules
contribute without per-rule plumbing:

- **Enabled-rule incidents** write real points (`shadow=0`).
- **Monitor-mode shadow hits** write shadow points (`shadow=1`).
  They are shown separately (leaderboard + contributors) for tuning
  and **never** count toward the alerting score or open incidents.

Entities per detection: **user** (from `username`), **ip** (from
`source_ip`) and **service** (from the generic `service` field;
empty values skipped). Points:

```
points = round(risk_score × rule_weight × severity_multiplier
               × entity_factor × criticality_multiplier)
```

Defaults (`rules/risk_weights.json`, versioned in the repo):
`default_weight` 0.4; severity multipliers low 0.5 / medium 0.75 /
high 1.0 / critical 1.25; entity factors user 1.0 / ip 1.0 /
service 0.25 (one service aggregates many actors, so it earns a
reduced share); per-rule overrides for the honeytoken rule (0.8 — nearly crosses alone; any second signal tips it),
the login-to-data story (1.25), `ai_anomaly` (0.75) and
`statistical_baseline` (0.5). One high incident (risk ~80) is worth
~32 user/IP points. **Single-story cap:** one detection's points per
entity are capped at **99** after all multipliers (including asset
criticality), and creation + severity-escalation delta for the same
incident/entity cannot exceed 99 either. That cap is what makes the
claim true: at the default threshold of 100 a single story alone
never crosses — accumulation across stories does. (Before the cap,
the login story at critical severity computed 92 x 1.25 x 1.25,
about 144, and crossed alone.) Contributor tables on incident and
entity pages render the weights behind every award (incident risk
input, rule weight, severity multiplier, entity factor, criticality
multiplier, cap note), and the Analytics page renders the current
weights, threshold, half-life and window. A rule weight of `0` disables
that rule's points. The criticality multiplier is a hook for the
future assets feature: it is 1.0 until an assets table exists.

No double-counting one story:

- Incident **creation** awards full points.
- A plain dedup **repeat** awards nothing.
- A **severity escalation** awards only the delta over the
  incident's previous severity/risk state (minimum 1 point).
- A monitor hit awards full shadow points on first hit; repeats
  award a quarter of the base each, capped at twice the base per
  story.
- Risk incidents themselves never award points (no feedback loop).

## Score, decay and thresholds

An entity's score is the **exponentially decayed sum** of its
enforce points over a rolling window: points halve every
`SIEM_RISK_HALF_LIFE_HOURS` (default 12) and age out after
`SIEM_RISK_WINDOW_DAYS` (default 7).

A `risk_threshold` incident opens when either:

- decayed score ≥ `SIEM_RISK_THRESHOLD` (default **100**), or
- one **user/IP** entity shows ≥ `SIEM_RISK_TECHNIQUES_24H`
  (default **3**, `0` disables) distinct MITRE techniques in 24
  hours. Only each detection's primary technique counts, so one
  multi-technique story cannot trigger this by itself; diversity
  means several different detections. Services alert on score only
  (varied techniques across many actors are expected there).

There is **one open risk incident per entity + target**: further
crossings update it (severity never downgrades; `risk_score` keeps
the peak clamped to 100, while the reasons show the current decayed
score). After an analyst closes it (lifecycle **Closed**, any
classification), a later crossing opens a fresh generation.
Creation and severity escalation notify through the Phase 3 outbox
like any incident; messages carry no usernames or IPs. Severity:
critical at ≥ 1.5× threshold, high at ≥ threshold (or ≥
techniques-threshold + 2 techniques), otherwise medium
(technique-diversity trigger only). Existing high-severity direct
incidents are unchanged.

## Seeing why

- **Overview → Top risky entities**: leaderboard per target +
  entity with decayed score, shadow score labelled separately,
  technique count and over-threshold flag. Scoped to the signed-in
  user's assigned targets like every aggregate; no assignment means
  an honest empty state.
- **Risk incident detail → Why this score**: every contributor
  (signal, points, decayed value now, when, MITRE, link to the
  incident that awarded it) plus the shadow signals that were not
  counted.
- API for later entity pages: `risk.entity_risk(conn, scope,
  entity_type, entity_key)` returns score, shadow score, 24h
  techniques and contributor lists inside the caller's scope.

## Configuration

| Variable | Meaning |
|---|---|
| `SIEM_RISK_THRESHOLD` | Decayed-score threshold for a risk incident. Default `100`. |
| `SIEM_RISK_TECHNIQUES_24H` | Distinct MITRE techniques in 24h (user/IP) that open a risk incident. Default `3`; `0` disables. |
| `SIEM_RISK_HALF_LIFE_HOURS` | Points half-life. Default `12`. |
| `SIEM_RISK_WINDOW_DAYS` | Rolling scoring window. Default `7`. |
| `SIEM_RISK_WEIGHTS_PATH` | Weights JSON path. Default `rules/risk_weights.json` in the repo (shipped in the Docker image). |

Invalid values fall back to the defaults. A missing or invalid
weights file logs a warning and uses the documented defaults —
ingest never crashes because of tuning config. Weights are cached
by file mtime/size, so an edit applies on the next detection
without a restart.

## Storage and retention

Points live in the additive `risk_events` table (target, entity
type/key, rule, points, primary MITRE technique, timestamp,
incident link or NULL for shadow, English explanation JSON,
shadow flag, story dedup key). The retention purge deletes expired
points with the incidents they reference. Explanations carry the
signal title and the arithmetic inputs (weights/multipliers) so an
analyst can audit exactly how a number was produced; no secrets are
stored.

## Honest limitations

- Points are only as good as the detections behind them: a
  connector that sends login outcomes only produces login-shaped
  risk. Absence of points is not proof of safety.
- User/IP identity is whatever the connector reports; shared IPs
  (NAT, VPN exits) aggregate many people into one IP entity.
- The score is a triage ranking, not a probability of compromise.
  Tune weights/thresholds against your own shadow data before
  trusting the defaults.
- Risk incidents are not demotable to monitor mode: they aggregate
  already-enforced detections. Tune them via the threshold/weights
  instead.


## The four overview scores (separate, documented)

These are triage indicators, **never probabilities**. Formulas are
shown in the UI with their factors, and implemented in
`siem_dashboard/analytics.py` / the overview stats:

- **Incident Risk** =
  `round(0.6 x highest active incident risk + 0.4 x mean active
  incident risk)`, 0 when nothing is active (New / Acknowledged /
  Investigating). Incident risk only; it says nothing about
  visibility or detection health.
- **Security Visibility** =
  `round(100 x (0.7 x connected targets / targets + 0.3 x recency))`
  where recency is 1.0 if the newest event is at most 2 minutes old,
  0.5 if at most 15 minutes, else 0. No targets or no events ever:
  score 0, state insufficient. Connected services are shown as a
  factor but are not in the score.
- **Detection Health** =
  `round(100 x (enabled rules with telemetry + 0.5 x monitor rules
  with telemetry) / total rules)`. Disabled and blind
  (Insufficient Telemetry) rules earn nothing; a refused AI artifact
  caps the score at 50.
- **Overall Posture** =
  `round(0.5 x (100 - incident risk) + 0.3 x security visibility +
  0.2 x detection health)`, higher is better. When visibility is
  insufficient the posture score is **withheld** and labelled
  **Insufficient Security Visibility** — a number there would look
  like safety and would be invented. Partial visibility keeps a
  score but keeps the Partial Security Visibility label.
