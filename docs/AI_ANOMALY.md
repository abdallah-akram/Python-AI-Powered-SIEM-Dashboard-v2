# AI anomaly detection — Isolation Forest

## What is it?

An **Isolation Forest** model (scikit-learn) learns what normal
activity looks like from stored logs, then flags events whose
combination looks unusual compared with that baseline. **Nothing is
blocked automatically, ever.** The analyst decides.

Detection kinds are labelled as such everywhere (overview, incident
detail, analytics):

- **Deterministic rule** — a written rule matched.
- **Statistical baseline (not ML)** — frequency/rarity scoring over
  user, source IP, event type and hour. No trained model.
- **ML model (Isolation Forest)** — this document.
- **Risk aggregation** — entity risk crossed its threshold
  (docs/RISK_SCORING.md).

## Production training

Production training happens on the **AI Anomaly Detection** page
(Admin, CSRF, step-up consistent with other sensitive actions, with a
baseline-poisoning confirmation). Guardrails:

- Default gates: at least **2,000 live events** spanning at least
  **7 days** (`SIEM_TRAIN_MIN_EVENTS`, `SIEM_TRAIN_MIN_SPAN_DAYS`).
- **Absolute floor:** gates can never be lowered below **100 events /
  1 day**, by environment, config or caller. Below-default gates show
  a loud warning on the training page, in the startup log, and in the
  training audit entry (`LOWERED`). 100 events is the smallest
  baseline where a 98th-percentile threshold is not pure noise; 1 day
  covers one daily cycle.
- Synthetic events are never used. Events tied to active or confirmed
  incidents are excluded, and the excluded count is recorded.
- Dataset validation is recorded in the artifact and the training
  run: event count, span, window, distinct users/IPs/event types,
  missing-field counts, unparseable timestamps (training refuses if
  any), synthetic and incident-tied counts.
- Each run gets a **unique version**
  (`ai-isolation-forest-1+<UTC timestamp>.<suffix>`; the part before
  `+` is the artifact format version). Legacy artifacts whose version
  equals the format string still load, so an existing production
  model keeps working across the upgrade.

## Lab isolation and promotion

Lab training and evaluation use **isolated lab artifacts only**
(separate files, `origin: lab`; default `<production-dir>/lab/…`,
overridable with `SIEM_LAB_AI_MODEL_PATH` / `SIEM_LAB_MODEL_PATH`).
Lab training can **never** overwrite the production artifact — this
is covered by a regression test that hashes the production file
before and after lab retraining. Lab training still uses all stored
events (including synthetic and incident-tied) with a lower minimum,
which is exactly why it must stay isolated.

Moving a lab model to production is an explicit **validated
promotion** (Admin, CSRF, step-up, confirmation, audited — refusals
are audited too). Promotion refuses unless the artifact's recorded
validation proves: origin `lab`, zero synthetic events, zero
incident-tied events, event count and span at or above the effective
(floored) production gates, matching features, and contamination in
bounds. A typical lab model trained on synthetic data is therefore
refused by design; production training is the normal path. Promotion
stamps `promoted_from/by/at` and the lab artifact hash into the
production artifact, leaves the lab artifact in place, and does
**not** change the rule's Monitor/Enabled state.

## Rule state: Monitor first

On a fresh deployment the `ai_anomaly` rule defaults to **Monitor**
(shadow hits, no incidents), like the statistical rule. An Admin
sets it Enabled after the monitor period; production training
and lab promotion never change its state automatically. Existing
deployments that already had a production AI artifact, training run
or AI incident at first Phase 4 startup are grandfathered to
Enabled once (audited);
an Admin-set Monitor is never overridden, and a model trained after
that first startup cannot bypass Monitor on a later restart.

## Contamination and threshold basis

- **Contamination** is the Isolation Forest training parameter
  (expected outlier share while fitting). Default `0.02`,
  configurable via `SIEM_AI_CONTAMINATION`, bounded to
  `0.001–0.25`; out-of-bounds values fall back to `0.02`. The
  effective value is stored in the artifact and shown in the UI.
- **Flagging threshold** is separate: the **98th percentile** of the
  baseline period's own anomaly scores. An event scoring above it is
  flagged; its risk score derives from distance above the threshold.
  Both numbers and their basis are shown on the training page and
  the overview AI panel, together with the artifact SHA-256.

## Features

Hour, night, weekday; user, source-IP, event-type, service and
outcome frequency in the baseline; whether the user, IP or event
type is brand new; login failure; privilege and export actions;
database events; web-attack patterns; HTTP status; bytes out,
duration and row counts. **There is no label column:** the model is
unsupervised, and fields such as `synthetic`, incident severity or
evidence text are explicitly excluded so the answer cannot leak.

## Explanations (heuristic)

Flagged events carry a structured explanation: entity (username,
source IP, service, event type), score, threshold, deviation above
threshold, baseline (training events, window, model version) and
contributing features with baseline comparisons. These are
**heuristic, post-hoc** reasons computed outside the model — they are
labelled heuristic in the UI and are not model-internal feature
attributions. The statistical detector's explanations are labelled
the same way and state that it is not a machine-learning model.

## Drift and staleness

The training page and overview show model age, training period, and
a staleness warning after `SIEM_MODEL_STALE_DAYS` (default 30). The
drift indicator is the total variation distance (0–1) between the
training event-type mix stored in the artifact and the last 7 days
of live, non-synthetic, in-scope events, labelled low / moderate /
high shift. It is an **event-mix shift indicator, not a
model-quality score**, and it is shown as unavailable when the
artifact predates baseline shares or fewer than 100 recent live
events exist. No drift number is invented.

## Artifact integrity — honest limit

The artifact is one JSON file with metadata and the model itself,
**HMAC-SHA256 signed** with a key derived from `SIEM_SECRET_KEY`
(else `SIEM_ENCRYPTION_KEY`) and verified **before** loading; a
tampered file is refused, and an unsigned legacy (hash-only)
artifact is refused when a signing key is configured — scoring
fails open to the other detectors and the refusal is audited.
Retrain or re-promote after rotating the signing secret. With no
key configured, legacy hash-only behaviour applies with a logged
warning; the plain SHA-256 alone is only a corruption check, not
authenticity. The artifact still contains a pickle, so treat write
access to the data directory as code execution regardless. Never
load a model file from a source that is not yours. Pickle removal
is deferred to a later phase decision.

## Honest limits

- "Unusual" does not mean "confirmed attack"; "normal" does not mean
  "safe".
- There is **no holdout and no live precision/recall/F1**: without
  ground truth for missed detections those numbers would be
  fabricated, so the analytics page marks them unavailable.
- Duplicate alerting is possible: one event can contribute to a
  rule, statistical, ML and risk incident. Deduplication across
  detection kinds is deferred; each incident states its kind.
- Synthetic fixture numbers are labelled synthetic, never presented
  as live performance.
