# Competitor SOC dashboard notes (v4 research, 2026-12-16)

> **Historical document — superseded by v4.** Kept as an audit
> trail; counts, page lists and behaviour described here are as of
> the version named in the title, not current. For current state
> see `README.md`, `docs/PLAN_V4.md` and `docs/DECISIONS.md`.

Research for making the Live page feel like a real SOC product. Sources are
vendor documentation where available; patterns were adopted only where this
dashboard has real data to feed them.

## What competitors show

- **Wazuh** — Security Events overview with alert-level evolution over time,
  top MITRE ATT&CK techniques, top agents, alert groups, authentication
  success vs failure, agent status (active/disconnected/pending), and a
  MITRE module with total events/alerts and top-10 TTPs.
  Sources: https://documentation.wazuh.com/4.4/user-manual/ruleset/mitre.html ·
  https://documentation.wazuh.com/5.0-beta1/user-manual/wazuh-dashboard/navigating-the-wazuh-dashboard.html
- **Elastic Security** — Overview / Detection & Response dashboards, alerts
  summarized by severity, rule and host with risk score and assignee, and a
  MITRE ATT&CK coverage page mapping installed rules to tactics/techniques.
  Sources: https://www.elastic.co/guide/en/serverless/main/security-ui.html ·
  https://www.elastic.co/guide/en/security/8.17/rules-coverage.html
- **Splunk Enterprise Security** — Security Posture over the last 24 hours:
  findings by domain and urgency, findings over time, top findings by rule
  with sparklines, top sources, risk analysis scoring users/systems, and an
  Incident Review triage queue.
  Sources: https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/analytics/security-posture-dashboard ·
  https://help.splunk.com/en/splunk-enterprise-security-7/user-guide/7.3/dashboard-overview/introduction-to-the-dashboards-available-in-splunk-enterprise-security
- **Microsoft Sentinel** — Overview widgets: new/active/closed incidents in
  24h, incidents by severity, closing classification, incident status by
  creation time in 4-hour intervals, mean time to acknowledge/close, data
  ingestion, analytics-rule status, MITRE view.
  Source: https://learn.microsoft.com/en-us/azure/sentinel/get-visibility
- **Graylog** — Search with relative/absolute time ranges, saved searches,
  aggregation widgets (counts/averages over field values), message tables,
  streams routing messages by category, event definitions for alerts,
  dashboards that can auto-refresh.
  Sources: https://go2docs.graylog.org/current/interacting_with_your_log_data/widgets.html ·
  https://go2docs.graylog.org/6-0/what_is_graylog/what_is_graylog.htm
- **Datadog Cloud SIEM** — Signals Explorer grouped/filtered by severity,
  detection rule and MITRE ATT&CK tactic/technique, triage states
  (open/under review), MITRE ATT&CK map of rule coverage.
  Sources: https://docs.datadoghq.com/security/cloud_siem/triage_and_investigate/investigate_security_signals/ ·
  https://docs.datadoghq.com/security/detection_rules
- **CrowdStrike Falcon** — Activity dashboard with severity distribution,
  detection trends, top detections and host activity; detections filtered
  by severity/tactic/technique/time/status, each mapped to MITRE with a
  0–100 severity score.
  Sources: https://developer.crowdstrike.com/accomplish/investigate-threats ·
  https://certprepnow.com/crowdstrike-ccfr/study-guide
- **Security Onion** — SOC console: Alerts queue, Dashboards overview of
  NIDS alerts + Zeek/Suricata metadata, Hunt pivoting by source/destination
  IP, Cases, Detections rule tuning, Grid node health.
  Source: https://docs.securityonion.net/en/2.4/introduction.html

## Adopted in v4 (all fed by real DB rows)

Time-window selector (15m/1h/24h/all) filtering every statistic;
auto-refresh polling with live/paused indicator; overall risk gauge with a
documented formula; severity trend (stacked area); MITRE ATT&CK tactic
heatmap from incident technique IDs; top source IPs / users / targets with
% bars; entity-risk list (Splunk-style user/IP risk); authentication
success-vs-failure panel with success-after-failures; incident operations
(disposition funnel, aging, mean risk, oldest open); detector/rule hits;
database-activity panel; weekday×hour activity heatmap; ingest health
(events/min, dropped, parse errors, last-event age, per-target state);
recent critical-incident ticker; quick-filter chips into Incidents.

## Deliberately NOT faked

- **Geo map / top countries** — no GeoIP data in the schema; source IPs are
  shown as IPs only, never invented countries.
- **MITRE coverage** — competitors map *installed rules*; we only have
  techniques on incidents that actually fired, so the heatmap is labelled
  "observed in incidents", not detection coverage.
- **MTTR / mean time to close** — no closed-at timestamp exists; aging and
  oldest-open are shown instead of an invented resolution time.
- **Vulnerability/CVE, endpoint, network-flow panels** — no such telemetry
  is ingested yet (Part B); no placeholder numbers.
- **Threat-intel / adversary attribution** — no intel feed; not simulated.
