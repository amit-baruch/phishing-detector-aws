# Phishing Detector — AWS Observability & Monitoring (`eu-north-1`)

A unified monitoring and observability framework for the **phishing-detector** architecture running in AWS **Stockholm (`eu-north-1`)**. The design balances signal coverage across the edge, compute, cache, database, and application logs while avoiding alert fatigue.

---

## Architecture Overview

* **Edge & Routing:** Application Load Balancer (ALB) forwarding to target group `phishing-app-tg`.
* **Compute:** 2x EC2 application instances (behind Gunicorn) with CloudWatch Agent (`CWAgent`) collecting OS telemetry.
* **Cache:** ElastiCache Redis (Cache-Aside pattern).
* **Database:** RDS PostgreSQL (`phishing-detector-db`).
* **Logs:** CloudWatch Logs group `/phishing-detector/app`.
* **Alerting:** Centralized SNS Topic `phishing-monitoring-alerts`.
* **Dashboard:** CloudWatch Dashboard `phishing_detector_dashboard`.

---

## Alerting Strategy (SNS: `phishing-monitoring-alerts`)

To prevent alert fatigue, active SNS notifications are reserved for high-signal availability, error, and fallback conditions rather than every transient traffic or cache fluctuation.

| Alarm Name | Source / Metric | Condition | Why It Is Active |
| :--- | :--- | :--- | :--- |
| `phishing-unhealthy-hosts` | `ApplicationELB` / `UnHealthyHostCount` | Static (`>= 1`, `Maximum`, `1m`) | Immediate loss of target health or redundancy. |
| `phishing-alb-5xx-anomaly` | `ApplicationELB` / `HTTPCode_ELB_5XX_Count` | `ANOMALY_DETECTION_BAND` (width `2–3`, `Greater than the band`) | Catches unexpected spikes in load-balancer `5XX` errors. |
| `phishing-app-error-lines` | `PhishingDetector/App` / `AppErrorLines` | Metric filter threshold (`Sum`) | Captures application/DB errors (`psycopg2`, `OperationalError`, `ERROR`) in `/phishing-detector/app`. |
| `phishing-redis-fallback` | `PhishingDetector/App` / `RedisFallbackCount` | Metric filter threshold (`Sum`) | Detects silent degradation when requests fall back from Redis to PostgreSQL. |

### Intentionally Non-Alerting (Dashboard Context Only)
* **`RequestCount` anomaly:** High noise in test/low-traffic windows; kept on the dashboard for context.
* **`CacheMisses` anomaly:** Frequently triggers after restarts, deployments, or TTL changes; paired with hit/eviction charts instead of paging.
* **Per-instance EC2 `CPUUtilization` anomaly:** Short bursts on small instances are better reviewed alongside `CWAgent` memory/disk trends.
* **`RedisInvalidationFailures`:** Tracked as a metric filter/widget first; promote to an SNS alarm only if write volume and log stability warrant it.

---

## Application Log Metric Filters (`/phishing-detector/app`)

Namespace: **`PhishingDetector/App`** (must be created in `eu-north-1` and receive at least one matching log sample before appearing in the `Browse` metric picker).

* **`RedisFallbackCount`** — Matches Redis-to-PostgreSQL fallback log entries (e.g., `falling back to PostgreSQL`, `Redis unavailable`).
* **`RedisInvalidationFailures`** — Matches cache invalidation failures (e.g., `Failed to invalidate Redis cache`).
* **`AppErrorLines`** — Matches `?psycopg2 ?OperationalError ?ERROR` log lines.
  * *Alarm Description:* `Alerts when application error lines (psycopg2, OperationalError, or ERROR) in /phishing-detector/app exceed the configured threshold, indicating potential database connectivity, query, or runtime issues.`

---

## CloudWatch Agent (`CWAgent`) Telemetry

* **`mem_used_percent`** — Tracks OS memory pressure (critical for catching silent OOM conditions).
* **`disk_used_percent`** — Tracks disk/log partition exhaustion.

---

## Dashboard Design: `phishing_detector_dashboard`

Organized into **4 focused rows** (~10–12 widgets total) so each row answers one operational question without clutter:

### Row 1: Health & Edge
* **Alarm status (`Monitoring Alarms`):** The 4 core SNS-backed alarms above.
* **Number (`Unhealthy Hosts`):** `UnHealthyHostCount` (`Maximum`, `1m`).
* **Line (`Traffic & 5XX`):** `RequestCount` (`Sum`) paired with `HTTPCode_ELB_5XX_Count` (`Sum` + `ANOMALY_DETECTION_BAND`).
* **Line (`TargetResponseTime`):** Average and `p95` latency for `phishing-app-tg`.

### Row 2: Compute
* **Line (`EC2 CPUUtilization`):** Both application instances (`5m`).
* **Line (`Memory & Disk – CWAgent`):** `mem_used_percent` and `disk_used_percent` (split if scale differences obscure readability).

### Row 3: Cache & Database
* **Number / Gauge (`Redis Hit Ratio %`):** Metric math expression `(CacheHits / (CacheHits + CacheMisses)) * 100`.
* **Line (`Redis Activity`):** `CacheHits`, `CacheMisses`, and `Evictions`.
* **Line (`RDS PostgreSQL`):** `DatabaseConnections`, `ReadLatency`, and `WriteLatency` for `phishing-detector-db`.

### Row 4: App Signals & Triage
* **Line (`App Metric Filters`):** `RedisFallbackCount`, `AppErrorLines`, and `RedisInvalidationFailures` from `PhishingDetector/App`.
* **Logs Insights (`Top Errors by Instance`):**
  ```text
  fields @timestamp, @logStream, @message
  | filter @message like /ERROR|OperationalError|psycopg2|falling back to PostgreSQL|Failed to invalidate/
  | stats count(*) as err_count by @logStream
  | sort err_count desc
  ```

---

## Console Troubleshooting Notes

* **Stale `ad1` / `m1` error in `Select metric`:** If creating a new alarm carries over `Error in expression ad1 [ID 'm1' not found]`, close the tab/modal, open a fresh **Create alarm** flow (or create directly from **Metrics → Create alarm**), and avoid browser Back navigation.
* **Missing `PhishingDetector/App` namespace:** Confirm the region is **Stockholm (`eu-north-1`)**, verify the metric filter exists on `/phishing-detector/app`, and generate/test a matching log line so initial datapoints are published.
* **Time alignment:** Keep the dashboard range (`1h` or `3h`) and timezone (`UTC` vs. local) consistent with log screenshots during verification.