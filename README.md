# Email Phishing Detector — AWS High-Availability Deployment

A Flask-based **Email Phishing Detector** web application deployed on **AWS (`eu-north-1`)** using **Terraform**, paired with a **Gmail Add-on** client, **ElastiCache Redis** (Cache-Aside), and a full **CloudWatch Observability & Monitoring** framework.

This repository fulfills both parts of the Home Assignment:
1. **Assignment 1:** Email Phishing Detector with a web UI and Gmail Add-on for scanning emails and viewing scan history.
2. **Assignment 2:** Highly available, cached, and monitored AWS infrastructure provisioned with Terraform.

---

## Architecture Overview

```text
User (Browser / Gmail Add-on)
             │
             ▼
Application Load Balancer (HTTP :80)
             │
             ├──► EC2 Instance 1 (AZ-a) - Flask + Gunicorn (:5000) + CWAgent
             └──► EC2 Instance 2 (AZ-b) - Flask + Gunicorn (:5000) + CWAgent
                        │                        │                     │
                        ▼                        ▼                     ▼
          ElastiCache (Redis)         Amazon RDS (PostgreSQL)   Amazon CloudWatch Logs
            Cache-Aside Layer            db: phishing_db        /phishing-detector/app
                                                                       │
                                                                       ▼
                                                            Metric Filters & Alarms
                                                                       │
                                                                       ▼
                                                           SNS: phishing-monitoring-alerts
```

### Key Components
* **Compute:** 2x `EC2` instances (Amazon Linux 2023) deployed across different Availability Zones behind an `Application Load Balancer`, running the **CloudWatch Agent (`CWAgent`)** for OS telemetry.
* **Application Server:** Python Flask served via `gunicorn` as a `systemd` service (`phishing-app`).
* **Cache:** **Amazon ElastiCache (Redis)** implementing a Cache-Aside pattern with graceful fallback to PostgreSQL when Redis is unavailable.
* **Database:** Amazon RDS for PostgreSQL (`phishing-detector-db`, database name `phishing_db`), pre-provisioned to save deployment time.
* **Observability:** Amazon CloudWatch Logs (`/phishing-detector/app`), custom Metric Filters (`PhishingDetector/App`), Anomaly Detection bands, focused SNS-backed CloudWatch Alarms (`phishing-monitoring-alerts`), and a unified 4-row dashboard (`phishing_detector_dashboard`).
* **Client Integration:** Google Workspace **Gmail Add-on** (`Code.gs` / `appsscript.json`) for scanning opened emails directly from the Gmail sidebar.
* **Access & IAM:** Dedicated IAM Role and Instance Profile attached to EC2 instances (no hardcoded AWS keys on instances). Administrative shell access is performed via **AWS Systems Manager (SSM) Session Manager** with SSH port `22` closed.

---

## Assignment 1: Email Phishing Detector

### Capabilities
* **Input:** Accepts uploaded text/email content via the web UI or directly from the **Gmail Add-on**.
* **Phishing Indicators Detected:**
  * Suspicious links (uncommon domains, IP-based URLs, etc.).
  * Spoofed sender addresses resembling legitimate domains.
  * Suspicious wording and social engineering patterns.
  * Attachment analysis.
  * Overall **Risk Scoring** and summary verdict.
* **Persistence & Caching:** Stores and retrieves scan history (`list_scans`) from PostgreSQL on Amazon RDS, accelerated with ElastiCache Redis (with automatic fallback to PostgreSQL on cache errors).

### Gmail Add-on (Client Integration)
A Google Workspace Add-on allows scanning opened emails directly from the Gmail sidebar by sending message metadata and content to the Flask backend behind the ALB:
* **`appsscript.json`:** Manifest requesting scopes for reading email content and making external HTTP requests (`UrlFetchApp`).
* **`Code.gs`:**
  * Extracts the opened message's sender, subject, body, and attachments.
  * Sends a `POST` request to the configured `API_URL` (pointing to the active ALB / backend endpoint).
  * Parses the returned JSON payload (risk score and phishing indicators) and renders a structured results card in the Gmail sidebar.
  * Includes error handling to prevent sidebar crashes on network timeouts or backend errors.

### Local Development
```bash
# Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Configure database URL (or local fallback if supported)
export DATABASE_URL="postgresql://<DB_USER>:<DB_PASSWORD>@<DB_HOST>:5432/phishing_db"

# Run the application
python app.py
```

---

## Assignment 2: AWS Infrastructure & Terraform

### Repository Structure
```text
.
├── app.py                     # Flask web application
├── storage.py                 # Database initialization and PostgreSQL queries
├── requirements.txt           # Python dependencies
├── gmail-addon/               # Google Workspace Gmail Add-on (Code.gs, appsscript.json)
├── terraform/
│   ├── provider.tf            # AWS provider configuration (eu-north-1)
│   ├── variables.tf           # Input variables
│   ├── main.tf                # ALB, EC2, Security Groups, IAM Role, CloudWatch Logs
│   ├── outputs.tf             # ALB URL and EC2 instance IDs
│   └── terraform.tfvars.example
└── docs/
    └── screenshots/           # Proof of deployment, monitoring, and HA
```

### Deploying with Terraform

1. **Configure AWS CLI credentials** (ensure your IAM user has the required EC2, ELB, IAM, and CloudWatch Logs permissions):
   ```powershell
   aws configure
   # Region: eu-north-1
   ```
   Verify active identity:
   ```powershell
   aws sts get-caller-identity
   ```

2. **Create `terraform.tfvars`** based on `terraform.tfvars.example` (do **not** commit real secrets to Git):
   ```hcl
   db_name = "phishing_db"
   # ... other variables such as db_host, db_user, db_password
   ```

3. **Initialize, plan, and apply:**
   ```powershell
   cd terraform
   terraform init
   terraform plan
   terraform apply
   ```

4. **Verify deployment:**
   * Copy the `alb_url` from Terraform outputs and open it in your browser (`http://...`).
   * Confirm both EC2 instances pass health checks and are running in separate Availability Zones.
   * Update `API_URL` in the Gmail Add-on (`Code.gs`) if the ALB endpoint changes.

---

## Monitoring & Observability (`eu-north-1`)

### 1. Alerting Strategy (SNS: `phishing-monitoring-alerts`)
To prevent alert fatigue, active SNS notifications are reserved for high-signal availability, error, and fallback conditions:

| Alarm Name | Source / Metric | Condition | Why It Is Active |
| :--- | :--- | :--- | :--- |
| `phishing-unhealthy-hosts` | `ApplicationELB` / `UnHealthyHostCount` | Static (`>= 1`, `Maximum`, `1m`) | Immediate loss of target health or redundancy. |
| `phishing-alb-5xx-anomaly` | `ApplicationELB` / `HTTPCode_ELB_5XX_Count` | `ANOMALY_DETECTION_BAND` (width `2–3`, `Greater than the band`) | Catches unexpected spikes in load-balancer `5XX` errors. |
| `phishing-app-error-lines` | `PhishingDetector/App` / `AppErrorLines` | Metric filter threshold (`Sum`) | Captures application/DB errors (`psycopg2`, `OperationalError`, `ERROR`) in `/phishing-detector/app`. |
| `phishing-redis-fallback` | `PhishingDetector/App` / `RedisFallbackCount` | Metric filter threshold (`Sum`) | Detects silent degradation when requests fall back from Redis to PostgreSQL. |

**Intentionally Non-Alerting (Dashboard Context Only):**
* **`RequestCount` anomaly:** High noise during test/low-traffic windows; kept on the dashboard for context.
* **`CacheMisses` anomaly:** Frequently triggers after restarts, deployments, or TTL changes; reviewed alongside hit/eviction charts instead of paging.
* **Per-instance EC2 `CPUUtilization` anomaly:** Short bursts on small instances are better reviewed alongside `CWAgent` memory/disk trends.
* **`RedisInvalidationFailures`:** Tracked as a metric filter/widget first; promote to an SNS alarm only if write volume and log stability warrant it.

### 2. Application Log Metric Filters (`/phishing-detector/app`)
Namespace: **`PhishingDetector/App`** (requires at least one matching log sample in `eu-north-1` before appearing in the CloudWatch `Browse` metric picker).

* **`RedisFallbackCount`** — Matches Redis-to-PostgreSQL fallback log entries (e.g., `falling back to PostgreSQL`, `Redis unavailable`).
* **`RedisInvalidationFailures`** — Matches cache invalidation failures (e.g., `Failed to invalidate Redis cache`).
* **`AppErrorLines`** — Matches `?psycopg2 ?OperationalError ?ERROR` log lines.
  * *Alarm Description:* `Alerts when application error lines (psycopg2, OperationalError, or ERROR) in /phishing-detector/app exceed the configured threshold, indicating potential database connectivity, query, or runtime issues.`

### 3. CloudWatch Agent (`CWAgent`) Telemetry
* **`mem_used_percent`** — Tracks OS memory pressure (critical for catching silent OOM conditions).
* **`disk_used_percent`** — Tracks disk and log partition exhaustion.

### 4. Unified Dashboard: `phishing_detector_dashboard`
Organized into **4 focused rows** (~10–12 widgets total) so each row answers one operational question without clutter:

* **Row 1 — Health & Edge:**
  * *Alarm status (`Monitoring Alarms`):* The 4 core SNS-backed alarms.
  * *Number (`Unhealthy Hosts`):* `UnHealthyHostCount` (`Maximum`, `1m`).
  * *Line (`Traffic & 5XX`):* `RequestCount` (`Sum`) paired with `HTTPCode_ELB_5XX_Count` (`Sum` + `ANOMALY_DETECTION_BAND`).
  * *Line (`TargetResponseTime`):* Average and `p95` latency for `phishing-app-tg`.
* **Row 2 — Compute:**
  * *Line (`EC2 CPUUtilization`):* Both application instances (`5m`).
  * *Line (`Memory & Disk – CWAgent`):* `mem_used_percent` and `disk_used_percent`.
* **Row 3 — Cache & Database:**
  * *Number / Gauge (`Redis Hit Ratio %`):* Metric math `(CacheHits / (CacheHits + CacheMisses)) * 100`.
  * *Line (`Redis Activity`):* `CacheHits`, `CacheMisses`, and `Evictions`.
  * *Line (`RDS PostgreSQL`):* `DatabaseConnections`, `ReadLatency`, and `WriteLatency` for `phishing-detector-db`.
* **Row 4 — App Signals & Triage:**
  * *Line (`App Metric Filters`):* `RedisFallbackCount`, `AppErrorLines`, and `RedisInvalidationFailures` from `PhishingDetector/App`.
  * *Logs Insights (`Top Errors by Instance`):*
    ```text
    fields @timestamp, @logStream, @message
    | filter @message like /ERROR|OperationalError|psycopg2|falling back to PostgreSQL|Failed to invalidate/
    | stats count(*) as err_count by @logStream
    | sort err_count desc
    ```

---

## Security, Permissions & Reliability Decisions

1. **Closed SSH Port (22):** Direct SSH access is disabled. Troubleshooting and maintenance are done securely via **SSM Session Manager**.
2. **Least-Privilege Network Access to RDS:** The RDS Security Group (`phishing-sg`) allows PostgreSQL inbound traffic (`5432`) strictly from the EC2 Security Group (`sg-0323e99d07f813343`) rather than `0.0.0.0/0`.
3. **IAM Role on EC2:** Instances use an IAM Role and Instance Profile for CloudWatch Logs, CWAgent, and SSM access instead of storing long-lived AWS credentials on disk.
4. **High Availability & Graceful Degradation:** Running two EC2 instances across distinct Availability Zones ensures failover if one instance stops, and Redis cache-aside failures fall back cleanly to PostgreSQL.
5. **Known Limitations & Future Improvements:**
   * **HTTPS (TLS):** Traffic is currently served over HTTP (port `80`) because AWS Certificate Manager (ACM) requires a custom domain name (not an `elb.amazonaws.com` hostname). With a custom domain, an ACM certificate and port `443` listener can be added in minutes.
   * **Secrets Management:** Database credentials are currently injected into `/etc/phishing-app.env` (`chmod 600`, `root:root`) via `user_data`. In a production environment, credentials should be fetched at runtime from **AWS Secrets Manager** or **SSM Parameter Store**.

---

## Troubleshooting Highlights (Lessons Learned)

During deployment and monitoring setup, several real-world issues were diagnosed and resolved:

1. **IAM Deployment Permissions:**
   * *Issue:* `terraform plan` failed with `UnauthorizedOperation` / missing permissions (`AmazonEC2FullAccess` was unavailable in the account).
   * *Resolution:* Created a scoped custom inline IAM policy for Terraform covering only the required `ec2`, `elasticloadbalancing`, `iam`, and `logs` actions.
2. **Broken Python Dependency in `user_data`:**
   * *Issue:* EC2 instances remained `Unhealthy` in the Target Group; `/var/log/cloud-init-output.log` showed `pip3 install` failed on `ERROR: No matching distribution found for click==8.5.1`, halting the bootstrap script.
   * *Resolution:* Updated `requirements.txt` in the repository and replaced the EC2 instances using `terraform apply -replace=...`.
3. **RDS Database Name Mismatch:**
   * *Issue:* `gunicorn` started but returned HTTP `500` on health checks due to `psycopg2.OperationalError` (`database "phishing-db" does not exist`).
   * *Resolution:* Verified the actual database name in RDS was `phishing_db` (underscore instead of hyphen), updated `terraform.tfvars`, and re-provisioned the EC2 instances.
4. **AWS Console SCP Restriction on VPC Lattice:**
   * *Issue:* Viewing Target Groups in the Console triggered an `AccessDeniedException` on `vpc-lattice:ListTargetGroups` due to an organization-level Service Control Policy (SCP).
   * *Resolution:* Validated health, availability, and failover directly via `EC2 -> Instances` and `CloudWatch` (`ApplicationELB` metrics and `/phishing-detector/app` logs).
5. **CloudWatch Console Quirks (`ad1`/`m1` & Missing Namespace):**
   * *Issue:* Reusing the alarm wizard left stale `ad1` / `m1` expression errors, and `PhishingDetector/App` did not appear in the `Browse` metric picker.
   * *Resolution:* Started new alarms in a fresh tab (or directly from **Metrics → Create alarm**), verified region `eu-north-1`, and emitted/tested matching log lines so CloudWatch published initial datapoints for the custom namespace.

---

## Screenshots

* `docs/screenshots/app_home.png` — Web UI served via the ALB URL
* `docs/screenshots/scan_result.png` — Email scan result and risk scoring
* `docs/screenshots/ec2_instances.png` — Two running EC2 instances in separate AZs
* `docs/screenshots/rds_sg.png` — RDS status and inbound Security Group rules
* `docs/screenshots/cloudwatch_logs.png` — `/phishing-detector/app` log streams
* `docs/screenshots/cloudwatch_metrics.png` — ALB, EC2, Redis, RDS & App Metric Filter widgets (`phishing_detector_dashboard`)

---

## Cost Management & Cleanup

To stay well within the **$100 budget**, small/inexpensive instance types were used. When you are done demonstrating or testing the environment, destroy all Terraform-managed resources:

```powershell
cd terraform
terraform destroy
```

If the pre-provisioned RDS instance (`phishing-detector-db`) is no longer needed, delete it manually via **AWS Console → RDS → Databases → Delete**.

> **Security Note:** Never commit AWS credentials, `terraform.tfstate`, or `terraform.tfvars` containing real passwords to Git.