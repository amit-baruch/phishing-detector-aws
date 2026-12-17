# Email Phishing Detector — AWS High-Availability Deployment

A Flask-based **Email Phishing Detector** web application deployed on **AWS (`eu-north-1`)** using **Terraform**, designed for high availability, observability, security, and cost efficiency (within the $100 AWS Free Tier / assignment budget).

This repository fulfills both parts of the **Cloud Monitoring Engineer — Home Assignment**:
1. **Assignment 1:** Email Phishing Detector with a web UI for scanning emails and viewing scan history.
2. **Assignment 2:** Highly available, monitored AWS infrastructure provisioned with Terraform.

---

## Architecture Overview

The system uses a two-tier, multi-AZ architecture:

```text
User (Browser)
      │
      ▼
Application Load Balancer (HTTP :80)
      │
      ├──► EC2 Instance 1 (AZ-a) — Flask + Gunicorn (:5000)
      └──► EC2 Instance 2 (AZ-b) — Flask + Gunicorn (:5000)
                 │                        │
                 ▼                        ▼
      Amazon RDS (PostgreSQL)    Amazon CloudWatch Logs
         db: phishing_db         /phishing-detector/app
```

### Key Components
* **Compute:** 2x `EC2` instances (Amazon Linux 2023) deployed across different Availability Zones behind an `Application Load Balancer`.
* **Application Server:** Python Flask served via `gunicorn` as a `systemd` service (`phishing-app`).
* **Database:** Amazon RDS for PostgreSQL (`phishing-detector-db`, database name `phishing_db`), pre-provisioned to save deployment time.
* **Observability:** Amazon CloudWatch Logs (`/phishing-detector/app`) and CloudWatch Metrics for EC2 and ALB.
* **Access & IAM:** Dedicated IAM Role and Instance Profile attached to EC2 instances (no hardcoded AWS keys on instances). Administrative shell access is performed via **AWS Systems Manager (SSM) Session Manager** with SSH port `22` closed.

---

## Assignment 1: Email Phishing Detector

### Capabilities
* **Input:** Accepts uploaded text/email content via a simple web UI.
* **Phishing Indicators Detected:**
  * Suspicious links (uncommon domains, IP-based URLs, etc.).
  * Spoofed sender addresses resembling legitimate domains.
  * Suspicious wording and social engineering patterns.
  * Attachment analysis.
  * Overall **Risk Scoring** and summary verdict.
* **Persistence:** Stores and retrieves scan history (`list_scans`) from PostgreSQL on Amazon RDS.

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

---

## Monitoring & Observability

The environment is monitored through **Amazon CloudWatch**:

| What to Monitor | Where to Look in AWS Console |
| :--- | :--- |
| **EC2 Instance Health** | `EC2` → `Target Groups` (`phishing-app-tg`) & `CloudWatch` → `Metrics` → `ApplicationELB` → `HealthyHostCount` / `UnHealthyHostCount` |
| **CPU & System Resources** | `CloudWatch` → `Metrics` → `EC2` → `CPUUtilization` (or EC2 `Monitoring` tab) |
| **Load Balancer Traffic** | `CloudWatch` → `Metrics` → `ApplicationELB` → `RequestCount` |
| **Request Success / Errors** | `CloudWatch` → `Metrics` → `ApplicationELB` → `HTTPCode_Target_2XX_Count` / `HTTPCode_Target_5XX_Count` / `HTTPCode_ELB_5XX_Count` |
| **Application Logs** | `CloudWatch` → `Log groups` → `/phishing-detector/app` (separate log streams per EC2 instance) |

---

## Security, Permissions & Reliability Decisions

1. **Closed SSH Port (22):** Direct SSH access is disabled. Troubleshooting and maintenance are done securely via **SSM Session Manager**.
2. **Least-Privilege Network Access to RDS:** The RDS Security Group (`phishing-sg`) allows PostgreSQL inbound traffic (`5432`) strictly from the EC2 Security Group (`sg-0323e99d07f813343`) rather than `0.0.0.0/0`.
3. **IAM Role on EC2:** Instances use an IAM Role and Instance Profile for CloudWatch Logs and SSM access instead of storing long-lived AWS credentials on disk.
4. **High Availability:** Running two EC2 instances across distinct Availability Zones ensures that if one instance stops or fails, the ALB continues routing requests to the healthy instance.
5. **Known Limitations & Future Improvements:**
   * **HTTPS (TLS):** Traffic is currently served over HTTP (port `80`) because AWS Certificate Manager (ACM) requires a custom domain name (not an `elb.amazonaws.com` hostname). With a custom domain, an ACM certificate and port `443` listener can be added in minutes.
   * **Secrets Management:** Database credentials are currently injected into `/etc/phishing-app.env` (`chmod 600`, `root:root`) via `user_data`. In a production environment, credentials should be fetched at runtime from **AWS Secrets Manager** or **SSM Parameter Store**.
   * **Caching (Bonus):** Adding **Amazon ElastiCache (Redis)** could further reduce load on RDS for repeated scans and history lookups.

---

## Troubleshooting Highlights (Lessons Learned)

During deployment, several real-world issues were diagnosed and resolved:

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

---

## Screenshots

* `docs/screenshots/app_home.png` — Web UI served via the ALB URL
* `docs/screenshots/scan_result.png` — Email scan result and risk scoring
* `docs/screenshots/ec2_instances.png` — Two running EC2 instances in separate AZs
* `docs/screenshots/rds_sg.png` — RDS status and inbound Security Group rules
* `docs/screenshots/cloudwatch_logs.png` — `/phishing-detector/app` log streams
* `docs/screenshots/cloudwatch_metrics.png` — ALB & EC2 metrics (`HealthyHostCount`, `CPUUtilization`, `RequestCount`)

---

## Cost Management & Cleanup

To stay well within the **$100 budget**, small/inexpensive instance types were used. When you are done demonstrating or testing the environment, destroy all Terraform-managed resources:

```powershell
cd terraform
terraform destroy
```

If the pre-provisioned RDS instance (`phishing-detector-db`) is no longer needed, delete it manually via **AWS Console → RDS → Databases → Delete**.

> **Security Note:** Never commit AWS credentials, `terraform.tfstate`, or `terraform.tfvars` containing real passwords to Git.