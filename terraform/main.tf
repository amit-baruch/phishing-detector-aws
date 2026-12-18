# ----------------------------------------------------------
# ---------------------- Data Sources ----------------------

# the configuration queries AWS dynamically during deployment

#Locate the default VPC and its available subnets
data "aws_vpc" "default" {
  default = true
}
data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
}

# Automatically resolves the latest Amazon Linux 2023
data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023*-x86_64"]
  }
}

# -----------------------------------------------------------
# --------------------- Security Groups ---------------------

# Traffic is restricted in layers so external exposure is kept to what is strictly necessary

# Allows inbound HTTP (port 80) from 0.0.0.0/0 to the Application Load Balancer, with unrestricted outbound traffic
resource "aws_security_group" "alb_sg" {
  name        = "phishing-alb-sg"
  description = "Allow HTTP inbound from internet to ALB"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "HTTP from internet"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Allows inbound traffic on port 5000 (where Gunicorn/Flask listens) only from phishing-alb-sg,
# preventing direct public access to the EC2 instances and ensuring traffic flows through the ALB
resource "aws_security_group" "ec2_sg" {
  name        = "phishing-ec2-sg"
  description = "Allow app traffic ONLY from ALB"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description     = "Flask/Gunicorn from ALB only"
    from_port       = 5000
    to_port         = 5000
    protocol        = "tcp"
    security_groups = [aws_security_group.alb_sg.id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Adds an inbound rule to the RDS security group on port 5432 (PostgreSQL), allowing access only from phishing-ec2-sg
resource "aws_security_group_rule" "rds_from_ec2" {
  type                     = "ingress"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = var.rds_security_group_id
  source_security_group_id = aws_security_group.ec2_sg.id
  description              = "Allow PostgreSQL from EC2 instances only"
}

# ----------------------------------------------------------
# ------------ Redis and elasticache -----------------------

resource "aws_security_group" "redis_sg" {
  name        = "phishing-redis-sg"
  description = "Allow Redis traffic from EC2 instances only"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description     = "Redis from EC2 SG"
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    security_groups = [aws_security_group.ec2_sg.id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_elasticache_subnet_group" "redis_subnets" {
  name       = "phishing-redis-subnets"
  subnet_ids = data.aws_subnets.default.ids
}

resource "aws_elasticache_cluster" "phishing_cache" {
  cluster_id         = "phishing-detector-cache"
  engine             = "redis"
  node_type          = "cache.t3.micro"
  num_cache_nodes    = 1
  port               = 6379
  subnet_group_name  = aws_elasticache_subnet_group.redis_subnets.name
  security_group_ids = [aws_security_group.redis_sg.id]
}

# ----------------------------------------------------------

# ---------------------------------------------------------
# -------------- IAM Role and Instance Profile ------------

# Instead of storing static AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY values on the instances, Terraform creates a dedicated EC2 role

# Grants ec2.amazonaws.com permission to assume the role
resource "aws_iam_role" "ec2_role" {
  name = "phishing-ec2-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = {
        Service = "ec2.amazonaws.com"
      }
    }]
  })
}

# Allows the CloudWatch Agent to ship logs and metrics (CWAgent) to CloudWatch
resource "aws_iam_role_policy_attachment" "cloudwatch_agent" {
  role       = aws_iam_role.ec2_role.name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy"
}

# enables access via AWS SSM Session Manager without opening SSH
resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.ec2_role.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# Wraps the IAM role in an instance profile attached to aws_instance.app
resource "aws_iam_instance_profile" "ec2_profile" {
  name = "phishing-ec2-profile"
  role = aws_iam_role.ec2_role.name
}

# ----------------------------------------------------------
# ------------------ CloudWatch Log Group ------------------

# Creates the /phishing-detector/app log group with a 7-day retention period

resource "aws_cloudwatch_log_group" "app_logs" {
  name              = "/phishing-detector/app"
  retention_in_days = 7
}

# -----------------------------------------------------------
# --------------- EC2 Instances and user_data ---------------

# Constructs the PostgreSQL connection string
locals {
  database_url = "postgresql://${var.db_user}:${var.db_password}@${var.db_host}:5432/${var.db_name}"
}

# Provisions two t3.micro instances distributed across subnets
resource "aws_instance" "app" {
  count                       = 2
  ami                         = data.aws_ami.al2023.id
  instance_type               = "t3.micro"
  subnet_id                   = data.aws_subnets.default.ids[count.index % length(data.aws_subnets.default.ids)]
  vpc_security_group_ids      = [aws_security_group.ec2_sg.id]
  iam_instance_profile        = aws_iam_instance_profile.ec2_profile.name
  associate_public_ip_address = true

  user_data = <<-EOF
              #!/bin/bash
              set -e

              dnf update -y
              dnf install -y git python3-pip amazon-cloudwatch-agent

              mkdir -p /opt/phishing-app
              git clone ${var.repo_url} /opt/phishing-app
              cd /opt/phishing-app

              pip3 install -r requirements.txt

              cat <<ENV > /etc/phishing-app.env
              DATABASE_URL=${local.database_url}
              REDIS_HOST=${aws_elasticache_cluster.phishing_cache.cache_nodes[0].address}
              REDIS_PORT=6379
              ENV
              chmod 600 /etc/phishing-app.env

              cat <<SERVICE > /etc/systemd/system/phishing-app.service
              [Unit]
              Description=Phishing Detector Flask App
              After=network.target

              [Service]
              User=root
              WorkingDirectory=/opt/phishing-app
              EnvironmentFile=/etc/phishing-app.env
              ExecStart=/usr/local/bin/gunicorn --bind 0.0.0.0:5000 --workers 2 --access-logfile /var/log/phishing-app.log --error-logfile /var/log/phishing-app.log app:app
              Restart=always
              RestartSec=3

              [Install]
              WantedBy=multi-user.target
              SERVICE

              systemctl daemon-reload
              systemctl enable phishing-app
              systemctl start phishing-app

              cat <<CW > /opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json
              {
                "agent": {
                  "metrics_collection_interval": 60,
                  "run_as_user": "root"
                },
                "metrics": {
                  "namespace": "CWAgent",
                  "append_dimensions": {
                    "InstanceId": "$${aws:InstanceId}"
                  },
                  "metrics_collected": {
                    "mem": {
                      "measurement": [
                        "mem_used_percent"
                      ],
                      "metrics_collection_interval": 60
                    },
                    "disk": {
                      "measurement": [
                        "used_percent"
                      ],
                      "metrics_collection_interval": 60,
                      "resources": [
                        "/"
                      ],
                      "ignore_file_system_types": [
                        "sysfs", "devtmpfs", "tmpfs", "cgroup2", "proc"
                      ]
                    }
                  }
                },
                "logs": {
                  "logs_collected": {
                    "files": {
                      "collect_list": [
                        {
                          "file_path": "/var/log/phishing-app.log",
                          "log_group_name": "${aws_cloudwatch_log_group.app_logs.name}",
                          "log_stream_name": "{instance_id}"
                        }
                      ]
                    }
                  }
                }
              }
              CW

              /opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl -a fetch-config -m ec2 -s -c file:/opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json
              EOF

  tags = {
    Name = "phishing-app-ec2-${count.index + 1}"
  }
}

# ----------------------------------------------------------
# ------------- ALB, Target Group and Listener -------------


resource "aws_lb" "app_alb" {
  name               = "phishing-app-alb"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb_sg.id]
  subnets            = slice(data.aws_subnets.default.ids, 0, min(2, length(data.aws_subnets.default.ids)))
}

resource "aws_lb_target_group" "app_tg" {
  name     = "phishing-app-tg"
  port     = 5000
  protocol = "HTTP"
  vpc_id   = data.aws_vpc.default.id

  health_check {
    path                = "/"
    protocol            = "HTTP"
    matcher             = "200"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

resource "aws_lb_target_group_attachment" "app_attach" {
  count            = 2
  target_group_arn = aws_lb_target_group.app_tg.arn
  target_id        = aws_instance.app[count.index].id
  port             = 5000
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.app_alb.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app_tg.arn
  }
}