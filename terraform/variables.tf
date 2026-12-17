variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "eu-north-1"
}

variable "repo_url" {
  description = "GitHub repository URL"
  type        = string
}

variable "db_host" {
  description = "RDS endpoint host"
  type        = string
}

variable "db_name" {
  description = "RDS database name"
  type        = string
}

variable "db_user" {
  description = "RDS master username"
  type        = string
}

variable "db_password" {
  description = "RDS master password"
  type        = string
  sensitive   = true
}

variable "rds_security_group_id" {
  description = "Security group ID of the RDS instance (sg-...)"
  type        = string
}