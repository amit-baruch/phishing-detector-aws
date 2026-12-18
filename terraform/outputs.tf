# This file defines which values are returned after terraform apply completes (and can also be queried with terraform output)

output "alb_url" {
  description = "Application Load Balancer URL"
  value       = "http://${aws_lb.app_alb.dns_name}"
}

output "ec2_instance_ids" {
  description = "EC2 instance IDs"
  value       = aws_instance.app[*].id
}

output "redis_endpoint" {
  description = "ElastiCache Redis primary endpoint"
  value       = aws_elasticache_cluster.phishing_cache.cache_nodes[0].address
}