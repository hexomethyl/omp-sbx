output "region" {
  value = var.region
}

output "bucket_name" {
  value = aws_s3_bucket.main.bucket
}

output "session_document_name" {
  value = aws_ssm_document.operator.name
}

output "engagements" {
  value = {
    for name, m in module.engagement : name => {
      asg_name       = m.asg_name
      volume_id      = m.volume_id
      az             = m.az
      arch           = m.arch
      instance_types = m.instance_types
    }
  }
}
