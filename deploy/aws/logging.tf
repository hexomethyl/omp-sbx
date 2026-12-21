# Session Manager transcripts and host service logs. CloudWatch's default
# at-rest encryption, no KMS key: with one, the session documents would need
# cloudWatchEncryptionEnabled = true and hosts would need key access.
resource "aws_cloudwatch_log_group" "sessions" {
  name              = "/omp-sbx/sessions"
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_group" "host" {
  name              = "/omp-sbx/host"
  retention_in_days = var.log_retention_days
}
