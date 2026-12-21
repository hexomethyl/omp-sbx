module "engagement" {
  for_each = var.engagements
  source   = "./modules/engagement"

  name              = each.key
  arch              = each.value.arch
  az                = coalesce(each.value.az, local.azs[0])
  spot              = each.value.spot
  instance_types    = each.value.instance_types
  data_volume_gb    = each.value.data_volume_gb
  root_volume_gb    = each.value.root_volume_gb
  idle_stop_minutes = each.value.idle_stop_minutes
  final_snapshot    = each.value.final_snapshot

  azs               = local.azs
  subnet_id         = try(aws_subnet.public[coalesce(each.value.az, local.azs[0])].id, null)
  security_group_id = aws_security_group.host.id
  bucket_name       = aws_s3_bucket.main.bucket
  bucket_arn        = aws_s3_bucket.main.arn
  region            = var.region
  account_id        = local.account_id

  session_log_group_arn = aws_cloudwatch_log_group.sessions.arn
  host_log_group_arn    = aws_cloudwatch_log_group.host.arn
  host_log_group_name   = aws_cloudwatch_log_group.host.name
}
