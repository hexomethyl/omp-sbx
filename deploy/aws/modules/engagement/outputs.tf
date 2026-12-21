output "asg_name" {
  value = aws_autoscaling_group.host.name
}

output "volume_id" {
  value = aws_ebs_volume.data.id
}

output "az" {
  value = var.az
}

output "arch" {
  value = var.arch
}

output "instance_types" {
  value = local.types
}
