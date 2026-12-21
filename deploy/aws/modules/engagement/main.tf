locals {
  prefix = "omp-sbx-${var.name}"
  tag    = { "omp-sbx-engagement" = var.name }

  # Every type has >= 4 vCPU, matching the default OMP_SBX_CPUS=4.
  types = coalesce(var.instance_types, var.arch == "arm64"
    ? ["m7g.xlarge", "m6g.xlarge", "m8g.xlarge", "r7g.xlarge"]
  : ["m6a.xlarge", "m6i.xlarge", "m7i.xlarge", "m7a.xlarge"])

  ami_arch = var.arch == "arm64" ? "arm64" : "amd64"

  env = <<-EOT
    ENGAGEMENT=${var.name}
    BUCKET=${var.bucket_name}
    AWS_REGION=${var.region}
    AWS_DEFAULT_REGION=${var.region}
    VOLUME_ID=${aws_ebs_volume.data.id}
    ASG_NAME=${local.prefix}
    IDLE_MINUTES=${var.idle_stop_minutes}
    HOST_LOG_GROUP=${var.host_log_group_name}
  EOT

  files = {
    "/usr/local/sbin/omp-sbx-bootstrap"           = { src = "omp-sbx-bootstrap", mode = "0755" }
    "/usr/local/sbin/omp-sbx-guard"               = { src = "omp-sbx-guard", mode = "0755" }
    "/usr/local/sbin/omp-sbx-sync"                = { src = "omp-sbx-sync", mode = "0755" }
    "/usr/local/sbin/omp-sbx-idle"                = { src = "omp-sbx-idle", mode = "0755" }
    "/usr/local/sbin/omp-sbx-passwd"              = { src = "omp-sbx-passwd", mode = "0755" }
    "/usr/local/bin/omp-sbx-install"              = { src = "omp-sbx-install", mode = "0755" }
    "/etc/systemd/system/omp-sbx-guard.service"   = { src = "omp-sbx-guard.service", mode = "0644" }
    "/etc/systemd/system/omp-sbx-sync.service"    = { src = "omp-sbx-sync.service", mode = "0644" }
    "/etc/systemd/system/omp-sbx-sync.timer"      = { src = "omp-sbx-sync.timer", mode = "0644" }
    "/etc/systemd/system/omp-sbx-idle.service"    = { src = "omp-sbx-idle.service", mode = "0644" }
    "/etc/systemd/system/omp-sbx-idle.timer"      = { src = "omp-sbx-idle.timer", mode = "0644" }
    "/usr/local/sbin/omp-sbx-logship"             = { src = "omp-sbx-logship", mode = "0755" }
    "/etc/systemd/system/omp-sbx-logship.service" = { src = "omp-sbx-logship.service", mode = "0644" }
    "/etc/systemd/system/omp-sbx-logship.timer"   = { src = "omp-sbx-logship.timer", mode = "0644" }
    "/etc/systemd/user/omp-tmux.service"          = { src = "omp-tmux.service", mode = "0644" }
    "/etc/profile.d/omp-sbx.sh"                   = { src = "profile.sh", mode = "0644" }
  }

  cloud_config = {
    write_files = concat(
      [{ path = "/etc/omp-sbx-aws.env", content = local.env, owner = "root:root", permissions = "0644" }],
      [for dest, f in local.files : {
        path        = dest
        content     = file("${path.module}/files/${f.src}")
        owner       = "root:root"
        permissions = f.mode
      }],
    )
    runcmd = [["/usr/local/sbin/omp-sbx-bootstrap"]]
  }
}

# Trust anchor: Canonical's publication, fetched over the authenticated AWS API;
# the resolved ID shows in every `terraform plan` launch-template diff.
data "aws_ssm_parameter" "ami" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/${local.ami_arch}/hvm/ebs-gp3/ami-id"
}

# Persists across Spot relaunches; attached by the bootstrap script.
resource "aws_ebs_volume" "data" {
  availability_zone = var.az
  type              = "gp3"
  size              = var.data_volume_gb
  encrypted         = true
  final_snapshot    = var.final_snapshot

  tags = merge(local.tag, { Name = "${local.prefix}-data" })

  lifecycle {
    precondition {
      condition     = contains(var.azs, var.az)
      error_message = "Engagement ${var.name}: az ${var.az} is not one of ${join(", ", var.azs)}."
    }
  }
}

resource "aws_launch_template" "host" {
  name                   = local.prefix
  image_id               = data.aws_ssm_parameter.ami.value
  update_default_version = true
  user_data              = base64gzip("#cloud-config\n${yamlencode(local.cloud_config)}")

  iam_instance_profile {
    arn = aws_iam_instance_profile.host.arn
  }

  network_interfaces {
    associate_public_ip_address = true
    security_groups             = [var.security_group_id]
    delete_on_termination       = true
  }

  # IMDSv2 only, hop limit 1: containers behind a bridge cannot reach it
  # (the omp-sbx firewall also blocks 169.254.0.0/16).
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  block_device_mappings {
    device_name = "/dev/sda1"

    ebs {
      volume_type           = "gp3"
      volume_size           = var.root_volume_gb
      encrypted             = true
      delete_on_termination = true
    }
  }

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tag, { Name = local.prefix })
  }

  tag_specifications {
    resource_type = "volume"
    tags          = merge(local.tag, { Name = local.prefix })
  }
}

# desired_capacity stays 0: apply never starts compute; omp-aws start/stop does.
resource "aws_autoscaling_group" "host" {
  name                      = local.prefix
  min_size                  = 0
  max_size                  = 1
  desired_capacity          = 0
  vpc_zone_identifier       = [var.subnet_id]
  health_check_type         = "EC2"
  wait_for_capacity_timeout = "0"
  capacity_rebalance        = false

  mixed_instances_policy {
    instances_distribution {
      on_demand_base_capacity                  = 0
      on_demand_percentage_above_base_capacity = var.spot ? 0 : 100
      spot_allocation_strategy                 = "price-capacity-optimized"
    }

    launch_template {
      launch_template_specification {
        launch_template_id = aws_launch_template.host.id
        version            = "$Latest"
      }

      dynamic "override" {
        for_each = local.types
        content {
          instance_type = override.value
        }
      }
    }
  }

  # Scale-in waits for omp-sbx-guard to stop runs and sync to S3.
  initial_lifecycle_hook {
    name                 = "drain"
    lifecycle_transition = "autoscaling:EC2_INSTANCE_TERMINATING"
    heartbeat_timeout    = 300
    default_result       = "CONTINUE"
  }

  tag {
    key                 = "omp-sbx-engagement"
    value               = var.name
    propagate_at_launch = true
  }

  tag {
    key                 = "Name"
    value               = local.prefix
    propagate_at_launch = true
  }

  lifecycle {
    ignore_changes = [desired_capacity]

    precondition {
      condition     = contains(var.azs, var.az)
      error_message = "Engagement ${var.name}: az ${var.az} is not one of ${join(", ", var.azs)}."
    }
  }
}
