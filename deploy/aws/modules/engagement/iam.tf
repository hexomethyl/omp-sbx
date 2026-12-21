data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

# The omp-sbx-host tag puts the role under the bucket's VPC-endpoint deny.
resource "aws_iam_role" "host" {
  name               = local.prefix
  assume_role_policy = data.aws_iam_policy_document.assume.json

  tags = { "omp-sbx-host" = "true" }
}

resource "aws_iam_instance_profile" "host" {
  name = local.prefix
  role = aws_iam_role.host.name
}

# Scoped to this engagement only: its S3 prefix, its data volume, its ASG, plus
# the Session Manager agent and append-only log shipping.
data "aws_iam_policy_document" "engagement" {
  # AWS's documented minimal Session Manager instance policy; replaces
  # AmazonSSMManagedInstanceCore (account-wide ssm:GetParameter and more).
  statement {
    sid = "SessionManagerAgent"
    actions = [
      "ssm:UpdateInstanceInformation",
      "ssmmessages:CreateControlChannel",
      "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel",
      "ssmmessages:OpenDataChannel",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "FindLogGroups"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["arn:aws:logs:${var.region}:${var.account_id}:log-group:*"]
  }

  # Append only: no delete, retention or policy actions.
  statement {
    sid     = "AppendLogs"
    actions = ["logs:CreateLogStream", "logs:DescribeLogStreams", "logs:PutLogEvents"]
    resources = [
      var.session_log_group_arn,
      "${var.session_log_group_arn}:*",
      var.host_log_group_arn,
      "${var.host_log_group_arn}:*",
    ]
  }

  statement {
    sid       = "ListOwnPrefix"
    actions   = ["s3:ListBucket"]
    resources = [var.bucket_arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["engagements/${var.name}/", "engagements/${var.name}/*", "source/*"]
    }
  }

  # No delete actions: bucket versioning keeps every overwritten copy.
  statement {
    sid       = "PutOwnPrefix"
    actions   = ["s3:PutObject"]
    resources = ["${var.bucket_arn}/engagements/${var.name}/*"]
  }

  statement {
    sid       = "GetSourceAndOwnPrefix"
    actions   = ["s3:GetObject"]
    resources = ["${var.bucket_arn}/source/*", "${var.bucket_arn}/engagements/${var.name}/*"]
  }

  statement {
    sid     = "AttachOwnDataVolume"
    actions = ["ec2:AttachVolume"]
    resources = [
      "arn:aws:ec2:${var.region}:${var.account_id}:volume/${aws_ebs_volume.data.id}",
      "arn:aws:ec2:${var.region}:${var.account_id}:instance/*",
    ]

    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/omp-sbx-engagement"
      values   = [var.name]
    }
  }

  statement {
    sid       = "OwnAsg"
    actions   = ["autoscaling:SetDesiredCapacity", "autoscaling:CompleteLifecycleAction"]
    resources = ["arn:aws:autoscaling:${var.region}:${var.account_id}:autoScalingGroup:*:autoScalingGroupName/${local.prefix}"]
  }
}

resource "aws_iam_role_policy" "engagement" {
  name   = "engagement"
  role   = aws_iam_role.host.id
  policy = data.aws_iam_policy_document.engagement.json
}
