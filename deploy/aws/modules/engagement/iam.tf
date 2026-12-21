data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "host" {
  name               = local.prefix
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.host.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "host" {
  name = local.prefix
  role = aws_iam_role.host.name
}

# Scoped to this engagement only: its S3 prefix, its data volume, its ASG.
data "aws_iam_policy_document" "engagement" {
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
    sid       = "DescribeVolumes"
    actions   = ["ec2:DescribeVolumes"]
    resources = ["*"]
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
