locals {
  operator_mfa = var.operator_require_mfa ? [1] : []
}

# What omp-aws needs, and Session Manager only on engagement hosts with the
# omp-sbx session documents (never the account default SSM-SessionManagerRunShell).
data "aws_iam_policy_document" "operator" {
  statement {
    sid       = "StartSessionOnEngagementHosts"
    actions   = ["ssm:StartSession"]
    resources = ["arn:aws:ec2:${var.region}:${local.account_id}:instance/*"]

    condition {
      test     = "StringLike"
      variable = "ssm:resourceTag/omp-sbx-engagement"
      values   = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "ssm:SessionDocumentAccessCheck"
      values   = ["true"]
    }

    dynamic "condition" {
      for_each = local.operator_mfa
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }

  statement {
    sid       = "StartSessionWithOmpSbxDocuments"
    actions   = ["ssm:StartSession"]
    resources = [aws_ssm_document.operator.arn, aws_ssm_document.admin.arn]

    condition {
      test     = "Bool"
      variable = "ssm:SessionDocumentAccessCheck"
      values   = ["true"]
    }

    dynamic "condition" {
      for_each = local.operator_mfa
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }

  statement {
    sid       = "OwnSessions"
    actions   = ["ssm:TerminateSession", "ssm:ResumeSession", "ssmmessages:OpenDataChannel"]
    resources = ["arn:aws:ssm:${var.region}:${local.account_id}:session/*"]

    condition {
      test     = "StringEquals"
      variable = "ssm:resourceTag/aws:ssmmessages:session-id"
      values   = ["$${aws:userid}"]
    }
  }

  statement {
    sid = "Describe"
    actions = [
      "autoscaling:DescribeAutoScalingGroups",
      "ssm:DescribeSessions",
      "ssm:GetConnectionStatus",
      "ssm:DescribeInstanceProperties",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "StartStopEngagementHosts"
    actions   = ["autoscaling:SetDesiredCapacity"]
    resources = ["arn:aws:autoscaling:${var.region}:${local.account_id}:autoScalingGroup:*:autoScalingGroupName/omp-sbx-*"]

    dynamic "condition" {
      for_each = local.operator_mfa
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }

  statement {
    sid       = "ListBucket"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.main.arn]

    dynamic "condition" {
      for_each = local.operator_mfa
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }

  statement {
    sid       = "PushSource"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.main.arn}/source/*"]

    dynamic "condition" {
      for_each = local.operator_mfa
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }

  statement {
    sid       = "PullEngagements"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.main.arn}/engagements/*"]

    dynamic "condition" {
      for_each = local.operator_mfa
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }

  statement {
    sid     = "ReadLogs"
    actions = ["logs:FilterLogEvents", "logs:GetLogEvents", "logs:DescribeLogStreams"]
    resources = [
      aws_cloudwatch_log_group.sessions.arn,
      "${aws_cloudwatch_log_group.sessions.arn}:*",
      aws_cloudwatch_log_group.host.arn,
      "${aws_cloudwatch_log_group.host.arn}:*",
    ]

    dynamic "condition" {
      for_each = local.operator_mfa
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }
}

# Attach to operator principals. It is the whole Session Manager boundary only
# if those principals have no other ssm:StartSession grant.
resource "aws_iam_policy" "operator" {
  name        = "omp-sbx-operator"
  description = "omp-sbx operators: omp-aws commands and logged SSM sessions on engagement hosts only"
  policy      = data.aws_iam_policy_document.operator.json
}
