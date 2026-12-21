variable "region" {
  description = "AWS region for every resource."
  type        = string
  default     = "ap-southeast-2"
}

variable "vpc_cidr" {
  description = "VPC CIDR. Must not overlap the omp-sbx run and egress networks."
  type        = string
  default     = "10.42.0.0/16"

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && tonumber(split("/", var.vpc_cidr)[1]) >= 16 && tonumber(split("/", var.vpc_cidr)[1]) <= 24
    error_message = "vpc_cidr must be an IPv4 CIDR with a prefix length between 16 and 24."
  }

  validation {
    condition     = !contains(["10.230", "10.231"], join(".", slice(split(".", var.vpc_cidr), 0, 2)))
    error_message = "vpc_cidr must not overlap OMP_SBX_RUN_NET (10.231/16) or OMP_SBX_EGRESS_NET (10.230/16)"
  }
}

variable "budget_usd" {
  description = "Monthly account-wide AWS Budget limit in USD."
  type        = number
  default     = 50
}

variable "budget_email" {
  description = "Budget alert recipient. Empty disables the budget."
  type        = string
  default     = ""
}

variable "log_retention_days" {
  description = "Retention of the /omp-sbx/sessions and /omp-sbx/host CloudWatch log groups."
  type        = number
  default     = 365

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be a CloudWatch Logs retention value."
  }
}

variable "operator_require_mfa" {
  description = "Require aws:MultiFactorAuthPresent in the operator policy. Set false for IAM Identity Center/federated sessions, which do not carry that key; enforce MFA at the IdP instead."
  type        = bool
  default     = true
}

variable "engagements" {
  description = "One dedicated Spot host and data volume per engagement, keyed by engagement name."
  type = map(object({
    arch              = optional(string, "x86_64")
    az                = optional(string)
    spot              = optional(bool, true)
    instance_types    = optional(list(string))
    data_volume_gb    = optional(number, 50)
    root_volume_gb    = optional(number, 40)
    idle_stop_minutes = optional(number, 60)
    final_snapshot    = optional(bool, false)
  }))
  default = {}

  validation {
    condition     = alltrue([for k in keys(var.engagements) : can(regex("^[a-z0-9][a-z0-9-]{0,30}$", k))])
    error_message = "Engagement names must match ^[a-z0-9][a-z0-9-]{0,30}$."
  }

  validation {
    condition     = alltrue([for e in values(var.engagements) : contains(["x86_64", "arm64"], e.arch)])
    error_message = "arch must be x86_64 or arm64."
  }

  validation {
    condition     = alltrue([for e in values(var.engagements) : e.idle_stop_minutes == 0 || (e.idle_stop_minutes >= 15 && e.idle_stop_minutes <= 1440)])
    error_message = "idle_stop_minutes must be 0 (disabled) or between 15 and 1440."
  }
}
