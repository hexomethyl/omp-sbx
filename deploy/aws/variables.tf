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

variable "go_version" {
  description = "Go toolchain installed on each host; must satisfy go.mod."
  type        = string
  default     = "1.27.5"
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
