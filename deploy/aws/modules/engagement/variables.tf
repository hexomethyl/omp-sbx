variable "name" {
  description = "Engagement name; one host and data volume per engagement."
  type        = string
}

variable "arch" {
  type = string
}

variable "az" {
  type = string
}

variable "azs" {
  description = "AZs that have a subnet; az must be one of them."
  type        = list(string)
}

variable "spot" {
  type = bool
}

variable "instance_types" {
  description = "Instance type overrides; null selects the per-arch default list."
  type        = list(string)
  default     = null
}

variable "data_volume_gb" {
  type = number
}

variable "root_volume_gb" {
  type = number
}

variable "idle_stop_minutes" {
  type = number
}

variable "subnet_id" {
  type = string
}

variable "security_group_id" {
  type = string
}

variable "bucket_name" {
  type = string
}

variable "bucket_arn" {
  type = string
}

variable "region" {
  type = string
}

variable "account_id" {
  type = string
}

variable "final_snapshot" {
  description = "Snapshot the data volume when the engagement is removed."
  type        = bool
}

variable "session_log_group_arn" {
  type = string
}

variable "host_log_group_arn" {
  type = string
}

variable "host_log_group_name" {
  type = string
}
