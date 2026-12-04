# terraform/baselines/gcp/variables.tf
variable "gcp_project" { type = string }
variable "github_repo" {
  type        = string
  description = "OWNER/REPO that the WIF provider will trust."
}
variable "enable_org_policy" {
  type        = bool
  default     = true
  description = "Set to false when the project has no Organization above it."
}
