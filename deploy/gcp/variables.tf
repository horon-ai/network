variable "project_id" {
  description = "GCP project ID where the Horon Network relay will be deployed."
  type        = string
}

variable "region" {
  description = "GCP region for the static external IP address."
  type        = string
  default     = "us-central1"
}

variable "zone" {
  description = "GCP zone for the GCE instance and persistent data disk."
  type        = string
  default     = "us-central1-a"
}

variable "domain_name" {
  description = "Public DNS hostname pointing to the relay static IP (used by Caddy for TLS)."
  type        = string

  validation {
    condition     = can(regex("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$", var.domain_name))
    error_message = "domain_name must be a valid fully qualified domain name such as relay.example.com."
  }
}

variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
  default     = "horon-relay"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,25}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 3 to 27 lowercase ASCII letters, digits, or hyphens, starting with a letter."
  }
}

variable "machine_type" {
  description = "x86_64 GCE machine type matching the linux/amd64 Horon Network image."
  type        = string
  default     = "e2-small"
}

variable "data_disk_size_gb" {
  description = "Size in GB for the persistent pd-balanced data disk storing SQLite and relay keys."
  type        = number
  default     = 20

  validation {
    condition     = var.data_disk_size_gb >= 8 && var.data_disk_size_gb <= 500 && floor(var.data_disk_size_gb) == var.data_disk_size_gb
    error_message = "data_disk_size_gb must be an integer between 8 and 500."
  }
}

variable "horon_image" {
  description = "Verified Horon Network linux/amd64 container image tag or digest."
  type        = string
  default     = "ghcr.io/horon-ai/network:0.1.4"

  validation {
    condition     = can(regex("^[a-zA-Z0-9][a-zA-Z0-9._/@:-]{0,255}$", var.horon_image))
    error_message = "horon_image must be a valid container image reference without whitespace or shell metacharacters."
  }
}
