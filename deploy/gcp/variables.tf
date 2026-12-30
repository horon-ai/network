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
}

variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
  default     = "horon-relay"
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
}

variable "horon_image" {
  description = "Verified Horon Network linux/amd64 container image tag or digest."
  type        = string
  default     = "ghcr.io/horon-ai/network:0.1.0"
}
