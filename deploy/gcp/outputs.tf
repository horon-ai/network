output "public_ip" {
  description = "Static external IP address to point your DNS A record at."
  value       = google_compute_address.relay.address
}

output "relay_url" {
  description = "HTTPS RPC base URL once DNS points at public_ip."
  value       = "https://${var.domain_name}"
}

output "relay_ws_url" {
  description = "WebSocket URL once DNS points at public_ip."
  value       = "wss://${var.domain_name}/v1/ws"
}

output "data_disk_name" {
  description = "Persistent pd-balanced data disk storing SQLite and relay keys."
  value       = google_compute_disk.data.name
}

output "ssh_command" {
  description = "Connect via Google Identity-Aware Proxy (no public SSH port open)."
  value       = "gcloud compute ssh ${google_compute_instance.relay.name} --zone=${var.zone} --project=${var.project_id} --tunnel-through-iap"
}
