provider "google" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
}

resource "google_service_account" "relay" {
  account_id   = "${var.name_prefix}-sa"
  display_name = "Horon Network Relay VM"
}

resource "google_compute_address" "relay" {
  name   = "${var.name_prefix}-ip"
  region = var.region
}

resource "google_compute_disk" "data" {
  name = "${var.name_prefix}-data"
  type = "pd-balanced"
  zone = var.zone
  size = var.data_disk_size_gb

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_compute_firewall" "https" {
  name    = "${var.name_prefix}-https"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }

  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["horon-relay"]
}

resource "google_compute_firewall" "iap_ssh" {
  name    = "${var.name_prefix}-iap-ssh"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  # Restrict SSH strictly to Google Identity-Aware Proxy (no public port 22).
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["horon-relay"]
}

resource "google_compute_instance" "relay" {
  name         = var.name_prefix
  machine_type = var.machine_type
  zone         = var.zone
  tags         = ["horon-relay"]

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
      size  = 20
      type  = "pd-balanced"
    }
  }

  attached_disk {
    source      = google_compute_disk.data.id
    device_name = "horon-data"
  }

  network_interface {
    network = "default"

    access_config {
      nat_ip = google_compute_address.relay.address
    }
  }

  service_account {
    email  = google_service_account.relay.email
    scopes = ["https://www.googleapis.com/auth/logging.write"]
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  metadata = {
    enable-oslogin = "TRUE"
    horon-domain   = var.domain_name
    horon-image    = var.horon_image
  }

  metadata_startup_script = file("${path.module}/startup.sh")

  allow_stopping_for_update = true
}
