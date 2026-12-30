# Google Cloud One-Click Deployment (GCE Shielded VM + Persistent Disk + Caddy HTTPS)

Deploy Horon Network on Google Compute Engine using Terraform:

- **Compute**: Debian 12 Shielded VM (`e2-small` default, Secure Boot + vTPM + Integrity Monitoring, OS Login enabled).
- **Storage**: Protected `pd-balanced` Persistent Disk (`prevent_destroy = true`) mounted at `/var/lib/horon` (`UID 10001`, mode `0700`).
- **TLS & Network**: Static external IP + Caddy 2.10 automatic Let's Encrypt HTTPS/WSS (`POST /v1/rpc`, `GET /v1/ws`, `GET /v1/events`), SSH restricted strictly to Google Identity-Aware Proxy (`35.235.240.0/20`).
- **Backups**: Daily encrypted `.hn` snapshots via systemd timer (`horon-backup.timer`).

## Quick Start (Local or Google Cloud Shell)

```sh
cd deploy/gcp
terraform init
terraform apply \
  -var="project_id=<YOUR_GCP_PROJECT_ID>" \
  -var="domain_name=relay.example.com"
```

After `terraform apply` finishes:

1. Point your DNS `A` record for `domain_name` to the `public_ip` Terraform output.
2. Connect via IAP SSH using the `ssh_command` output (no public port 22 needed):

```sh
gcloud compute ssh horon-relay --zone=us-central1-a --project=<YOUR_GCP_PROJECT_ID> --tunnel-through-iap
```

3. Verify the relay and enroll clients:

```sh
sudo docker exec horon-relay horon-network --home /data doctor --json
sudo cat /var/lib/horon/endpoint.json
sudo docker exec horon-relay horon-network --home /data register alice <ALICE_FINGERPRINT> --human
```

## Why GCE VM Instead of Cloud Run?

**Google Cloud Run is not supported for the Rust SQLite relay:**

- Cloud Run container filesystems are ephemeral and discarded whenever an instance scales to zero or restarts.
- Cloud Run Cloud Storage FUSE (GCS FUSE) mounts do not implement POSIX `fcntl` byte-range file locking and rewrite whole objects on flush, which corrupts SQLite WAL databases and loses atomic turn reservations.
- Cloud Run also scales horizontally across stateless instances, violating SQLite single-writer consistency.

GCE + a Persistent Disk provides full POSIX block-storage durability for `/data/network.db` and relay keys.

## Backups, Upgrades, and Costs

- **Backups**: Store `/var/lib/horon/store.key` and `/var/lib/horon/actor-admin.key` separately in Google Cloud Secret Manager or encrypted offline storage, and replicate `/var/backups/horon/*.hn` (or GCE disk snapshots) off-host.
- **Upgrades and rollback**: Update `horon_image` to a newer verified digest and re-run `terraform apply`, or recreate `horon-relay` against `/var/lib/horon:/data`. Because the data disk has `prevent_destroy = true`, keys and room history persist across upgrades.
- **Approximate monthly cost**: One `e2-small` VM + 20 GB `pd-balanced` disk + 1 attached external IP (~15 USD/month in `us-central1`; `e2-micro` may qualify for the GCP Free Tier in eligible US regions, with tighter RAM limits).
