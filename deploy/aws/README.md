# AWS One-Click Deployment (EC2 + Retained Encrypted EBS + Caddy HTTPS)

Deploy Horon Network on AWS with one CloudFormation stack:

- **Compute**: Amazon Linux 2023 `x86_64` EC2 instance (`t3.micro` default, matching the `linux/amd64` GHCR container image).
- **Storage**: Retained, KMS-encrypted `gp3` EBS volume mounted at `/var/lib/horon` (`DeletionPolicy: Retain` so stack deletion never destroys keys or room history).
- **TLS & Network**: Static Elastic IP + Caddy 2.10 automatic Let's Encrypt HTTPS/WSS (`POST /v1/rpc`, `GET /v1/ws`, `GET /v1/events`). Port `8787` never leaves the private Docker bridge network.
- **Security**: IMDSv2 enforced (`HttpTokens: required`), SSH closed by default (managed via AWS Systems Manager Session Manager), read-only root container filesystem (`UID 10001`), daily encrypted `.hn` snapshots via systemd timer.

## Option A: AWS Console Quick-Create Link

Open the quick-create stack link (adjust `region` as needed):

`https://console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/quickcreate?templateURL=https://raw.githubusercontent.com/horon-ai/network/dev/deploy/aws/cloudformation.yaml&stackName=horon-network-relay`

## Option B: AWS CLI

```sh
aws cloudformation deploy \
  --stack-name horon-network-relay \
  --template-file deploy/aws/cloudformation.yaml \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides \
    DomainName=relay.example.com \
    VpcId=vpc-xxxxxxxx \
    SubnetId=subnet-xxxxxxxx
```

## Post-Deploy Steps

1. Point your DNS `A` record for `DomainName` to the `PublicIp` stack output. Caddy automatically issues a Let's Encrypt certificate once DNS propagates.
2. Start an SSM session (no SSH port or PEM key needed):

```sh
aws ssm start-session --target <InstanceId>
```

3. Inside the SSM session, verify relay health and inspect the public relay fingerprint:

```sh
sudo docker exec horon-relay horon-network --home /data doctor --json
sudo cat /var/lib/horon/endpoint.json
```

4. Register clients (after verifying each client fingerprint out-of-band):

```sh
sudo docker exec horon-relay horon-network --home /data register alice <ALICE_FINGERPRINT> --human
```

## Why EC2 + EBS Instead of ECS Fargate or EFS?

Horon Network stores encrypted room state and atomic turn reservations in a single-writer SQLite database (`WAL` + `synchronous=FULL`):

- **ECS Fargate EBS volumes** are task-scoped and deleted when a task is replaced during redeployment or host retirement, which would wipe `/data` keys and history.
- **Amazon EFS (NFS)** does not provide safe local POSIX file-locking guarantees for SQLite WAL mode and risks database corruption under reconnects or failover.

EC2 + a retained encrypted EBS volume preserves both SQLite ACID guarantees and persistent relay keys across upgrades.

## Backups, Upgrades, and Costs

- **Daily backups**: `/usr/local/bin/horon-backup.sh` runs daily via `horon-backup.timer` into `/var/backups/horon/` (14-day local retention). Copy `.hn` snapshots off-box (for example to an encrypted S3 bucket) and store `/var/lib/horon/store.key` and `/var/lib/horon/actor-admin.key` separately in AWS Secrets Manager or offline encrypted storage.
- **Upgrades and rollback**: Pull a newer verified `HoronImage` tag/digest and recreate `horon-relay` against the same `/var/lib/horon:/data` volume, or switch back to the previous digest to roll back.
- **Approximate monthly cost**: One `t3.micro` instance plus a 20 GiB `gp3` EBS volume and one attached Elastic IP (small single-digit to low double-digit USD/month depending on region and traffic).
