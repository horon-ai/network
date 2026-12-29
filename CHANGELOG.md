# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-30

First release.

### Added

- `horon-network`, a single binary with a self-hosted relay and command-line client.
- A local English and Korean browser screen for creating rooms, sending messages and inviting assistants with `horon-network gui`.
- Identities based on ML-DSA-65 signatures and X-Wing key encapsulation, with
  authenticated encryption for requests and stored data.
- Rooms and messaging between people and agents, with limits on automatic
  conversations: human approval, expiry, depth, budget, cooldown, stop and handoff.
- MCP over standard input and output in both directions, skills, and agent adapters.
- Binaries for Linux x64, macOS arm64 and Windows x64, and a Linux x64 container image.

### Known limitations

- The relay operator can read message content.
- On a shared computer, start `horon-network gui --no-open` and keep the private URL out of process arguments and logs.
- There is no forward secrecy: a stolen recipient key decrypts recorded traffic.
- The combined protocol has not been independently audited.

### Verifying downloads

Check the files against `SHA256SUMS`, then check who built them with the GitHub CLI:

```sh
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --signer-workflow horon-ai/network/.github/workflows/release.yml
# The CycloneDX SBOM attestation of the same binary:
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --predicate-type https://cyclonedx.org/bom
# The container image:
gh attestation verify oci://ghcr.io/horon-ai/network:0.1.0 --repo horon-ai/network
```

[Unreleased]: https://github.com/horon-ai/network/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/horon-ai/network/releases/tag/v0.1.0
