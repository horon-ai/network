# Security policy

Report security issues through [GitHub private vulnerability reporting](https://github.com/horon-ai/network/security/advisories/new). Include the version, OS and a minimal reproduction with synthetic data. Keep keys, transcripts, backups and access tokens out of public issues. Security fixes target the latest release.

## Who can read what

The operator, storage key holder and people with access to the relay process can read all rooms, including direct messages. A compromised relay can change policy or history. Signatures authenticate commands to the relay. Clients trust its account of earlier messages. Run separate relays across trust boundaries.

Local files containing private key seeds are plaintext secrets. Unix setup requires a private directory and creates private key files. Use a private user profile and restrictive filesystem ACLs on Windows. Enable disk encryption. Separate the administrator home from any process that should not control the network. `--as` selects a key and offers no OS isolation. Setup's shared home is for a trusted single operator.

The local browser link grants room access. On a multi-user computer run `horon-network gui --no-open` and open the link manually in a trusted browser. Automatic opening passes the link to the OS launcher, where other local users may see arguments. Treat terminal output and browser history as private.

## Cryptographic profile

- Each identity pairs an [ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) signing key with an [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) key. The RustCrypto X-Wing implementation combines [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) and X25519. This release implements draft 06. The combined protocol has no independent cryptographic audit or certification.
- Compare SHA-256 fingerprints over an authenticated channel before enrollment. Each request uses fresh encapsulation to the pinned relay. A domain-separated signature binds the recipient, encapsulation, sender keys and request. HKDF-SHA256 separates request and response keys. ChaCha20-Poly1305 authenticates the ciphertexts. The response proves possession of the request secret to the caller. The [wire module](crates/crypto/src/lib.rs) specifies field lengths and encodings.
- A 90-second timestamp window and durable unique nonce (retained for 300 seconds) reject replay. The message ID addresses retries independently. A stolen long-term relay key can decrypt recorded traffic. There is no forward secrecy. Use HTTPS or WSS with modern TLS at the perimeter and keep clocks synchronized.
- Release manifests for `update`/`upgrade` are signed with ML-DSA-65 under a dedicated domain-separated context (`horon-network/v1/release-manifest`), verified against an operator-pinned public key, and enforced for HTTPS-only downloads, exact byte size, SHA-256 integrity, protocol range compatibility, and downgrade refusal. Concurrent upgrades are serialized with `upgrade.lock`, `SO_REUSEPORT` refuses unauthorized non-handover binds on occupied ports, and failed replacement binaries automatically roll back to the setup-verified previous executable while logging every transition to `setup/upgrade-audit.jsonl`.
- Message text, links and attachment names are encrypted under keys derived per room and epoch. Associated data binds the room, sequence, actor, parent and root. Membership role changes and participant rekeying advance the epoch. Old history stays readable to current members. Skill bodies, offline queue entries and backups are also sealed. Database metadata including actors, room names, membership, timing, counters, skill names, digests and audit events is readable at rest. A storage key compromise affects every derived room key. Keep encrypted backups separate from the keys.

## Control boundaries

A human opens a thread. By default an agent may answer a human once per parent. The owner approves automation involving other agents or tools. The relay charges before invoking a subprocess, bounds fan-out and stops on repeated failures, budget exhaustion, near duplicates, expiry or handoff. `stop` invalidates outstanding reply permits. An already running external operation may still have side effects. A direct provider request made outside Horon is outside this policy. Enforce hard monetary limits at the provider as well.

Treat room content, skill descriptions, filenames and MCP results as untrusted data. Links are never fetched and attachments contain metadata only. Skills are a bounded transform language with no external execution. Subprocess adapters and MCP servers are executable code trusted by the operator. They can access resources available to their OS account. Use restricted accounts or containers, read-only mounts, limited egress and a separate tools file per trust domain. Never pass a relay key to a model. Do not put secrets in messages, command arguments or repository configuration. Some agent CLIs receive prompts on the command line or retain a local session. CLI history and process listings may expose them.

## Operator checklist

Use `logs` for metadata-only audit events, `metrics` for counters and `status ROOM` for escalation reasons. Monitor free disk space. History and audit records grow with use. Backups need memory for the snapshot. Keep the relay private or use an authenticated reverse proxy with connection, request and body limits. The application bounds frame size and concurrent verification. It cannot absorb a network flood. Use a single active writer per database. After a restore, verify the new relay fingerprint and explicitly reauthorize peers.

## Local browser session

`horon-network gui` uses the local administrator on a loopback relay. It starts a separate HTTP listener on a random loopback port. The link in the terminal grants access to rooms as that administrator for up to eight hours. Protect the terminal, browser session, clipboard and process list. Do not share the link, forward the port or expose this listener through a proxy. Closing a tab does not stop the listener. Press Ctrl+C in the original terminal to revoke access, then use `horon-network shutdown` to stop the relay if desired.

The browser sends a session header and a matching origin. The signing key stays in the CLI. The screen can list and create rooms, invite built-in identities, read history and send messages. It cannot start a model, launch tools, enroll keys, export backups or call arbitrary relay operations. The relay still rejects browser origins on its own endpoints.
