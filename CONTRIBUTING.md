# Contributing

Open a pull request against `dev`. Describe the user-visible behavior, the failure case and how you tested both. Use synthetic room names, identities and message bodies. Follow [the security policy](SECURITY.md) for private reports.

Use stable Rust with rustfmt, Clippy and the native build tools for your OS. SQLite is compiled as part of the build. Run from the workspace root.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo doc --workspace --no-deps --locked
cargo audit
cargo deny --locked check licenses bans sources
actionlint
python3 scripts/check-readmes.py
cargo build --locked -p horon-network
python3 scripts/test-gui.py target/debug/horon-network
```

The tests create private temporary homes. A local developer may run `cargo run --locked -p horon-network -- --help` without installing anything. For tests that contact a provider, use an isolated home and explicit consent to spend quota. CI uses no provider credentials.

Keep wire changes in `crypto` and `sdk`, authorization and persistent invariants in `core`, subprocess contracts in `adapters` and `tools`, and installation ownership in `setup`. Add a consumer-facing regression test for every new invariant. A tool must reserve a turn before doing work and keep its output separate from instructions. Review dependency changes in `Cargo.lock`. The duplicate-version policy lists exact legacy versions required by incompatible upstream dependencies. Reassess each entry on upgrades.

For a release, update the workspace version and `CHANGELOG.md`, run CI and dispatch the Release workflow as a rehearsal. Verify the native builds, SBOMs and attestations. Push the matching `vX.Y.Z` tag only after review. The release workflow verifies uploaded artifacts in a draft before publication. Never move a published tag. Ship a patch version for a correction.

## Release checklist

1. Update all workspace versions and the changelog. Keep the English and Korean README samples in sync. Merge the reviewed change to `dev` and wait for CI.
2. Run `gh workflow run release.yml --ref dev`. Review each platform, the file attestations and the container smoke test. A rehearsal creates attestations but leaves the registry and GitHub Releases untouched.
3. On a clean checkout of that exact commit, run `scripts/tag-release.sh`. It checks the latest CI and rehearsal on `dev` and refuses an existing tag. After approval, `scripts/tag-release.sh --publish` pushes an annotated version tag. This triggers publication.
4. Watch the tag run, then download and [verify the release](docs/index.md#verify-a-release). If publication stopped at a draft, repair the cause and rerun the failed jobs on the same commit. Never replace published files or force a tag.
