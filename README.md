# PCMDK369™ Micro Defence Engine (MDE)

**Version:** 0.2.0  
**Status:** Local-first integrity utility; not production endpoint protection  
**Language:** Rust  
**Offline operation:** Core CLI works locally without a runtime network connection.

## Implemented

- SHA-256 file inspection.
- Directory integrity baseline and verification.
- Detection of modified, missing and newly added files.
- Manifest format/version, digest, duplicate-path and traversal-path validation.
- Refusal to store a manifest inside the monitored directory.
- Temporary-file + sync + rename manifest writes.
- Basic reversible read-only permission control for regular files; symlinks and directories are refused.
- Automated tests and CI checks.

## Limitations — read before deployment

MDE 0.2.0 is **not** an antivirus, firewall, EDR, network intrusion prevention system, or data-loss-prevention gateway. It does not continuously monitor files, automatically block network transfers, isolate remote systems, or restore backups.

A SHA-256 manifest is only as trustworthy as its storage and creation process. This version does not cryptographically sign manifests. Store the manifest outside the monitored directory, restrict write access, and retain a protected backup. An attacker who can replace both the data and unsigned manifest may defeat comparison.

File read-only flags are basic OS permissions, not tamper-proof controls. Privileged users and processes may bypass them. On Unix, unfreeze grants owner-write permission; it does not restore the exact original permission mode. Windows and Unix permission semantics differ.

Filesystem scanning is a point-in-time best-effort check. Concurrent changes, hard links, mount points, permission errors and hostile privileged processes require additional controls in a future hardened agent.

## Requirements

- Rust stable toolchain and Cargo.
- Windows, Linux or macOS. Platform-specific behaviour must be validated on the target OS.

## Build and test

```bash
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo build --release
```

## Usage

```bash
cargo run -- inspect ./important.txt
cargo run -- baseline ./protected-data ./mde-baseline.json
cargo run -- verify ./protected-data ./mde-baseline.json
cargo run -- freeze ./protected-data/important.txt
cargo run -- unfreeze ./protected-data/important.txt
```

The manifest must be outside the monitored directory. Exit codes: `0` success/no differences, `2` integrity differences, `64` invalid command/arguments, other non-zero values indicate operational errors.

## Safe baseline workflow

1. Create a clean, trusted data set and inspect it before baselining.
2. Store the baseline outside the monitored directory.
3. Restrict manifest write access separately from monitored data.
4. Keep an offline or otherwise protected manifest backup.
5. Run verification on an approved schedule.
6. Investigate differences before taking remediation actions.

## Roadmap

Continuous filesystem event monitoring, signed manifests and policies, quarantine, authenticated managed-device controls, website transfer gateway enforcement, central management and recovery are future milestones. They must not be treated as implemented until code, tests and deployment evidence exist.

## Security

See [SECURITY.md](SECURITY.md). Use only on devices and infrastructure you own or are explicitly authorized to administer.

## License

MIT.
