# PCMDK369™ Micro Defence Engine (MDE)

**Version:** 0.1.0  
**Status:** Working local MVP / not production endpoint protection  
**Language:** Rust  
**Operating model:** Local-first; the current CLI works without a network connection.

MDE is a defensive security project for systems and devices that PCMDK369 is authorized to administer. This first release provides practical, offline file-integrity checking and a reversible read-only file flag.

## Implemented in v0.1.0

- SHA-256 file inspection.
- Create a JSON integrity baseline for a directory.
- Verify a directory against a baseline and report modified, missing and new files.
- Set or clear the read-only flag on one regular file.
- No network dependency at runtime.
- Automated tests and CI build checks.

## Important limitations

This release is **not** a complete antivirus, firewall, network intrusion prevention system, endpoint detection platform, or data-loss-prevention gateway. It does not automatically inspect or block network transfers, terminate remote attackers, freeze third-party computers, or guarantee protection against an administrator or privileged malware.

The read-only flag is a basic operating-system permission. A privileged user or process may be able to change it. On Unix, `unfreeze` restores owner-write permission only; it does not reconstruct the file's exact previous mode. Keep integrity manifests outside the monitored directory and protect them with separate access controls or offline storage.

## Requirements

- Rust stable toolchain (install using [rustup](https://rustup.rs/)).
- Cargo.
- Windows, Linux or macOS for the CLI; platform behaviour of read-only permissions can differ.

## Build and test

```bash
cargo fmt --check
cargo test
cargo build --release
```

The first build downloads Rust dependencies. After dependencies are cached, normal builds and CLI operations do not need a network connection.

## Usage

Run commands from the repository root:

```bash
# Inspect one file and print its SHA-256 digest
cargo run -- inspect ./important.txt

# Create an integrity baseline for a directory
cargo run -- baseline ./protected-data ./baseline.json

# Verify the directory against the saved baseline
cargo run -- verify ./protected-data ./baseline.json

# Set the read-only flag on a regular file
cargo run -- freeze ./protected-data/important.txt

# Restore the file's previous writable state (only if it was writable before)
cargo run -- unfreeze ./protected-data/important.txt
```

For a release binary, use `target/release/mde` (Windows: `target/release/mde.exe`).

### Exit codes

- `0`: command completed; for verify, no differences found.
- `2`: integrity differences were detected.
- `64`: invalid command or arguments.
- Other non-zero: operational error.

### Safe baseline workflow

1. Review the directory and remove files that should not be monitored.
2. Create the baseline.
3. Move the manifest outside the monitored directory.
4. Restrict write access to the manifest and keep a protected backup.
5. Run verification on a schedule using your own approved task scheduler.
6. Investigate every reported difference before restoring files.

A baseline only tells you whether files differ from the saved reference. It does not prove that the original baseline was trustworthy.

## Planned development

See [docs/ROADMAP.md](docs/ROADMAP.md) for the staged implementation plan. Network enforcement, operating-system event monitoring, central management, signed policy updates and managed-device isolation are future milestones and must be separately tested before production use.

## Security reporting

Please do not publish exploitable vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
