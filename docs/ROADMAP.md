# PCMDK369 MDE — Engineering Roadmap

## Release 0.1.0 — Local MVP

Implemented:
- Rust command-line application.
- SHA-256 file inspection.
- JSON directory integrity baseline.
- Detection of modified, missing and new files.
- Reversible read-only flag for a regular file.
- Offline runtime operation.
- Unit tests and continuous integration.

## Release 0.2 — Reliability and policy

- Structured configuration with schema validation.
- Atomic manifest writes.
- Optional signed manifests and verification keys.
- Exclusion rules with safe defaults.
- Better handling of permission errors and special files.
- Cross-platform integration tests.

## Release 0.3 — Local monitoring

- Native filesystem event monitoring.
- Bounded event queue and local audit log.
- Rate-limited alerts.
- No destructive remediation.
- Resource and performance measurements.

## Release 0.4 — Managed endpoint controls

- Explicit device enrollment and owner authorization.
- Signed local policies.
- Reversible quarantine for managed files.
- Device-local emergency recovery.
- Offline policy cache and safe expiry rules.

## Release 0.5 — Transfer protection gateway

- Server-side gateway integration.
- Authentication and authorization before data release.
- Transfer size/rate limits and audit events.
- Deny-by-default rules for sensitive resources.
- Integration tests proving that blocked data is not sent.

## Release 0.6 — Central management

- Authenticated agent-to-controller protocol.
- Mutual TLS and device identity.
- Signed policy distribution.
- Offline event buffering and later synchronization.
- Central dashboard and incident reports.

## Production-readiness gate

No release should be described as production-ready until it has:
- Threat modelling and independent security review.
- Cross-platform build and integration tests.
- Failure-mode and false-positive testing.
- Signed release artifacts and reproducible build guidance.
- Backup/restore drills.
- Documented resource usage and measured latency.
- A clear administrator override and audit trail.

## Non-goals

- Infecting or silently installing on a remote device.
- Freezing or damaging an attacker's personal computer.
- Destroying files or retaliating against external systems.
- Claiming a fixed nanosecond response guarantee.
