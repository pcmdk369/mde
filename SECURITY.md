# Security Policy

## Scope

PCMDK369 MDE is intended only for systems, accounts, networks and devices that the operator owns or is explicitly authorized to administer.

## Current release limitations

Version 0.1.0 is a local file-integrity and basic file-permission utility. It is not a complete endpoint security product. Do not rely on it as the only control protecting production data.

## Reporting a vulnerability

Do not publish secrets, personal data, exploit payloads or details that would enable attacks against real systems in a public issue. Contact the repository maintainer privately through GitHub's security advisory feature, if enabled, or the owner's established private contact channel.

Include:
- Affected version and operating system.
- Minimal steps to reproduce in an isolated test environment.
- Expected and observed behaviour.
- Potential impact.
- A suggested mitigation, if known.

## Security design requirements

- No unauthorized propagation or execution on other devices.
- No retaliation, destructive actions or remote interference with third-party systems.
- Least privilege by default.
- Signed updates before any future automatic update feature.
- Explicit authorization for managed-device isolation.
- Preserve audit evidence and provide safe recovery procedures.
