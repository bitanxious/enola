# Security Policy

## Scope and Security Boundaries

Enola H. is designed for deployment across untrusted WAN links and multi-node storage topologies:

- **Transport Authentication:** WAN `ENOBUS` connections use pinned Ed25519 certificates over TLS 1.3 (`rustls`). Local IPC uses `0600` Unix domain sockets with peer UID verification.
- **Role Isolation:** Remote peers are restricted by role and capability masks. `RelayEdge` peers are bound to origins matching their authenticated key.
- **Key and Credential Handling:** Node private keys enforce `0600` permissions on disk. Remote object-store credentials load from environment variables rather than configuration files.
- **Memory Safety:** Unsafe code is forbidden across all core crates (`kernel`, `bus`, `store`, `enola`, `codec`, `media`). Audited SIMD intrinsics are isolated inside `src/codec/simd` and differential-tested against scalar code.

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities. Report suspected vulnerabilities privately through GitHub Security Advisories (or directly to the repository maintainers) with:

- Affected crate, file, or protocol boundary
- Minimal reproduction steps or proof-of-concept input
- Impact assessment (crash, memory corruption, privilege escalation, data loss, or denial of service)

Reports will be acknowledged and triaged prior to public disclosure.
