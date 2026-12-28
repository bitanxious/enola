# Security Policy

## Scope and Security Boundaries

Enola H. is designed for deployment across untrusted WAN links and multi-node storage topologies:

- **Pinned Identity and Transport:** WAN `ENOBUS` connections use Ed25519 self-signed certificates with pinned public-key verification over TLS 1.3 (`rustls`). Local IPC uses `0600` Unix domain sockets with peer UID verification.
- **Least-Privilege Roles and Revocation:** Remote peers bind strictly to configured roles (`admin`, `module`, `relayEdge`, `relayHub`, `storagePeer`) and capability bitmasks. `RelayEdge` peers can only emit origins matching their authenticated key, and live revocation cancels active sessions immediately.
- **Resource and Protocol Hardening:** Node private keys reject group or world permissions (`0600` required), remote object-store credentials and API tokens load from environment variables rather than configuration files, storage object handlers enforce immutable prefix allowlists, and mTLS handshakes, connections, streams, uploads, and zstd frames all run under strict concurrency and byte ceilings.
- **Memory Safety:** `#![forbid(unsafe_code)]` is enforced across `kernel`, `bus`, `store`, `enola`, `codec`, and `media`. Audited SIMD intrinsics are isolated inside the `src/codec/simd` leaf crate and differential-tested bit-for-bit against scalar implementations.

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities. Report suspected vulnerabilities privately through GitHub Security Advisories (or directly to the repository maintainers) with:

- Affected crate, file, or protocol boundary
- Minimal reproduction steps or proof-of-concept input
- Impact assessment (crash, memory corruption, privilege escalation, data loss, or denial of service)

Reports will be acknowledged and triaged prior to public disclosure.
