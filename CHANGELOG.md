# Changelog

All notable changes to this project will be documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

Per-version release notes for tagged releases are published on the [GitHub Releases page](https://github.com/WYRE-AI/roboshadow-mcp/releases) - `semantic-release` generates them from commit history at release time.

## [Unreleased]

### Security

- Bump vite to 7.3.8 (via vitest ^3.2.4) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).

### Changed

- **Docker image now runs on Node.js 26 (`node:26-alpine`); Node.js 22 is the minimum.** Node.js 20 reached end of life on 2026-04-30. This releases the Node 26 base image bump merged in #6.
- Release images are now signed with cosign keyless signing (Sigstore, GitHub OIDC), by digest. The release workflow pin moves to `WYRE-AI/reusable-workflows@4c8ca03`, and the caller grants `actions: read` where it was missing. See "Verifying the image" in the README.

### Fixed

- **The HTTP transport no longer exits on a malformed request (WYREAI-741).** The request
  target was parsed against the client-supplied `Host` header, and a value that does not parse
  (or a target such as `//`) threw inside the request listener before authentication. The
  target is now parsed against a fixed base, so `Host` is no longer consulted, and a target
  that still cannot be parsed gets a `400` JSON response while the server keeps running.

### Added

- Initial v1 release: 40 read-only tools covering every GET operation in RoboShadow's Rubicon Platform Data API (endpoint security - antivirus, Windows Defender, firewall; asset/hardware inventory; applications; users; vulnerabilities; remediation status). The published spec defines no write/create/update/delete endpoint for organisation data anywhere - the only non-GET operation in the entire spec is the vendor's own bearer-token-refresh exchange (`POST /identity/bearertoken`), which this connector calls internally to keep its access token fresh and never exposes as a tool. Authenticates with a RoboShadow Refresh Token (Reports -> API Token in the portal), exchanged internally for a short-lived Bearer Token before each call. See README's Scope and Authentication sections for the full two-tier confidence split.
