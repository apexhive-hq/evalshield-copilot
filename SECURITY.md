# Security Policy

## Supported Versions

Security updates are maintained for the current release series (`3.0.x`).

## Reporting a Vulnerability

If you discover a security vulnerability in `evalshield-copilot`, please report it privately to:

- **Email:** `apexhive.hq@proton.me`

Please include a clear description of the issue, reproduction steps, and affected component (`packages/core`, `packages/journal`, `apps/cli`, `apps/web`, `storefront`, or `deploy/cloudflare-byo`). Do not open public GitHub issues for unpatched security vulnerabilities.

## Security Architecture Notes

- **Strictly Read-Only Risk Engine:** No broker trading API keys or order execution hooks.
- **SSRF & Network Safety:** HTTPS-only BYO RSS/feed validation with private/loopback/metadata IPv4, IPv6, and IPv4-mapped IPv6 blocking plus DNS pinning.
- **Local Server & Storefront Hardening:** Loopback-first binding (`127.0.0.1`), optional `EVALSHIELD_LOCAL_TOKEN` auth, fail-closed BYO webhook verification, Durable Object anti-replay tx locks (`TxClaimLockDO`), `ALLOWED_ORIGINS` CORS, and CSP / `X-Frame-Options` / `nosniff` security headers on API and static assets.
