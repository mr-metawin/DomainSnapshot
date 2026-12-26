# DomainSnapshot

Verifiable RDAP domain proofs powered by **Primus Labs zkTLS** (`@primuslabs/zktls-core-sdk` v0.3.9).

## Problem
Domain buyers routinely rely on screenshots from sellers (registrar dashboards, WHOIS/RDAP pages) to verify a domain's registrar, expiration date, and nameservers. Screenshots are trivial to edit and carry zero cryptographic weight.

## How It Works
1. **Enter a domain** (e.g. `example.com`, `primuslabs.xyz`).
2. **Canonical RDAP Discovery & SSRF Guard** (`lib/rdap.js`): Validates the FQDN, blocks IPs/internal hosts, and resolves the direct `200 OK` authoritative registry RDAP endpoint (e.g., `rdap.verisign.com`, `rdap.centralnic.com`).
3. **Primus zkTLS Attestation** (`lib/primus.js`): When `PRIMUS_APP_ID` and `PRIMUS_APP_SECRET` are configured, `PrimusCoreTLS` (`proxytls` mode) attests `$.ldhName`, `$.events`, `$.nameservers`, and `$.entities`, binding a deterministic SHA-256 `snapshotDigest` in `additionParams`.
4. **9-Point Fail-Closed Verifier**: Anyone can verify exported `.json` receipts offline/independently—recovering the pinned Primus ECDSA attestor (`0x5Ed3176045F68617B0958a61ac1868875C98C14d`) and rejecting any modified byte.

## Scope & Limitation
**DomainSnapshot does NOT prove that the seller owns or controls the domain.**
Public RDAP records redact registrant PII under GDPR/ICANN policy, and anyone can query a public RDAP server. DomainSnapshot proves what the authoritative RDAP server reported at a specific UTC timestamp. Always pair with a DNS TXT ownership challenge or escrow.

## Quickstart
```bash
npm install
cp .env.example .env   # Optional: add PRIMUS_APP_ID & PRIMUS_APP_SECRET for live zkTLS
npm test               # Run 5 automated test suites
npm start              # Start server at http://localhost:3000
```
