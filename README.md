# ce-signatures — Public Cryptographic Document Signature & Timestamp Ledger

Public cryptographic verification ledger and browser PDF signing studio for agreements, NDAs, and engineering contracts signed by **Leif Adamec Rydenfalk (ce-net, Sweden · Org 071231-7791 · VAT SE071231779101)**.

## Why this repository exists
Private contract PDFs are kept confidential between the signing parties. This public ledger publishes **zero private client PII**, while publishing **four independent, court-verifiable cryptographic proofs** for every executed document:

1. **SHA-256 Content Hash** (`document.sha256`) — binds the proof to the exact byte-for-byte executed PDF.
2. **Ed25519 Digital Signature** (`document.pdf.ed25519.sig`) — verifiable against Leif's published public key in [`keys/leif-rydenfalk-ed25519.pub`](keys/leif-rydenfalk-ed25519.pub).
3. **Independent Third-Party RFC 3161 Trusted Timestamps** (`digicert.tsr` + `freetsa.tsr`) — cryptographically signed by independent Time Stamping Authorities (DigiCert & FreeTSA), admissible under EU eIDAS, Swedish law, and US ESIGN/UETA to prove the exact document existed at that UTC second and cannot be backdated or altered.
4. **Bitcoin Blockchain Ledger Anchor** (`document.pdf.ots`) — OpenTimestamps commitment anchoring the exact SHA-256 digest into the immutable Bitcoin blockchain.

## Browser Signing & Verification Studio (`ce-sign-web`)

Run locally on `http://127.0.0.1:8895` via the `ce-sign-web` CLI or `ce-sign-web.service` systemd user service:

```bash
ce-sign-web status          # check systemd user service + /api/health
ce-sign-web url             # print live URL (http://127.0.0.1:8895)
ce-sign-web verify doc.pdf  # verify any PDF against the ledger from CLI
```

- **Sign PDF tab**: Drag-drop any PDF, navigate pages, draw a handwritten signature on a smooth canvas or click **Use saved signature**, drag & resize onto any page with auto-date, and click **Sign & Anchor to Crypto Ledger** to embed the signature + proof footer + metadata, sign with Ed25519, obtain DigiCert + FreeTSA RFC 3161 timestamps, anchor to Bitcoin OpenTimestamps, push the proof directory to GitHub, and download the signed PDF.
- **Verify PDF tab**: Drop any PDF to instantly verify SHA-256 + Ed25519 + RFC 3161 TSA + Bitcoin OTS against the public ledger (`GREEN VERIFIED` or `RED TAMPERED`).

## Independent Verification (1 command)
Any court, lawyer, or counterparty holding the executed PDF can verify all proofs independently:

```bash
./proofs/<proof-dir>/verify.sh /path/to/executed.pdf
```
