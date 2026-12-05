# ce-signatures — Public Cryptographic Document Signature & Timestamp Ledger

Public cryptographic verification ledger for agreements, NDAs, and engineering contracts signed by **Leif Adamec Rydenfalk (ce-net, Sweden · Org 071231-7791 · VAT SE071231779101)**.

## Why this repository exists
Private contract PDFs are kept confidential between the signing parties. This public ledger publishes **zero private client PII**, while publishing **four independent, court-verifiable cryptographic proofs** for every executed document:

1. **SHA-256 Content Hash** (`document.sha256`) — binds the proof to the exact byte-for-byte executed PDF.
2. **Ed25519 Digital Signature** (`document.pdf.ed25519.sig`) — verifiable against Leif's published public key in [`keys/leif-rydenfalk-ed25519.pub`](keys/leif-rydenfalk-ed25519.pub).
3. **Independent Third-Party RFC 3161 Trusted Timestamps** (`digicert.tsr` + `freetsa.tsr`) — cryptographically signed by independent Time Stamping Authorities (DigiCert & FreeTSA), admissible under EU eIDAS, Swedish law, and US ESIGN/UETA to prove the exact document existed at that UTC second and cannot be backdated or altered.
4. **Bitcoin Blockchain Ledger Anchor** (`document.pdf.ots`) — OpenTimestamps commitment anchoring the exact SHA-256 digest into the immutable Bitcoin blockchain.

## Independent Verification (1 command)
Any court, lawyer, or counterparty holding the executed PDF can verify all proofs independently:

```bash
./proofs/<proof-dir>/verify.sh /path/to/executed.pdf
```
