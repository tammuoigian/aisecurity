---
id: tls-pqc-cryptography
name: TLS, Cipher Suites & PQC/CBOM Cryptography
description: Audit TLS 1.0/1.1 deprecation, weak ciphers, certificate expiry, HSTS, and post-quantum readiness (CBOM).
stacks: [nginx, haproxy, tls]
mitre_attack: [T1040, T1557, T1600]
mitre_d3fend: [D3-ET, D3-KM]
nist_csf: [PR.DS-02, ID.AM-02]
asvs_focus: [V6, V9]
triggers: [tls, ssl, cipher, hsts, cert, pqc, cbom]
---
# Defensive Audit Skill: TLS Cross-Chain, Cipher Hygiene & CBOM/PQC Readiness
- **Triggers:** `07c_osint_domain_tls_hygiene.md`, `ssl_protocols`, CBOM/PQC reports, `.pem`/`.crt`.
- **Static Checklist:**
  1. Reject `TLSv1.0` and `TLSv1.1`; enforce `TLSv1.2` + `TLSv1.3` with AEAD GCM/ChaCha20 ciphers and `ssl_session_tickets off`.
  2. Verify full certificate chain depth >= 3 for Android/iOS cross-chain compatibility and > 30 days validity.
  3. Enforce `Strict-Transport-Security` (HSTS) with `max-age>=31536000`.
  4. Audit CBOM for deprecated primitives (MD5, SHA-1, 3DES, RC4, RSA-1024) and plan NIST PQC migration (ML-KEM / ML-DSA).
- **Evidence Required:** Live TLS handshake cipher output or CBOM PQC Score artifact.
