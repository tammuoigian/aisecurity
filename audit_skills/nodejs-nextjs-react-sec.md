---
id: nodejs-nextjs-react-sec
name: Node.js, Next.js & React Security Audit
description: Audit SSRF, XSS, prototype pollution, source-map exposure, API routes, and npm supply chain.
stacks: [nodejs, nextjs, react, typescript]
mitre_attack: [T1190, T1059.007, T1195.002]
mitre_d3fend: [D3-SICA, D3-SCV, D3-OFC]
nist_csf: [PR.PS-02, ID.RA-01]
asvs_focus: [V5, V12, V14]
triggers: [node, nextjs, react, npm, xss, ssrf, demo.acefoods.vn]
---
# Defensive Audit Skill: Node.js, Next.js & React Frontend/SSR Security
- **Triggers:** `package.json`, `next.config.*`, `tsconfig.json`, React/Express/Next.js repos.
- **Static Checklist:**
  1. Audit `package.json` lifecycle scripts (`preinstall`/`postinstall`) for supply-chain tampering and pin lockfiles (`package-lock.json`/`pnpm-lock.yaml`).
  2. Check for unsafe HTML sinks (`dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function`) and missing CSP/SameSite/HttpOnly cookies.
  3. Verify Server Actions / API routes enforce authentication and object-level authorization (IDOR/BOLA).
  4. Ensure no secrets (`NEXT_PUBLIC_*`) expose private API keys or DB credentials to the client bundle.
- **Evidence Required:** Exact `File:Line` + Gitleaks/Semgrep/AI Supply-Chain receipt.
