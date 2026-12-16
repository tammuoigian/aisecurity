# Defensive Audit Skill: Node.js, Next.js & React Frontend/SSR Security
- **Triggers:** `package.json`, `next.config.*`, `tsconfig.json`, React/Express/Next.js repos.
- **Static Checklist:**
  1. Audit `package.json` lifecycle scripts (`preinstall`/`postinstall`) for supply-chain tampering and pin lockfiles (`package-lock.json`/`pnpm-lock.yaml`).
  2. Check for unsafe HTML sinks (`dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function`) and missing CSP/SameSite/HttpOnly cookies.
  3. Verify Server Actions / API routes enforce authentication and object-level authorization (IDOR/BOLA).
  4. Ensure no secrets (`NEXT_PUBLIC_*`) expose private API keys or DB credentials to the client bundle.
- **Evidence Required:** Exact `File:Line` + Gitleaks/Semgrep/AI Supply-Chain receipt.
