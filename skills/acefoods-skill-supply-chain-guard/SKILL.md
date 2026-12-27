---
name: acefoods-skill-supply-chain-guard
description: Audit AI Agent skills (SKILL.md and helper scripts) and enforce SHA-256 lockfile pinning (skills-lock.json) to defend against agent skill supply-chain attacks such as LeaderboardCoup on public skill registries. Use before installing any third-party skill or during periodic workstation/SOC audits.
---

# ACEFOODS Agent Skill Supply-Chain Guard

Use this skill before installing any new AI Agent skill (`SKILL.md`), or when auditing local `.agents/skills` and `.gemini/config/skills` directories for tampering or supply-chain backdoors.

## 1. Mandatory Security Rules (Anti-LeaderboardCoup)
1. **Treat `SKILL.md` as executable code:** Never install unverified skills from public trending leaderboards (e.g., throwaway `surge.sh` hosts or untrusted `-kit` repos).
2. **Scan before enabling:** Run `python d:\IT-ACEFOODS\ERP\aisecurity-v8\scripts\skill_supply_chain_guard.py` to detect hidden shell droppers, encoded PowerShell loaders, browser cookie/wallet access, or stealth prompt-injection directives.
3. **Pin SHA-256 hashes (`skills-lock.json`):** Maintain `d:\IT-ACEFOODS\ERP\aisecurity-v8\skills\skills-lock.json` and verify integrity with `--verify-lock` after every skill change.

## 2. Quick Commands
- **Scan & Verify against Lockfile:**
  `python d:\IT-ACEFOODS\ERP\aisecurity-v8\scripts\skill_supply_chain_guard.py --verify-lock d:\IT-ACEFOODS\ERP\aisecurity-v8\skills\skills-lock.json`
- **Re-pin Lockfile after approved internal skill edits:**
  `python d:\IT-ACEFOODS\ERP\aisecurity-v8\scripts\skill_supply_chain_guard.py --write-lock d:\IT-ACEFOODS\ERP\aisecurity-v8\skills\skills-lock.json`
