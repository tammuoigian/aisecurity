---
id: owasp-llm-mcp
name: OWASP LLM Top 10 (2025) & MCP Security
description: Guard against prompt injection (LLM01), system prompt/key leak (LLM07), excessive agency, and unsafe MCP tools.
stacks: [mcp, ai, llm, python]
mitre_attack: [T1059, T1552.001]
mitre_atlas: [AML.T0051, AML.T0056, AML.T0043]
mitre_d3fend: [D3-SICA, D3-AM]
nist_csf: [GV.RM-01, PR.DS-01, DE.AE-02]
asvs_focus: [V5, V6, V14]
triggers: [llm, prompt injection, mcp, rag, ai, system prompt, ollama]
---
# OWASP LLM Top 10 & Agentic MCP Security Audit Skill

## Mục tiêu kiểm toán
Đảm bảo các ứng dụng AI nội bộ, RAG pipeline và MCP Server tuân thủ nguyên tắc Zero Source-Code Leakage và Autonomy-with-Brakes.

## Điểm kiểm tra trọng yếu (Defensive Checklist)
1. **LLM01 — Prompt Injection & Indirect Injection (V13.2):** Tách biệt system prompt với dữ liệu người dùng/tài liệu RAG; lọc nội dung không tin cậy trước khi gọi tool.
2. **LLM02 — Sensitive Information Disclosure (V7.2):** Không đưa secret/PII/mã nguồn nội bộ ra API đám mây bên ngoài (bắt buộc Ollama on-premise hoặc redact trước khi gửi).
3. **LLM06 — Excessive Agency / MCP Tool Poisoning (V4.1, V13.2):** Áp dụng allowlist tool, cấm shell execution tùy ý, bắt buộc RoE Policy Gate và xác nhận con người (Human-in-the-Loop) cho thao tác ghi/xóa.
4. **MCP Transport & Auth Hygiene (V2.1, V9.1):** Bảo vệ MCP HTTP endpoint bằng API Key mạnh (`X-API-Key`), bind `127.0.0.1` hoặc mạng nội bộ tin cậy.
5. **Supply Chain & Model Provenance (V12.1):** Kiểm tra nguồn gốc model/weights và thư viện Python/Node trong `requirements.txt` / `package.json`.
