"""
ai_labyrinth.py — AI Security Audit Platform v7.11.0
Active Cyber Deception (Cloudflare AI Labyrinth-inspired) for Nginx + CrowdSec Edge Nodes.

100% Defensive & Zero-GPU on Production:
  - Pre-generates a lightweight static HTML decoy maze (32-64 interlinked pages, ~100KB total)
    containing neutral technical prose (zero company/ERP data) and strict `noindex, nofollow`.
  - Produces a drop-in Nginx tarpit snippet (`ai-labyrinth-trap.conf`) with `limit_rate 2k;`
    that diverts scanner/bot recon paths (`/.env`, `/wp-login.php`, `/phpmyadmin`, `/actuator/env`)
    and invisible honeypot links into the infinite decoy maze.
  - Produces a Zero-False-Positive CrowdSec Scenario (`aisec-labyrinth-trap.yaml`) that auto-bans
    any IP walking >= 3 steps into the maze for 24h without ever impacting real users.
"""
import hashlib
import json
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

TOPICS = [
    ("Distributed Consensus & Raft Log Compaction", "In replicated state machines, log compaction snapshots committed entries to bound memory growth while preserving linearizable read guarantees across quorum partitions."),
    ("Deterministic Finite Automata in Packet Filtering", "High-throughput packet classifiers compile regular expressions into minimal DFA tables so each incoming byte transitions in O(1) time without catastrophic backtracking."),
    ("TLS 1.3 Key Schedule & HKDF Derivation", "Modern transport security separates handshake traffic secrets from application traffic secrets using HKDF-Extract and HKDF-Expand-Label over transcript hashes."),
    ("B-Tree Page Splits & Write-Ahead Logging", "Transactional storage engines append redo records to a sequential write-ahead log prior to flushing dirty B-Tree leaf pages, ensuring crash atomicity."),
    ("Adaptive Congestion Control in QUIC Streams", "Multiplexed UDP transports eliminate head-of-line blocking by isolating stream retransmission buffers while pacing packets against measured bottleneck bandwidth."),
    ("Zero-Copy Kernel Socket Splicing", "Reverse proxies minimize user-space memory copies by passing file descriptors directly between network socket buffers and page cache descriptors."),
    ("Merkle Tree Integrity Verification", "Content-addressed archives compute hierarchical SHA-256 digests so single-byte mutations invalidate the root commitment in logarithmic verification time."),
    ("Token Bucket Rate Shaping Algorithms", "Edge gateways smooth bursty ingress traffic by replenishing per-client token buckets at a steady rate while rejecting excess concurrency."),
]


def _make_slug(idx: int, salt: str) -> str:
    h = hashlib.sha256(f"{salt}:{idx}".encode("utf-8")).hexdigest()[:8]
    return f"ref-{idx:02d}-{h}"


def generate_labyrinth_bundle(
    out_dir: Path,
    maze_prefix: str = "/_archive-ref",
    page_count: int = 32,
    tarpit_rate: str = "2k",
    ban_duration: str = "24h",
) -> Dict[str, Any]:
    """Generate a complete, production-safe AI Labyrinth bundle (HTML maze + Nginx + CrowdSec + ZIP)."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    page_count = max(8, min(int(page_count or 32), 128))
    maze_prefix = "/" + (maze_prefix or "_archive-ref").strip().strip("/")
    salt = hashlib.sha256(f"aisec-labyrinth-{maze_prefix}".encode("utf-8")).hexdigest()[:12]

    out_dir.mkdir(parents=True, exist_ok=True)
    pack_dir = out_dir / "labyrinth_pack"
    html_dir = pack_dir / "www"
    nginx_dir = pack_dir / "nginx"
    cs_dir = pack_dir / "crowdsec"
    for d in (html_dir, nginx_dir, cs_dir):
        d.mkdir(parents=True, exist_ok=True)

    slugs = [_make_slug(i, salt) for i in range(1, page_count + 1)]
    entry_slug = slugs[0]

    # 1. Pre-generate interlinked static decoy HTML maze
    for idx, slug in enumerate(slugs):
        t_title, t_body = TOPICS[idx % len(TOPICS)]
        t2_title, t2_body = TOPICS[(idx + 3) % len(TOPICS)]
        # Link to 4 deterministic next nodes (forms a strongly connected infinite graph)
        next_links = [
            slugs[(idx + 1) % page_count],
            slugs[(idx + 5) % page_count],
            slugs[(idx + 11) % page_count],
            slugs[(idx + 17) % page_count],
        ]
        li_html = "\n".join(
            f'      <li><a href="{maze_prefix}/{ns}.html" rel="nofollow">Appendix {i + 1}: Technical Note {ns.upper()}</a></li>'
            for i, ns in enumerate(next_links)
        )
        html_doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="robots" content="noindex, nofollow, noarchive, nosnippet">
  <title>Archive Reference {slug.upper()} — {t_title}</title>
</head>
<body>
  <main>
    <h1>{t_title} (Document {slug.upper()})</h1>
    <p>{t_body}</p>
    <h2>Cross-Referenced Architecture Note: {t2_title}</h2>
    <p>{t2_body}</p>
    <nav aria-label="Related Technical Archives">
      <h3>Further Reading</h3>
      <ul>
{li_html}
      </ul>
    </nav>
  </main>
</body>
</html>
"""
        (html_dir / f"{slug}.html").write_text(html_doc, encoding="utf-8")

    # 2. Drop-in Nginx Tarpit & Honeypot Trap Snippet
    nginx_snippet = f"""# =============================================================================
# AI Labyrinth — Active Cyber Deception & Bot Tarpit Snippet (AI Security Audit v7.11.0)
# Deploy to: /etc/nginx/snippets/ai-labyrinth-trap.conf
# Static HTML maze path: /var/www/ai-labyrinth/
# Include inside server {{ listen 443 ... }} blocks on 10.7.0.5 & 10.7.0.21
# =============================================================================

# 1. Serve the pre-generated static decoy maze with gentle tarpit rate limiting
location ^~ {maze_prefix}/ {{
    alias /var/www/ai-labyrinth/;
    default_type text/html;
    limit_rate {tarpit_rate};
    limit_rate_after 512;
    add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
    add_header Cache-Control "no-store" always;
    access_log /var/log/nginx/labyrinth_trap.log combined;
    try_files $uri /{entry_slug}.html;
}}

# 2. Divert common automated scanner / AI-recon probes directly into the Labyrinth
#    (Instead of 403/404, bots receive valid 200 HTML decoy links and waste tokens/time)
location ~* ^/(\\.env|\\.git/config|wp-login\\.php|xmlrpc\\.php|phpmyadmin|actuator/env|vendor/phpunit|config\\.php\\.bak)$ {{
    access_log /var/log/nginx/labyrinth_trap.log combined;
    rewrite ^ {maze_prefix}/{entry_slug}.html last;
}}
"""
    (nginx_dir / "ai-labyrinth-trap.conf").write_text(nginx_snippet, encoding="utf-8")

    robots_snippet = (
        "# Add to robots.txt so legitimate search engines (Googlebot/Bingbot) never enter the trap:\n"
        "User-agent: *\n"
        f"Disallow: {maze_prefix}/\n"
    )
    (nginx_dir / "robots_labyrinth_addition.txt").write_text(robots_snippet, encoding="utf-8")

    honeypot_html_snippet = (
        "<!-- Optional invisible honeypot link (place once in footer; real users never see/click it) -->\n"
        f'<a href="{maze_prefix}/{entry_slug}.html" rel="nofollow" aria-hidden="true" tabindex="-1" '
        'style="position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden">Technical Archive Index</a>\n'
    )
    (nginx_dir / "invisible_honeypot_link.html").write_text(honeypot_html_snippet, encoding="utf-8")

    # 3. CrowdSec Acquisition + Zero-FP Auto-Ban Scenario
    cs_acquis = """# Append to /etc/crowdsec/acquis.d/ai-labyrinth.yaml
filenames:
  - /var/log/nginx/labyrinth_trap.log
labels:
  type: nginx
"""
    cs_scenario = f"""# Deploy to /etc/crowdsec/scenarios/aisec-labyrinth-trap.yaml
type: leaky
name: aisec/ai-labyrinth-trap
description: "Zero-FP Auto-Ban for misbehaving bots/AI scrapers walking into AI Labyrinth ({maze_prefix}/)"
filter: "evt.Meta.log_type == 'http_access-log' && evt.Parsed.request contains '{maze_prefix}/'"
leakspeed: "60s"
capacity: 2
groupby: evt.Meta.source_ip
blackhole: 10m
labels:
  service: http
  type: scan
  remediation: true
  ban_duration: "{ban_duration}"
"""
    (cs_dir / "acquis-ai-labyrinth.yaml").write_text(cs_acquis, encoding="utf-8")
    (cs_dir / "aisec-labyrinth-trap.yaml").write_text(cs_scenario, encoding="utf-8")

    # 4. Deployment Script (100% opt-in, operator runs manually on 10.7.0.5 / 10.7.0.21)
    deploy_sh = f"""#!/usr/bin/env bash
# Deploy AI Labyrinth Pack on Nginx + CrowdSec Node (10.7.0.5 / 10.7.0.21)
set -e
sudo mkdir -p /var/www/ai-labyrinth
sudo cp -r www/*.html /var/www/ai-labyrinth/
sudo chown -R www-data:www-data /var/www/ai-labyrinth
sudo cp nginx/ai-labyrinth-trap.conf /etc/nginx/snippets/ai-labyrinth-trap.conf
sudo mkdir -p /etc/crowdsec/acquis.d /etc/crowdsec/scenarios
sudo cp crowdsec/acquis-ai-labyrinth.yaml /etc/crowdsec/acquis.d/ai-labyrinth.yaml
sudo cp crowdsec/aisec-labyrinth-trap.yaml /etc/crowdsec/scenarios/aisec-labyrinth-trap.yaml
echo "[OK] Installed files. Now add 'include /etc/nginx/snippets/ai-labyrinth-trap.conf;' inside your server block,"
echo "     then run: sudo nginx -t && sudo systemctl reload nginx && sudo systemctl reload crowdsec"
"""
    (pack_dir / "deploy_on_nginx_node.sh").write_text(deploy_sh, encoding="utf-8")

    # 5. Package into a downloadable ZIP archive
    zip_path = out_dir / "ai_labyrinth_pack.zip"
    files_packed = 0
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for fp in sorted(pack_dir.rglob("*")):
            if fp.is_file():
                zf.write(fp, arcname=str(fp.relative_to(pack_dir)).replace("\\", "/"))
                files_packed += 1

    zip_kb = round(zip_path.stat().st_size / 1024.0, 1)
    md = [
        f"# 🌀 Gói Phòng Thủ Chủ Động AI Labyrinth (Active Cyber Deception — v7.11.0)",
        f"- **Thời điểm tạo:** `{ts}` | **Đường dẫn mê cung:** `{maze_prefix}/` | **Số trang mồi tĩnh:** `{page_count}` trang",
        f"- **Tốc độ giam chân (Tarpit):** `{tarpit_rate}/s` | **CrowdSec Auto-Ban:** `{ban_duration}` (0% khóa nhầm người thật)",
        f"- **Gói ZIP sẵn sàng triển khai:** `ai_labyrinth_pack.zip` (`{files_packed}` tệp, **`{zip_kb} KB`** — 0% tốn GPU/CPU trên Production)",
        "",
        "## 1. Cấu trúc Gói Triển Khai cho `10.7.0.5` & `10.7.0.21`",
        f"- `www/ref-01-*.html` .. `ref-{page_count:02d}-*.html`: Mê cung HTML tĩnh nối vòng vô tận, gắn `noindex, nofollow`, không chứa bất kỳ dữ liệu nội bộ nào.",
        "- `nginx/ai-labyrinth-trap.conf`: Snippet Nginx đẩy các request dò quét (`/.env`, `/wp-login.php`, `/phpmyadmin`, `/actuator/env`...) vào mê cung kèm `limit_rate`.",
        "- `crowdsec/aisec-labyrinth-trap.yaml`: Kịch bản CrowdSec tự động ban 24h bất kỳ IP nào đi quá 2 bước trong mê cung.",
        "- `deploy_on_nginx_node.sh`: Script cài đặt an toàn (operator tự chạy và `nginx -t` trước khi reload).",
        "",
        "## 2. Xem trước Snippet Nginx (`ai-labyrinth-trap.conf`)",
        "```nginx",
        nginx_snippet.strip(),
        "```",
        "",
        "## 3. Xem trước Kịch bản CrowdSec (`aisec-labyrinth-trap.yaml`)",
        "```yaml",
        cs_scenario.strip(),
        "```",
    ]
    md_text = "\n".join(md)
    (out_dir / "17_ai_labyrinth_deception.md").write_text(md_text, encoding="utf-8")
    (out_dir / "17_ai_labyrinth_deception.json").write_text(
        json.dumps(
            {
                "timestamp": ts,
                "maze_prefix": maze_prefix,
                "page_count": page_count,
                "tarpit_rate": tarpit_rate,
                "ban_duration": ban_duration,
                "entry_url": f"{maze_prefix}/{entry_slug}.html",
                "files_packed": files_packed,
                "zip_kb": zip_kb,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return {
        "ok": True,
        "timestamp": ts,
        "report_folder": out_dir.name,
        "maze_prefix": maze_prefix,
        "page_count": page_count,
        "tarpit_rate": tarpit_rate,
        "ban_duration": ban_duration,
        "entry_url": f"{maze_prefix}/{entry_slug}.html",
        "files_packed": files_packed,
        "zip_kb": zip_kb,
        "zip_filename": "ai_labyrinth_pack.zip",
        "markdown": md_text,
    }
