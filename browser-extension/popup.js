document.addEventListener("DOMContentLoaded", async () => {
  const srvIn = document.getElementById("srv");
  const keyIn = document.getElementById("key");
  const out = document.getElementById("out");

  chrome.storage.local.get(["aisec_srv", "aisec_key"], (res) => {
    if (res.aisec_srv) srvIn.value = res.aisec_srv;
    if (res.aisec_key) keyIn.value = res.aisec_key;
  });

  document.getElementById("btnXray").addEventListener("click", async () => {
    const srv = srvIn.value.trim().replace(/\/+$/, "");
    const key = keyIn.value.trim();
    chrome.storage.local.set({ aisec_srv: srv, aisec_key: key });

    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.url || !tab.url.startsWith("http")) {
      out.style.color = "#f87171";
      out.textContent = "Tab hiện tại không phải URL HTTP/HTTPS.";
      return;
    }
    out.style.color = "#38bdf8";
    out.textContent = "⏳ Đang gửi " + tab.url + " về " + srv + "...";
    try {
      const headers = { "Content-Type": "application/json" };
      if (key) headers["X-API-Key"] = key;
      const r = await fetch(srv + "/api/web-xray", {
        method: "POST",
        headers,
        body: JSON.stringify({ url: tab.url }),
      });
      const d = await r.json();
      if (!r.ok) {
        out.style.color = "#f87171";
        out.textContent = "❌ Lỗi (" + r.status + "): " + (d.detail || JSON.stringify(d));
        return;
      }
      out.style.color = "#4ade80";
      out.textContent =
        "✅ Web X-Ray hoàn tất!\n" +
        "Điểm Headers: " + d.header_score + "/100 (Grade " + d.header_grade + ")\n" +
        "TLS: " + (d.tls?.version || "N/A") + "\n" +
        "Báo cáo: " + d.report_folder;
    } catch (e) {
      out.style.color = "#f87171";
      out.textContent = "❌ Không kết nối được tới " + srv + ": " + e.message;
    }
  });
});
