// Utility formatters and API helpers for Allenit流量分析系统

window.NFUtils = {
  getToken() {
    return localStorage.getItem("nf_auth_token") || "";
  },
  setToken(token) {
    if (token) localStorage.setItem("nf_auth_token", token);
    else localStorage.removeItem("nf_auth_token");
  },

  formatBps(bps) {
    if (bps == null || isNaN(bps)) return "0 bps";
    if (bps >= 1e9) return (bps / 1e9).toFixed(2) + " Gbps";
    if (bps >= 1e6) return (bps / 1e6).toFixed(2) + " Mbps";
    if (bps >= 1e3) return (bps / 1e3).toFixed(1) + " Kbps";
    return Math.round(bps) + " bps";
  },

  formatBytes(bytes) {
    if (bytes == null || isNaN(bytes)) return "0 B";
    if (bytes >= 1024 ** 4) return (bytes / 1024 ** 4).toFixed(2) + " TB";
    if (bytes >= 1024 ** 3) return (bytes / 1024 ** 3).toFixed(2) + " GB";
    if (bytes >= 1024 ** 2) return (bytes / 1024 ** 2).toFixed(2) + " MB";
    if (bytes >= 1024) return (bytes / 1024).toFixed(1) + " KB";
    return bytes + " B";
  },

  formatPps(pps) {
    if (pps == null || isNaN(pps)) return "0 pps";
    if (pps >= 1e6) return (pps / 1e6).toFixed(2) + " Mpps";
    if (pps >= 1e3) return (pps / 1e3).toFixed(1) + " Kpps";
    return Number(pps).toFixed(1) + " pps";
  },

  formatNum(n) {
    if (n == null) return "0";
    return Number(n).toLocaleString();
  },

  formatTime(ts) {
    if (!ts) return "-";
    const d = new Date(ts * 1000);
    const pad = (x) => String(x).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  },

  formatShortTime(ts) {
    if (!ts) return "";
    const d = new Date(ts * 1000);
    const pad = (x) => String(x).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  },

  async apiFetch(url, options = {}) {
    const token = window.NFUtils.getToken();
    const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
    if (token) headers["X-Auth-Token"] = token;
    const res = await fetch(url, { ...options, headers });
    if (res.status === 401 && !url.includes("/api/auth/login")) {
      window.NFUtils.setToken("");
      window.dispatchEvent(new Event("nf-unauthorized"));
      throw new Error("未登录或会话已过期，请重新登录");
    }
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const err = await res.json();
        if (err.error) msg = err.error;
      } catch (_) {}
      throw new Error(msg);
    }
    return res.json();
  },

  async downloadFile(url, filename) {
    const token = window.NFUtils.getToken();
    const headers = token ? { "X-Auth-Token": token } : {};
    const res = await fetch(url, { headers });
    if (!res.ok) throw new Error(`下载失败: HTTP ${res.status}`);
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  },

  async openHtmlReport(url) {
    const token = window.NFUtils.getToken();
    const headers = token ? { "X-Auth-Token": token } : {};
    const res = await fetch(url, { headers });
    if (!res.ok) throw new Error(`报告生成失败: HTTP ${res.status}`);
    const htmlText = await res.text();
    const w = window.open("", "_blank");
    if (w) {
      w.document.open();
      w.document.write(htmlText);
      w.document.close();
    }
  },
};
