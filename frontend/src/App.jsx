const { useState, useEffect, useCallback } = React;
const { TrafficTrendChart, DonutChart, TopologyGraph } = window.NFCharts;
const { NpmQosPage, ThreatIntelSoarPage, AssetsCloudPage, GovernancePage } = window.NFEnterprisePages;
const { ProtocolAnalysisPage, TcpDiagnosticsPage, HostProfilePage, FlowSqlPage } = window.NFDeepPages;
const { UserRbacPage, OtherAuthPage, SystemUpdatePage } = window.NFSettingsPages;
const {
  formatBps,
  formatBytes,
  formatPps,
  formatNum,
  formatTime,
  apiFetch,
  setToken,
} = window.NFUtils;

const TIME_RANGES = [
  { key: "15m", label: "15 分钟" },
  { key: "1h", label: "1 小时" },
  { key: "6h", label: "6 小时" },
  { key: "24h", label: "24 小时" },
];

const SEVERITY_BADGE = {
  critical: { cls: "badge-rose", label: "严重 CRITICAL" },
  high: { cls: "badge-amber", label: "高危 HIGH" },
  medium: { cls: "badge-blue", label: "中危 MEDIUM" },
  low: { cls: "badge-slate", label: "低危 LOW" },
};

const DIR_BADGE = {
  INBOUND: { cls: "badge-emerald", label: "INBOUND ↓" },
  OUTBOUND: { cls: "badge-cyan", label: "OUTBOUND ↑" },
  "EAST-WEST": { cls: "badge-purple", label: "EAST-WEST ↔" },
  TRANSIT: { cls: "badge-slate", label: "TRANSIT" },
};

function App() {
  const [page, setPage] = useState("overview");
  const [range, setRange] = useState("1h");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [collector, setCollector] = useState(null);
  const [openAlertsCount, setOpenAlertsCount] = useState(0);
  const [hasUpdate, setHasUpdate] = useState(false);
  const [user, setUser] = useState({ username: "admin", role: "admin", display_name: "系统管理员", department: "网络与安全部" });
  const [loggedOut, setLoggedOut] = useState(!window.NFUtils.getToken());
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);
  const [showProfileModal, setShowProfileModal] = useState(false);
  const [showPasswordModal, setShowPasswordModal] = useState(false);
  const [profileForm, setProfileForm] = useState({ display_name: "", department: "" });
  const [pwForm, setPwForm] = useState({ old_password: "", new_password: "", confirm_password: "" });
  const [loginForm, setLoginForm] = useState({ username: "admin", password: "" });
  const [toast, setToast] = useState(null);
  const [flowPreset, setFlowPreset] = useState(null);
  const [profileIp, setProfileIp] = useState("");

  const showToast = useCallback((msg) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3500);
  }, []);

  const loadGlobalStatus = useCallback(async () => {
    try {
      const [col, al, me, upd] = await Promise.all([
        apiFetch("/api/collector/status"),
        apiFetch("/api/alerts?status=open"),
        apiFetch("/api/auth/me"),
        apiFetch("/api/system/update-status"),
      ]);
      setCollector(col);
      setOpenAlertsCount(al.counts ? al.counts.open : 0);
      setUser(me);
      setHasUpdate(Boolean(upd && upd.has_update));
    } catch (_) {}
  }, []);

  useEffect(() => {
    const onUnauth = () => setLoggedOut(true);
    window.addEventListener("nf-unauthorized", onUnauth);
    return () => window.removeEventListener("nf-unauthorized", onUnauth);
  }, []);

  useEffect(() => {
    if (loggedOut) return;
    loadGlobalStatus();
    const timer = setInterval(loadGlobalStatus, 5000);
    return () => clearInterval(timer);
  }, [loadGlobalStatus, loggedOut]);

  const doLogin = async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/auth/login", { method: "POST", body: JSON.stringify(loginForm) });
      setToken(res.token);
      setUser(res);
      setLoggedOut(false);
      setLoginForm({ username: res.username, password: "" });
      showToast(`欢迎回来，${res.display_name}`);
      loadGlobalStatus();
    } catch (err) {
      showToast("登录失败: " + err.message);
    }
  };

  const doLogout = async () => {
    setAccountMenuOpen(false);
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch (_) {}
    setToken("");
    setLoggedOut(true);
    setLoginForm({ username: user.username || "admin", password: "" });
  };

  const openProfile = () => {
    setAccountMenuOpen(false);
    setProfileForm({ display_name: user.display_name || "", department: user.department || "基础架构与安全部" });
    setShowProfileModal(true);
  };

  const saveProfile = async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/auth/profile", { method: "PATCH", body: JSON.stringify(profileForm) });
      setUser((prev) => ({ ...prev, display_name: res.display_name, department: res.department }));
      setShowProfileModal(false);
      showToast("个人中心资料已更新");
    } catch (err) {
      showToast("更新失败: " + err.message);
    }
  };

  const submitChangePassword = async (e) => {
    e.preventDefault();
    if (pwForm.new_password !== pwForm.confirm_password) {
      showToast("两次输入的新密码不一致");
      return;
    }
    try {
      await apiFetch("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ old_password: pwForm.old_password, new_password: pwForm.new_password }),
      });
      setShowPasswordModal(false);
      setPwForm({ old_password: "", new_password: "", confirm_password: "" });
      showToast("密码修改成功，下次登录请使用新密码");
    } catch (err) {
      showToast("修改失败: " + err.message);
    }
  };

  const drillToFlows = (preset) => {
    setFlowPreset({ ...preset, _ts: Date.now() });
    setPage("flows");
  };

  const navGroups = [
    {
      label: "深度流量分析 (科来 / Kentik)",
      items: [
        { id: "overview", label: "流量总览", icon: "📊" },
        { id: "protocol", label: "协议树与域矩阵", icon: "🌲" },
        { id: "tcp", label: "TCP诊断与会话还原", icon: "🔬" },
        { id: "host", label: "主机行为画像", icon: "🕵️" },
        { id: "top", label: "Top 排行分析", icon: "🏆" },
        { id: "flows", label: "全流量与 PCAP", icon: "🔍" },
        { id: "sql", label: "SQL 高级狩猎台", icon: "💻" },
      ],
    },
    {
      label: "拓扑、性能与安全 (NPMD / NDR)",
      items: [
        { id: "topology", label: "通信拓扑视图", icon: "🕸️" },
        { id: "npm", label: "性能与 QoS (NPM)", icon: "⚡" },
        { id: "alerts", label: "安全威胁与告警", icon: "🛡️", badge: openAlertsCount },
        { id: "intel", label: "威胁情报与封禁", icon: "🧬" },
      ],
    },
    {
      label: "资产、采集与治理",
      items: [
        { id: "assets", label: "资产与云流日志", icon: "📦" },
        { id: "devices", label: "探针与 SQLite 存储", icon: "🖥️" },
        { id: "governance", label: "推送、报表与审计", icon: "📢" },
      ],
    },
    {
      label: "系统设置",
      items: [
        { id: "users_rbac", label: "用户权限", icon: "👥" },
        { id: "external_auth", label: "其他鉴权", icon: "🔑" },
        { id: "system_update", label: "系统更新", icon: "🔄", badge: hasUpdate ? "NEW" : 0 },
      ],
    },
  ];

  const allNav = navGroups.flatMap((g) => g.items);
  const pageTitle = allNav.find((n) => n.id === page)?.label || "流量总览";

  if (loggedOut) {
    return (
      <div className="login-screen">
        <div className="login-center">
          <div className="modal-box" style={{ width: 410 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 16 }}>
              <div className="brand-logo">AL</div>
              <div>
                <div className="brand-title">Allenit流量分析系统</div>
                <div className="brand-sub">企业级全流量分析与 NDR / NPMD 平台</div>
              </div>
            </div>
            <form onSubmit={doLogin}>
              <div className="form-group">
                <label>登录账号</label>
                <input className="input" required value={loginForm.username} onChange={(e) => setLoginForm({ ...loginForm, username: e.target.value })} placeholder="admin / secops / viewer" />
              </div>
              <div className="form-group">
                <label>登录密码</label>
                <input className="input" type="password" required value={loginForm.password} onChange={(e) => setLoginForm({ ...loginForm, password: e.target.value })} placeholder="请输入密码" />
              </div>
              <button type="submit" className="btn btn-primary" style={{ width: "100%", justifyContent: "center", padding: "9px 12px" }}>
                登录系统
              </button>
            </form>
            <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid #1e293b", fontSize: 11, color: "#64748b" }}>
              请使用管理员分配的账号密码登录
            </div>
          </div>
        </div>
        <footer className="app-footer">
          <span>
            Allenit流量分析系统 · 版权所有{" "}
            <a href="https://allenit.top" target="_blank" rel="noreferrer" className="footer-link">
              Allenit信息小站
            </a>
          </span>
        </footer>
        {toast && <div className="toast">{toast}</div>}
      </div>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-logo">AL</div>
          <div>
            <div className="brand-title">Allenit流量分析系统</div>
            <div className="brand-sub">NTA / NDR / NPMD</div>
          </div>
        </div>

        <nav className="nav-section">
          {navGroups.map((grp) => (
            <div key={grp.label}>
              <div className="nav-label">{grp.label}</div>
              {grp.items.map((item) => (
                <div
                  key={item.id}
                  className={`nav-item ${page === item.id ? "active" : ""}`}
                  onClick={() => setPage(item.id)}
                >
                  <div className="nav-item-left">
                    <span>{item.icon}</span>
                    <span>{item.label}</span>
                  </div>
                  {Boolean(item.badge) && <span className="nav-badge">{item.badge}</span>}
                </div>
              ))}
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="status-row">
            <span>
              <span className={`dot ${collector?.sniffer_active?.length > 0 ? "green" : "amber"}`} />
              本机网卡抓包
            </span>
            <span className="mono">{collector?.sniffer_active?.length > 0 ? collector.sniffer_active.join(",") : "未开启"}</span>
          </div>
          <div className="status-row">
            <span>
              <span className={`dot ${collector?.udp_running ? "green" : "amber"}`} />
              NF v5/v9/IPFIX :{collector?.udp_port || 2055}
            </span>
            <span className="mono">{collector?.udp_running ? "LISTEN" : "OFF"}</span>
          </div>
          <div className="status-row">
            <span>
              <span className={`dot ${collector?.sflow_running ? "green" : "amber"}`} />
              sFlow v5 (DPI) :{collector?.sflow_port || 6343}
            </span>
            <span className="mono">{collector?.sflow_running ? "LISTEN" : "OFF"}</span>
          </div>
          <div className="status-row" style={{ marginBottom: 0 }}>
            <span>SQLite3 (WAL)</span>
            <span className="mono" style={{ color: "#38bdf8" }}>
              {collector?.db ? formatNum(collector.db.tables.flows) + " flows" : "..."}
            </span>
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">
            <span>{pageTitle}</span>
            <span className="badge badge-cyan">Allenit流量分析系统</span>
          </div>

          <div className="topbar-controls">
            <div className="range-group">
              {TIME_RANGES.map((r) => (
                <button
                  key={r.key}
                  className={`range-btn ${range === r.key ? "active" : ""}`}
                  onClick={() => setRange(r.key)}
                >
                  {r.label}
                </button>
              ))}
            </div>
            <button
              className={`btn btn-sm ${autoRefresh ? "btn-success" : ""}`}
              onClick={() => setAutoRefresh((v) => !v)}
            >
              {autoRefresh ? "● 5s 刷新" : "○ 已暂停"}
            </button>
            <div className="account-wrap">
              <button className="btn btn-sm" onClick={() => setAccountMenuOpen((v) => !v)}>
                👤 {user.display_name || user.username} ▾
              </button>
              {accountMenuOpen && (
                <div className="account-dropdown">
                  <div className="account-dropdown-header">
                    <div style={{ fontWeight: 600, fontSize: 12.5 }}>{user.display_name || user.username}</div>
                    <div className="mono" style={{ fontSize: 11, color: "#64748b" }}>
                      @{user.username} · {user.role.toUpperCase()}
                    </div>
                  </div>
                  <button className="account-dropdown-item" onClick={openProfile}>
                    <span>👤</span><span>个人中心</span>
                  </button>
                  <button
                    className="account-dropdown-item"
                    onClick={() => {
                      setAccountMenuOpen(false);
                      setPwForm({ old_password: "", new_password: "", confirm_password: "" });
                      setShowPasswordModal(true);
                    }}
                  >
                    <span>🔒</span><span>修改密码</span>
                  </button>
                  <div style={{ height: 1, background: "#1e293b", margin: "4px 0" }} />
                  <button className="account-dropdown-item danger" onClick={doLogout}>
                    <span>🚪</span><span>退出登录</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="page-body">
          {page === "overview" && (
            <OverviewPage range={range} autoRefresh={autoRefresh} onDrill={drillToFlows} onGoAlerts={() => setPage("alerts")} />
          )}
          {page === "protocol" && (
            <ProtocolAnalysisPage range={range} autoRefresh={autoRefresh} onDrill={drillToFlows} />
          )}
          {page === "tcp" && (
            <TcpDiagnosticsPage range={range} autoRefresh={autoRefresh} showToast={showToast} />
          )}
          {page === "host" && (
            <HostProfilePage range={range} initialIp={profileIp} onDrill={drillToFlows} />
          )}
          {page === "sql" && (
            <FlowSqlPage showToast={showToast} />
          )}
          {page === "top" && (
            <TopTalkersPage range={range} autoRefresh={autoRefresh} onDrill={drillToFlows} />
          )}
          {page === "flows" && (
            <FlowExplorerPage range={range} preset={flowPreset} showToast={showToast} />
          )}
          {page === "topology" && (
            <TopologyPage range={range} autoRefresh={autoRefresh} onDrill={drillToFlows} />
          )}
          {page === "npm" && (
            <NpmQosPage range={range} autoRefresh={autoRefresh} onDrill={drillToFlows} />
          )}
          {page === "alerts" && (
            <AlertsPage autoRefresh={autoRefresh} showToast={showToast} onRefreshGlobal={loadGlobalStatus} onDrill={drillToFlows} />
          )}
          {page === "intel" && (
            <ThreatIntelSoarPage showToast={showToast} onDrill={drillToFlows} />
          )}
          {page === "assets" && (
            <AssetsCloudPage showToast={showToast} onDrill={drillToFlows} />
          )}
          {page === "devices" && (
            <DevicesPage collector={collector} showToast={showToast} onRefreshGlobal={loadGlobalStatus} />
          )}
          {page === "governance" && (
            <GovernancePage range={range} showToast={showToast} />
          )}
          {page === "users_rbac" && (
            <UserRbacPage currentUser={user} showToast={showToast} />
          )}
          {page === "external_auth" && (
            <OtherAuthPage showToast={showToast} />
          )}
          {page === "system_update" && (
            <SystemUpdatePage showToast={showToast} />
          )}
        </main>

        <footer className="app-footer">
          <span>
            Allenit流量分析系统 · 版权所有{" "}
            <a href="https://allenit.top" target="_blank" rel="noreferrer" className="footer-link">
              Allenit信息小站
            </a>
          </span>
        </footer>
      </div>

      {/* 个人中心 Modal */}
      {showProfileModal && (
        <div className="modal-center" onClick={() => setShowProfileModal(false)}>
          <form className="modal-box" onClick={(e) => e.stopPropagation()} onSubmit={saveProfile}>
            <div className="card-title" style={{ marginBottom: 14 }}>👤 个人中心</div>
            <div className="kv-grid" style={{ marginBottom: 14, padding: 10, background: "#0b1220", borderRadius: 7, border: "1px solid #1e293b" }}>
              <div className="kv-k">登录账号</div><div className="kv-v">{user.username}</div>
              <div className="kv-k">当前角色</div><div className="kv-v"><span className="badge badge-purple">{(user.role || "admin").toUpperCase()}</span></div>
            </div>
            <div className="form-group">
              <label>显示名称</label>
              <input className="input" required value={profileForm.display_name} onChange={(e) => setProfileForm({ ...profileForm, display_name: e.target.value })} />
            </div>
            <div className="form-group">
              <label>所属部门</label>
              <input className="input" value={profileForm.department} onChange={(e) => setProfileForm({ ...profileForm, department: e.target.value })} />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 14 }}>
              <button type="button" className="btn" onClick={() => setShowProfileModal(false)}>取消</button>
              <button type="submit" className="btn btn-primary">保存资料</button>
            </div>
          </form>
        </div>
      )}

      {/* 修改密码 Modal */}
      {showPasswordModal && (
        <div className="modal-center" onClick={() => setShowPasswordModal(false)}>
          <form className="modal-box" onClick={(e) => e.stopPropagation()} onSubmit={submitChangePassword}>
            <div className="card-title" style={{ marginBottom: 14 }}>🔒 修改登录密码</div>
            <div className="form-group">
              <label>当前原密码</label>
              <input className="input" type="password" required value={pwForm.old_password} onChange={(e) => setPwForm({ ...pwForm, old_password: e.target.value })} />
            </div>
            <div className="form-group">
              <label>新密码（至少 6 位）</label>
              <input className="input" type="password" required minLength={6} value={pwForm.new_password} onChange={(e) => setPwForm({ ...pwForm, new_password: e.target.value })} />
            </div>
            <div className="form-group">
              <label>确认新密码</label>
              <input className="input" type="password" required minLength={6} value={pwForm.confirm_password} onChange={(e) => setPwForm({ ...pwForm, confirm_password: e.target.value })} />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 14 }}>
              <button type="button" className="btn" onClick={() => setShowPasswordModal(false)}>取消</button>
              <button type="submit" className="btn btn-primary">确认修改</button>
            </div>
          </form>
        </div>
      )}

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}

/* ================= 1. OVERVIEW PAGE ================= */
function OverviewPage({ range, autoRefresh, onDrill, onGoAlerts }) {
  const [data, setData] = useState(null);
  const [chartMode, setChartMode] = useState("bps");

  const load = useCallback(async () => {
    try { setData(await apiFetch(`/api/overview?range=${range}`)); } catch (_) {}
  }, [range]);

  useEffect(() => {
    load();
    if (!autoRefresh) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load, autoRefresh]);

  if (!data) return <div className="card">正在加载流量总览数据...</div>;
  const { kpi, baseline } = data;

  return (
    <>
      {kpi.flow_count === 0 && (
        <div className="card" style={{ borderColor: "rgba(6,182,212,0.45)", background: "rgba(6,182,212,0.06)" }}>
          <div className="card-title" style={{ marginBottom: 6 }}>📡 生产采集引擎已就绪，等待真实流量接入</div>
          <div className="card-subtitle" style={{ color: "#cbd5e1", lineHeight: 1.7 }}>
            当前系统未包含任何模拟/演示数据。请通过以下任一生产方式接入真实流量：
            <br />• <b>本机网卡 / 交换机镜像口实时抓包（推荐）</b>：前往左侧「探针与 SQLite 存储」，勾选服务器网卡（如 <code className="mono">eth0/ens192</code>）一键开启实时抓包与 L7 DPI 解析
            <br />• 路由器 / 防火墙 / 核心交换机配置导出 <b>NetFlow v5 / v9 / IPFIX (含 NBAR2)</b> 至本机 <code className="mono">UDP:2055</code>
            <br />• 交换机 / 服务器配置导出 <b>sFlow v5</b> 至本机 <code className="mono">UDP:6343</code>（自动对采样载荷执行 L7 DPI 深度识别）
            <br />• 上传真实 <b>Wireshark / tcpdump .pcap 抓包文件</b>，或前往「资产与云流日志」接入云厂商流日志。
          </div>
        </div>
      )}
      <div className="kpi-grid">
        <div className="kpi-card" style={{ "--kpi-color": "#06b6d4" }}>
          <div className="kpi-label"><span>实时吞吐速率 (60s)</span><span className="badge badge-cyan">BPS</span></div>
          <div className="kpi-value">{formatBps(kpi.realtime_bps)}</div>
          <div className="kpi-sub">基线均值 {formatBps(baseline?.mean_bps)} · 上限 {formatBps(baseline?.upper_bps)}</div>
        </div>

        <div className="kpi-card" style={{ "--kpi-color": "#f59e0b" }}>
          <div className="kpi-label"><span>实时包速率 / 网络时延</span><span className="badge badge-amber">PPS / RTT</span></div>
          <div className="kpi-value">{formatPps(kpi.realtime_pps)}</div>
          <div className="kpi-sub">平均 RTT {kpi.avg_rtt_ms} ms · 重传率 {kpi.retrans_rate}%</div>
        </div>

        <div className="kpi-card" style={{ "--kpi-color": "#10b981" }}>
          <div className="kpi-label"><span>在线探针 / 活跃端点</span><span className="badge badge-emerald">EXPORTERS</span></div>
          <div className="kpi-value">{kpi.devices_online} / {kpi.devices_total}</div>
          <div className="kpi-sub">窗口总量 {formatBytes(kpi.total_bytes)} · {formatNum(kpi.flow_count)} flows</div>
        </div>

        <div className="kpi-card" style={{ "--kpi-color": kpi.alerts_open > 0 ? "#f43f5e" : "#10b981", cursor: "pointer" }} onClick={onGoAlerts}>
          <div className="kpi-label"><span>待处理安全告警</span><span className={`badge ${kpi.alerts_open > 0 ? "badge-rose" : "badge-emerald"}`}>{kpi.alerts_critical} CRITICAL</span></div>
          <div className="kpi-value" style={{ color: kpi.alerts_open > 0 ? "#fb7185" : "#34d399" }}>{kpi.alerts_open}</div>
          <div className="kpi-sub">含 MITRE ATT&CK / IOC 实时检测 →</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <div>
              <div className="card-title">全网流量趋势与动态基线 (红虚线为异常基线上限)</div>
              <div className="card-subtitle">支持按总带宽 / 南北向与东西向分流 / 包速率切换</div>
            </div>
            <div className="range-group">
              {[{ k: "bps", l: "总带宽+基线" }, { k: "direction", l: "方向分流" }, { k: "pps", l: "包速率" }].map((m) => (
                <button key={m.k} className={`range-btn ${chartMode === m.k ? "active" : ""}`} onClick={() => setChartMode(m.k)}>{m.l}</button>
              ))}
            </div>
          </div>
          <TrafficTrendChart data={data.trend} mode={chartMode} />
        </div>

        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <div>
              <div className="card-title">L7 应用协议分布</div>
              <div className="card-subtitle">点击图例可下钻查看对应流明细</div>
            </div>
          </div>
          <DonutChart items={data.applications} labelKey="app_name" valueKey="bytes" onSelect={(app) => onDrill({ app })} />
          <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid #1e293b", display: "flex", gap: 8, flexWrap: "wrap" }}>
            {data.protocols.map((p) => (
              <span key={p.protocol} className="badge badge-slate" style={{ cursor: "pointer" }} onClick={() => onDrill({ protocol: p.protocol })}>
                {p.protocol}: {formatBytes(p.bytes)}
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* Traffic Source & Exporter Breakdown */}
      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-header">
          <div>
            <div className="card-title">📡 流量来源与采集探针分布 (Traffic Sources & Exporters)</div>
            <div className="card-subtitle">直观展示当前窗口流量分别来自哪张本机网卡 / 哪台路由器探针及哪种采集协议，点击可下钻查看明细</div>
          </div>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {(data.source_types || []).map((st) => (
              <span
                key={st.source_type}
                className="badge badge-cyan"
                style={{ cursor: "pointer" }}
                onClick={() => onDrill({ source_type: st.source_type })}
              >
                {st.source_type}: {st.pct}% ({formatBytes(st.bytes)})
              </span>
            ))}
            {(!data.source_types || data.source_types.length === 0) && (
              <span className="badge badge-slate">暂无采集数据</span>
            )}
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>采集探针 / 网卡</th><th>探针 IP</th><th>采集协议 / 来源</th><th>会话流数</th><th>流量体积与占比</th><th>最近上报</th></tr>
            </thead>
            <tbody>
              {(data.traffic_sources || []).map((s, idx) => (
                <tr key={idx} className="clickable" onClick={() => onDrill({ source_type: s.source_type })}>
                  <td style={{ fontWeight: 600 }}>{s.device_name}</td>
                  <td className="mono" style={{ color: "#38bdf8" }}>{s.device_ip}</td>
                  <td><span className="badge badge-purple">{s.source_type}</span></td>
                  <td className="mono">{formatNum(s.flows)}</td>
                  <td>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <div className="bar-track" style={{ width: 90 }}>
                        <div className="bar-fill" style={{ width: `${Math.min(100, s.pct)}%` }} />
                      </div>
                      <span className="mono">{s.pct}% ({formatBytes(s.bytes)})</span>
                    </div>
                  </td>
                  <td className="mono" style={{ color: "#94a3b8" }}>{formatTime(s.last_ts)}</td>
                </tr>
              ))}
              {(!data.traffic_sources || data.traffic_sources.length === 0) && (
                <tr><td colSpan={6} style={{ textAlign: "center", color: "#64748b", padding: 16 }}>当前时间窗口内尚无采集流量，请开启本机网卡实时抓包或接入 NetFlow / sFlow / PCAP</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid-2-equal">
        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header"><div className="card-title">Top 5 源主机 (Top Talkers)</div><span className="card-subtitle">点击下钻</span></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>源 IP</th><th>区域</th><th>流数</th><th>流量体积</th></tr></thead>
              <tbody>
                {data.top_sources.map((s) => (
                  <tr key={s.src_ip} className="clickable" onClick={() => onDrill({ src_ip: s.src_ip })}>
                    <td className="mono" style={{ color: "#38bdf8" }}>{s.src_ip}</td>
                    <td><span className="badge badge-slate">{s.src_zone}</span></td>
                    <td className="mono">{formatNum(s.flows)}</td>
                    <td className="mono">{formatBytes(s.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header"><div className="card-title">Top 5 会话对 (Top Conversations)</div><span className="card-subtitle">按字节数</span></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>源 IP → 目的 IP</th><th>应用</th><th>流量体积</th></tr></thead>
              <tbody>
                {data.top_conversations.map((c, idx) => (
                  <tr key={idx} className="clickable" onClick={() => onDrill({ src_ip: c.src_ip, dst_ip: c.dst_ip })}>
                    <td className="mono"><span style={{ color: "#38bdf8" }}>{c.src_ip}</span><span style={{ color: "#64748b" }}> → </span><span>{c.dst_ip}</span></td>
                    <td><span className="badge badge-cyan">{c.app_name}</span></td>
                    <td className="mono">{formatBytes(c.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </>
  );
}

/* ================= 2. TOP TALKERS PAGE ================= */
function TopTalkersPage({ range, autoRefresh, onDrill }) {
  const [tab, setTab] = useState("sources");
  const [data, setData] = useState(null);

  const load = useCallback(async () => {
    try { setData(await apiFetch(`/api/top-talkers?range=${range}&limit=20`)); } catch (_) {}
  }, [range]);

  useEffect(() => {
    load();
    if (!autoRefresh) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load, autoRefresh]);

  if (!data) return <div className="card">正在加载 Top 排行数据...</div>;

  const tabs = [
    { id: "sources", label: "Top 源主机" },
    { id: "destinations", label: "Top 目的主机" },
    { id: "conversations", label: "Top 会话对" },
    { id: "domains", label: "Top 域名 / SNI" },
    { id: "applications", label: "Top 应用协议" },
    { id: "ports", label: "Top 服务端口" },
    { id: "asns", label: "Top ASN / 运营商" },
  ];

  return (
    <div className="card">
      <div className="tabs">
        {tabs.map((t) => (
          <button key={t.id} className={`tab-btn ${tab === t.id ? "active" : ""}`} onClick={() => setTab(t.id)}>{t.label}</button>
        ))}
      </div>

      <div className="table-wrap">
        {tab === "sources" && (
          <table>
            <thead><tr><th>#</th><th>源 IP</th><th>安全区</th><th>对端数</th><th>流数</th><th>平均速率</th><th>流量占比</th><th>操作</th></tr></thead>
            <tbody>
              {data.sources.map((r, i) => (
                <tr key={r.key}>
                  <td className="mono">{i + 1}</td>
                  <td className="mono" style={{ color: "#38bdf8" }}>{r.key}</td>
                  <td><span className="badge badge-slate">{r.zone}</span></td>
                  <td className="mono">{r.peers}</td>
                  <td className="mono">{formatNum(r.flows)}</td>
                  <td className="mono">{formatBps(r.bps)}</td>
                  <td><div style={{ display: "flex", alignItems: "center", gap: 8 }}><div className="bar-track" style={{ width: 85 }}><div className="bar-fill" style={{ width: `${Math.min(100, r.pct)}%` }} /></div><span className="mono">{r.pct}% ({formatBytes(r.bytes)})</span></div></td>
                  <td><button className="btn btn-sm" onClick={() => onDrill({ src_ip: r.key })}>明细</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {tab === "destinations" && (
          <table>
            <thead><tr><th>#</th><th>目的 IP</th><th>区域</th><th>ASN</th><th>来源数</th><th>平均速率</th><th>流量占比</th><th>操作</th></tr></thead>
            <tbody>
              {data.destinations.map((r, i) => (
                <tr key={r.key}>
                  <td className="mono">{i + 1}</td>
                  <td className="mono" style={{ color: "#34d399" }}>{r.key}</td>
                  <td><span className="badge badge-slate">{r.zone} · {r.country}</span></td>
                  <td style={{ color: "#94a3b8" }}>{r.asn}</td>
                  <td className="mono">{r.peers}</td>
                  <td className="mono">{formatBps(r.bps)}</td>
                  <td className="mono">{r.pct}% ({formatBytes(r.bytes)})</td>
                  <td><button className="btn btn-sm" onClick={() => onDrill({ dst_ip: r.key })}>明细</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {tab === "conversations" && (
          <table>
            <thead><tr><th>#</th><th>源 IP</th><th>目的 IP</th><th>协议 / 应用</th><th>方向</th><th>流数</th><th>流量体积</th><th>操作</th></tr></thead>
            <tbody>
              {data.conversations.map((r, i) => {
                const db = DIR_BADGE[r.direction] || DIR_BADGE.TRANSIT;
                return (
                  <tr key={i}>
                    <td className="mono">{i + 1}</td>
                    <td className="mono" style={{ color: "#38bdf8" }}>{r.src_ip}</td>
                    <td className="mono" style={{ color: "#34d399" }}>{r.dst_ip}</td>
                    <td><span className="badge badge-cyan">{r.app_name}</span> <span className="badge badge-slate">{r.protocol}</span></td>
                    <td><span className={`badge ${db.cls}`}>{db.label}</span></td>
                    <td className="mono">{formatNum(r.flows)}</td>
                    <td className="mono">{formatBytes(r.bytes)} ({r.pct}%)</td>
                    <td><button className="btn btn-sm" onClick={() => onDrill({ src_ip: r.src_ip, dst_ip: r.dst_ip })}>下钻</button></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}

        {tab === "domains" && (
          <table>
            <thead><tr><th>#</th><th>TLS SNI / DNS 域名</th><th>应用协议</th><th>会话数</th><th>流量体积</th><th>占比</th><th>操作</th></tr></thead>
            <tbody>
              {(data.domains || []).map((r, i) => (
                <tr key={i}>
                  <td className="mono">{i + 1}</td>
                  <td className="mono" style={{ color: "#38bdf8" }}>{r.domain}</td>
                  <td><span className="badge badge-cyan">{r.app_name}</span></td>
                  <td className="mono">{formatNum(r.flows)}</td>
                  <td className="mono">{formatBytes(r.bytes)}</td>
                  <td className="mono">{r.pct}%</td>
                  <td><button className="btn btn-sm" onClick={() => onDrill({ sni: r.domain })}>检索</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {tab === "applications" && (
          <table>
            <thead><tr><th>#</th><th>应用名称</th><th>分类</th><th>传输层</th><th>流数</th><th>包数</th><th>流量占比</th><th>操作</th></tr></thead>
            <tbody>
              {data.applications.map((r, i) => (
                <tr key={i}>
                  <td className="mono">{i + 1}</td>
                  <td><span className="badge badge-cyan">{r.key}</span></td>
                  <td style={{ color: "#94a3b8" }}>{r.category}</td>
                  <td className="mono">{r.protocol}</td>
                  <td className="mono">{formatNum(r.flows)}</td>
                  <td className="mono">{formatNum(r.packets)}</td>
                  <td className="mono">{r.pct}% ({formatBytes(r.bytes)})</td>
                  <td><button className="btn btn-sm" onClick={() => onDrill({ app: r.key })}>明细</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {tab === "ports" && (
          <table>
            <thead><tr><th>#</th><th>目的端口</th><th>协议</th><th>识别应用</th><th>流数</th><th>流量体积</th><th>占比</th><th>操作</th></tr></thead>
            <tbody>
              {data.ports.map((r, i) => (
                <tr key={i}>
                  <td className="mono">{i + 1}</td>
                  <td className="mono" style={{ color: "#fbbf24" }}>{r.port}</td>
                  <td className="mono">{r.protocol}</td>
                  <td><span className="badge badge-cyan">{r.app_name}</span></td>
                  <td className="mono">{formatNum(r.flows)}</td>
                  <td className="mono">{formatBytes(r.bytes)}</td>
                  <td className="mono">{r.pct}%</td>
                  <td><button className="btn btn-sm" onClick={() => onDrill({ port: String(r.port) })}>检索</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {tab === "asns" && (
          <table>
            <thead><tr><th>#</th><th>自治系统 (ASN / 运营商)</th><th>国家/地区</th><th>流数</th><th>平均速率</th><th>流量体积</th><th>占比</th></tr></thead>
            <tbody>
              {data.asns.map((r, i) => (
                <tr key={i}>
                  <td className="mono">{i + 1}</td>
                  <td style={{ fontWeight: 500 }}>{r.asn}</td>
                  <td><span className="badge badge-slate">{r.country}</span></td>
                  <td className="mono">{formatNum(r.flows)}</td>
                  <td className="mono">{formatBps(r.bps)}</td>
                  <td className="mono">{formatBytes(r.bytes)}</td>
                  <td className="mono">{r.pct}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

/* ================= 3. FLOW EXPLORER + PCAP PAGE ================= */
function FlowExplorerPage({ range, preset, showToast }) {
  const [filters, setFilters] = useState({ ip: "", src_ip: "", dst_ip: "", port: "", sni: "", source_type: "", protocol: "ALL", app: "ALL", direction: "ALL", sort: "ts" });
  const [page, setPage] = useState(1);
  const [data, setData] = useState({ total: 0, items: [], available_apps: [] });
  const [selectedFlow, setSelectedFlow] = useState(null);

  useEffect(() => {
    if (preset) {
      setFilters({
        ip: preset.ip || "", src_ip: preset.src_ip || "", dst_ip: preset.dst_ip || "",
        port: preset.port || "", sni: preset.sni || "", source_type: preset.source_type || "",
        protocol: preset.protocol || "ALL", app: preset.app || "ALL", direction: preset.direction || "ALL", sort: "ts",
      });
      setPage(1);
    }
  }, [preset]);

  const buildQuery = useCallback((pg) => {
    const p = new URLSearchParams({ range, page: String(pg), page_size: "25", sort: filters.sort });
    ["ip", "src_ip", "dst_ip", "port", "sni", "source_type"].forEach((k) => { if (filters[k]) p.set(k, filters[k]); });
    ["protocol", "app", "direction"].forEach((k) => { if (filters[k] !== "ALL") p.set(k, filters[k]); });
    return p.toString();
  }, [range, filters]);

  const load = useCallback(async () => {
    try { setData(await apiFetch(`/api/flows?${buildQuery(page)}`)); } catch (e) { showToast("检索失败: " + e.message); }
  }, [buildQuery, page, showToast]);

  useEffect(() => { load(); }, [load]);

  const blockSrcIp = async (ip) => {
    try {
      await apiFetch("/api/blocklist", { method: "POST", body: JSON.stringify({ ip, reason: "从流明细检索触发 SOAR 封禁" }) });
      showToast(`已通过 SOAR 封禁源 IP: ${ip}`);
    } catch (err) { showToast(err.message); }
  };

  const totalPages = Math.max(1, Math.ceil(data.total / 25));

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <div className="card-title">全流量明细检索与 PCAP 回溯 (NetFlow / IPFIX / sFlow / DPI)</div>
          <div className="card-subtitle">共匹配 {formatNum(data.total)} 条流记录 · 点击任意行查看 DPI/TCP 性能详情并下载 Wireshark PCAP</div>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="btn btn-primary" onClick={() => window.NFUtils.downloadFile(`/api/flows/export?${buildQuery(1)}`, "allenit_flows_export.csv").catch((e) => showToast(e.message))}>导出 CSV</button>
          <button className="btn" onClick={load}>刷新</button>
        </div>
      </div>

      <div className="filter-bar">
        <input className="input mono" placeholder="源 IP" value={filters.src_ip} onChange={(e) => { setFilters({ ...filters, src_ip: e.target.value }); setPage(1); }} style={{ width: 130 }} />
        <input className="input mono" placeholder="目的 IP" value={filters.dst_ip} onChange={(e) => { setFilters({ ...filters, dst_ip: e.target.value }); setPage(1); }} style={{ width: 130 }} />
        <input className="input mono" placeholder="端口" value={filters.port} onChange={(e) => { setFilters({ ...filters, port: e.target.value }); setPage(1); }} style={{ width: 75 }} />
        <input className="input mono" placeholder="SNI / DNS 域名" value={filters.sni} onChange={(e) => { setFilters({ ...filters, sni: e.target.value }); setPage(1); }} style={{ width: 145 }} />
        <select className="select" value={filters.protocol} onChange={(e) => { setFilters({ ...filters, protocol: e.target.value }); setPage(1); }}>
          <option value="ALL">全部协议</option><option value="TCP">TCP</option><option value="UDP">UDP</option><option value="ICMP">ICMP</option>
        </select>
        <select className="select" value={filters.app} onChange={(e) => { setFilters({ ...filters, app: e.target.value }); setPage(1); }}>
          <option value="ALL">全部应用</option>
          {(data.available_apps || []).map((a) => <option key={a} value={a}>{a}</option>)}
        </select>
        <select className="select" value={filters.sort} onChange={(e) => { setFilters({ ...filters, sort: e.target.value }); setPage(1); }}>
          <option value="ts">按时间倒序</option><option value="bytes">按流量大小</option><option value="rtt">按 RTT 时延</option><option value="packets">按包数量</option>
        </select>
        <button className="btn btn-sm" onClick={() => { setFilters({ ip: "", src_ip: "", dst_ip: "", port: "", sni: "", source_type: "", protocol: "ALL", app: "ALL", direction: "ALL", sort: "ts" }); setPage(1); }}>重置</button>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>时间</th><th>源 IP:端口</th><th>目的 IP:端口</th><th>应用 / 协议</th><th>SNI / DNS</th><th>RTT</th><th>字节数</th><th>数据源</th></tr>
          </thead>
          <tbody>
            {data.items.map((f) => (
              <tr key={f.id} className="clickable" onClick={() => setSelectedFlow(f)}>
                <td className="mono" style={{ color: "#94a3b8" }}>{formatTime(f.ts)}</td>
                <td className="mono" style={{ color: "#38bdf8" }}>{f.src_ip}:{f.src_port}</td>
                <td className="mono" style={{ color: "#34d399" }}>{f.dst_ip}:{f.dst_port}</td>
                <td><span className="badge badge-cyan">{f.app_name}</span> <span className="badge badge-slate">{f.protocol}</span></td>
                <td className="mono" style={{ color: "#cbd5e1", maxWidth: 160, overflow: "hidden", textOverflow: "ellipsis" }}>{f.sni_host || f.dns_query || "-"}</td>
                <td className="mono" style={{ color: f.rtt_ms > 80 ? "#fb7185" : "#94a3b8" }}>{f.rtt_ms}ms</td>
                <td className="mono">{formatBytes(f.bytes)}</td>
                <td><span className="badge badge-slate">{f.source_type || "NetFlow"}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="pagination">
        <span>第 {page} / {totalPages} 页 (共 {formatNum(data.total)} 条)</span>
        <div style={{ display: "flex", gap: 6 }}>
          <button className="btn btn-sm" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>上一页</button>
          <button className="btn btn-sm" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>下一页</button>
        </div>
      </div>

      {selectedFlow && (
        <div className="overlay" onClick={() => setSelectedFlow(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div className="card-title">流记录与 DPI 深度详情 (#{selectedFlow.id})</div>
              <button className="btn btn-sm" onClick={() => setSelectedFlow(null)}>关闭</button>
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <button className="btn btn-primary btn-sm" onClick={() => window.NFUtils.downloadFile(`/api/flows/${selectedFlow.id}/pcap`, `flow_${selectedFlow.id}.pcap`).catch((e) => showToast(e.message))}>
                📥 下载 Wireshark PCAP
              </button>
              <button className="btn btn-danger btn-sm" onClick={() => blockSrcIp(selectedFlow.src_ip)}>
                🚧 SOAR 封禁源 IP
              </button>
            </div>
            <div className="kv-grid">
              <div className="kv-k">采集时间</div><div className="kv-v">{formatTime(selectedFlow.ts)}</div>
              <div className="kv-k">采集源 / 探针</div><div className="kv-v">{selectedFlow.source_type} · {selectedFlow.device_name}</div>
              <div className="kv-k">源端点</div><div className="kv-v">{selectedFlow.src_ip}:{selectedFlow.src_port} ({selectedFlow.src_zone})</div>
              <div className="kv-k">目的端点</div><div className="kv-v">{selectedFlow.dst_ip}:{selectedFlow.dst_port} ({selectedFlow.dst_zone})</div>
              <div className="kv-k">L4 / L7 协议</div><div className="kv-v">{selectedFlow.protocol} / {selectedFlow.app_name} ({selectedFlow.app_category}) · <span className="badge badge-cyan">{selectedFlow.dpi_confidence || "PORT"}</span></div>
              <div className="kv-k">DPI 解析详情</div><div className="kv-v">{selectedFlow.l7_detail || "-"}</div>
              <div className="kv-k">DPI SNI / DNS</div><div className="kv-v">{selectedFlow.sni_host || selectedFlow.dns_query || "-"}</div>
              <div className="kv-k">TLS ALPN</div><div className="kv-v">{selectedFlow.tls_alpn || "-"}</div>
              <div className="kv-k">TLS JA3 / JA3S</div><div className="kv-v">{selectedFlow.ja3_hash || "-"} / {selectedFlow.ja3s_hash || "-"}</div>
              <div className="kv-k">X.509 证书</div>
              <div className="kv-v">
                {selectedFlow.tls_cert_cn || selectedFlow.tls_cert_issuer ? (
                  <>
                    CN={selectedFlow.tls_cert_cn || "-"} · Issuer={selectedFlow.tls_cert_issuer || "-"}{" "}
                    {selectedFlow.tls_cert_flags && (
                      <span className={`badge ${selectedFlow.tls_cert_flags.includes("SELF_SIGNED") ? "badge-rose" : "badge-emerald"}`}>
                        {selectedFlow.tls_cert_flags}
                      </span>
                    )}
                  </>
                ) : "-"}
              </div>
              <div className="kv-k">TCP 性能指标</div><div className="kv-v">RTT {selectedFlow.rtt_ms}ms · TTFB {selectedFlow.app_latency_ms}ms · 重传 {selectedFlow.retrans_packets} · 零窗 {selectedFlow.zero_window}</div>
              <div className="kv-k">QoS / DSCP</div><div className="kv-v">{selectedFlow.qos_class} (ToS {selectedFlow.tos_dscp})</div>
              <div className="kv-k">字节 / 包数</div><div className="kv-v">{formatBytes(selectedFlow.bytes)} / {selectedFlow.packets} pkts ({selectedFlow.duration_ms}ms)</div>
              <div className="kv-k">TCP Flags</div><div className="kv-v">{selectedFlow.tcp_flags || "-"}</div>
              <div className="kv-k">目的 ASN</div><div className="kv-v">{selectedFlow.dst_country} · {selectedFlow.dst_asn}</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/* ================= 4. TOPOLOGY PAGE ================= */
function TopologyPage({ range, autoRefresh, onDrill }) {
  const [data, setData] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);

  const load = useCallback(async () => {
    try { setData(await apiFetch(`/api/topology?range=${range}`)); } catch (_) {}
  }, [range]);

  useEffect(() => {
    load();
    if (!autoRefresh) return;
    const t = setInterval(load, 8000);
    return () => clearInterval(t);
  }, [load, autoRefresh]);

  if (!data) return <div className="card">正在构建通信拓扑图...</div>;

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <div className="card-title">实时通信拓扑图 (Traffic Communication Matrix)</div>
          <div className="card-subtitle">按安全域分层展示 · 红色虚线为存在活跃安全告警的异常链路</div>
        </div>
        <span className="badge badge-slate">{data.nodes.length} 节点 / {data.edges.length} 链路</span>
      </div>
      <TopologyGraph nodes={data.nodes} edges={data.edges} selectedNode={selectedNode} onSelectNode={setSelectedNode} />
      {selectedNode && (
        <div style={{ marginTop: 14, padding: 14, background: "#0b1220", border: "1px solid #334155", borderRadius: 8, display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
          <div>
            <div style={{ fontWeight: 600 }}>节点: <span className="mono" style={{ color: "#38bdf8" }}>{selectedNode.id}</span> <span className="badge badge-slate">{selectedNode.zone}</span></div>
            <div className="mono" style={{ color: "#94a3b8", fontSize: 12 }}>入站: {formatBytes(selectedNode.in_bytes)} · 出站: {formatBytes(selectedNode.out_bytes)} · 关联流: {formatNum(selectedNode.flows)}</div>
          </div>
          <button className="btn btn-primary btn-sm" onClick={() => onDrill({ ip: selectedNode.id })}>检索流明细 →</button>
        </div>
      )}
    </div>
  );
}

/* ================= 5. ALERTS & MITRE ATT&CK PAGE ================= */
function AlertsPage({ autoRefresh, showToast, onRefreshGlobal, onDrill }) {
  const [subTab, setSubTab] = useState("events");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [alertsData, setAlertsData] = useState({ alerts: [], counts: {}, mitre_summary: [] });
  const [rules, setRules] = useState([]);
  const [showRuleModal, setShowRuleModal] = useState(false);
  const [newRule, setNewRule] = useState({ name: "", rule_type: "bandwidth", severity: "high", threshold_value: 200, threshold_unit: "Mbps", description: "" });

  const load = useCallback(async () => {
    try {
      const [al, rl] = await Promise.all([apiFetch(`/api/alerts?status=${statusFilter}`), apiFetch("/api/alert-rules")]);
      setAlertsData(al);
      setRules(rl.rules || []);
    } catch (_) {}
  }, [statusFilter]);

  useEffect(() => {
    load();
    if (!autoRefresh) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load, autoRefresh]);

  const updateAlertStatus = async (id, status) => {
    try {
      await apiFetch(`/api/alerts/${id}`, { method: "PATCH", body: JSON.stringify({ status }) });
      showToast(`告警 #${id} 已更新为 ${status}`);
      load();
      onRefreshGlobal();
    } catch (e) { showToast(e.message); }
  };

  const blockFromAlert = async (a) => {
    try {
      await apiFetch("/api/blocklist", { method: "POST", body: JSON.stringify({ ip: a.src_ip, reason: `${a.rule_name} (${a.mitre_technique})` }) });
      showToast(`SOAR 已联动防火墙封禁 ${a.src_ip}`);
    } catch (e) { showToast(e.message); }
  };

  const toggleRule = async (rule) => {
    try {
      await apiFetch(`/api/alert-rules/${rule.id}`, { method: "PATCH", body: JSON.stringify({ enabled: rule.enabled ? 0 : 1 }) });
      load();
    } catch (e) { showToast(e.message); }
  };

  const createRule = async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/alert-rules", { method: "POST", body: JSON.stringify(newRule) });
      setShowRuleModal(false);
      showToast("告警规则已创建");
      load();
    } catch (err) { showToast(err.message); }
  };

  const deleteRule = async (id) => {
    try {
      await apiFetch(`/api/alert-rules/${id}`, { method: "DELETE" });
      showToast("规则已删除");
      load();
    } catch (err) { showToast(err.message); }
  };

  const c = alertsData.counts || {};

  return (
    <>
      {/* MITRE ATT&CK Summary Strip */}
      {(alertsData.mitre_summary || []).length > 0 && (
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 14 }}>
          {alertsData.mitre_summary.map((m) => (
            <span key={m.mitre_tactic} className="badge badge-purple" style={{ padding: "5px 10px" }}>
              🎯 {m.mitre_tactic}: {m.cnt}
            </span>
          ))}
        </div>
      )}

      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
          <div className="tabs" style={{ marginBottom: 0, borderBottom: "none" }}>
            <button className={`tab-btn ${subTab === "events" ? "active" : ""}`} onClick={() => setSubTab("events")}>告警事件流 ({c.open || 0} 未处理)</button>
            <button className={`tab-btn ${subTab === "rules" ? "active" : ""}`} onClick={() => setSubTab("rules")}>检测规则策略 ({rules.length})</button>
          </div>
          {subTab === "events" ? (
            <div className="range-group">
              {[{ k: "ALL", l: `全部 (${c.total || 0})` }, { k: "open", l: `未处理 (${c.open || 0})` }, { k: "acknowledged", l: `已确认 (${c.acknowledged || 0})` }, { k: "resolved", l: `已处置 (${c.resolved || 0})` }].map((s) => (
                <button key={s.k} className={`range-btn ${statusFilter === s.k ? "active" : ""}`} onClick={() => setStatusFilter(s.k)}>{s.l}</button>
              ))}
            </div>
          ) : (
            <button className="btn btn-primary btn-sm" onClick={() => setShowRuleModal(true)}>+ 新增规则</button>
          )}
        </div>

        <div style={{ borderTop: "1px solid #1e293b", marginTop: 10, paddingTop: 12 }}>
          {subTab === "events" ? (
            <div className="table-wrap">
              <table>
                <thead><tr><th>时间</th><th>级别</th><th>规则 / ATT&CK</th><th>通信对</th><th>触发指标</th><th>状态</th><th>处置与 SOAR</th></tr></thead>
                <tbody>
                  {alertsData.alerts.map((a) => {
                    const sb = SEVERITY_BADGE[a.severity] || SEVERITY_BADGE.medium;
                    return (
                      <tr key={a.id}>
                        <td className="mono" style={{ color: "#94a3b8" }}>{formatTime(a.created_at)}</td>
                        <td><span className={`badge ${sb.cls}`}>{sb.label}</span></td>
                        <td>
                          <div style={{ fontWeight: 500 }}>{a.rule_name}</div>
                          <div className="mono" style={{ fontSize: 10, color: "#c084fc" }}>{a.mitre_tactic} · {a.mitre_technique}</div>
                        </td>
                        <td className="mono" style={{ cursor: "pointer", color: "#38bdf8" }} onClick={() => onDrill({ src_ip: a.src_ip, dst_ip: a.dst_ip })}>{a.src_ip} → {a.dst_ip}</td>
                        <td className="mono" style={{ color: "#fbbf24" }}>{a.metric_value}</td>
                        <td><span className={`badge ${a.status === "open" ? "badge-rose" : a.status === "acknowledged" ? "badge-amber" : "badge-emerald"}`}>{a.status}</span></td>
                        <td>
                          <div style={{ display: "flex", gap: 4 }}>
                            {a.status === "open" && <button className="btn btn-sm" onClick={() => updateAlertStatus(a.id, "acknowledged")}>确认</button>}
                            {a.status !== "resolved" && <button className="btn btn-success btn-sm" onClick={() => updateAlertStatus(a.id, "resolved")}>处置</button>}
                            <button className="btn btn-danger btn-sm" onClick={() => blockFromAlert(a)}>封禁源IP</button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>规则名称</th><th>检测模型</th><th>级别</th><th>阈值</th><th>状态</th><th>操作</th></tr></thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id}>
                      <td style={{ fontWeight: 500 }}>{r.name}</td>
                      <td className="mono">{r.rule_type}</td>
                      <td><span className={`badge ${(SEVERITY_BADGE[r.severity] || SEVERITY_BADGE.medium).cls}`}>{r.severity.toUpperCase()}</span></td>
                      <td className="mono">{r.threshold_value} {r.threshold_unit}</td>
                      <td><span className={`badge ${r.enabled ? "badge-emerald" : "badge-slate"}`}>{r.enabled ? "启用" : "停用"}</span></td>
                      <td>
                        <div style={{ display: "flex", gap: 6 }}>
                          <button className="btn btn-sm" onClick={() => toggleRule(r)}>{r.enabled ? "停用" : "启用"}</button>
                          <button className="btn btn-danger btn-sm" onClick={() => deleteRule(r.id)}>删除</button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {showRuleModal && (
        <div className="modal-center" onClick={() => setShowRuleModal(false)}>
          <form className="modal-box" onClick={(e) => e.stopPropagation()} onSubmit={createRule}>
            <div className="card-title" style={{ marginBottom: 14 }}>新增检测规则</div>
            <div className="form-group"><label>规则名称</label><input className="input" required value={newRule.name} onChange={(e) => setNewRule({ ...newRule, name: e.target.value })} /></div>
            <div className="form-group"><label>检测类型</label>
              <select className="select" value={newRule.rule_type} onChange={(e) => setNewRule({ ...newRule, rule_type: e.target.value })}>
                <option value="bandwidth">单流带宽阈值</option><option value="syn_flood">SYN Flood</option><option value="port_scan">端口扫描</option><option value="exfiltration">数据外泄</option><option value="baseline">动态基线偏离</option>
              </select>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              <div className="form-group"><label>阈值</label><input className="input" type="number" required value={newRule.threshold_value} onChange={(e) => setNewRule({ ...newRule, threshold_value: Number(e.target.value) })} /></div>
              <div className="form-group"><label>单位</label><input className="input" value={newRule.threshold_unit} onChange={(e) => setNewRule({ ...newRule, threshold_unit: e.target.value })} /></div>
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setShowRuleModal(false)}>取消</button>
              <button type="submit" className="btn btn-primary">保存</button>
            </div>
          </form>
        </div>
      )}
    </>
  );
}

/* ================= 6. DEVICES & MULTI-PROTOCOL COLLECTOR PAGE ================= */
function DevicesPage({ collector, showToast, onRefreshGlobal }) {
  const [devices, setDevices] = useState([]);
  const [snifferInfo, setSnifferInfo] = useState(null);
  const [promisc, setPromisc] = useState(true);
  const [showModal, setShowModal] = useState(false);
  const [form, setForm] = useState({ name: "", ip: "", vendor: "Cisco", model: "Nexus 93180YC", protocol: "NetFlow v9", location: "华东核心机房" });

  const load = useCallback(async () => {
    try {
      const [dRes, sRes] = await Promise.all([apiFetch("/api/devices"), apiFetch("/api/sniffer/interfaces")]);
      setDevices(dRes.devices || []);
      setSnifferInfo(sRes);
    } catch (_) {}
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load]);

  const toggleNicCapture = async (iface) => {
    try {
      if (iface.capturing) {
        await apiFetch("/api/sniffer/stop", { method: "POST", body: JSON.stringify({ ifname: iface.name }) });
        showToast(`已停止网卡 ${iface.name} 实时抓包`);
      } else {
        await apiFetch("/api/sniffer/start", { method: "POST", body: JSON.stringify({ ifname: iface.name, promisc }) });
        showToast(`已开启网卡 ${iface.name} 实时抓包与 L7 DPI 解析`);
      }
      load();
      onRefreshGlobal();
    } catch (err) {
      showToast("操作失败: " + err.message);
    }
  };

  const addDevice = async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/devices", { method: "POST", body: JSON.stringify(form) });
      setShowModal(false);
      showToast("采集探针已添加");
      load();
      onRefreshGlobal();
    } catch (err) { showToast(err.message); }
  };

  const removeDevice = async (id) => {
    try {
      await apiFetch(`/api/devices/${id}`, { method: "DELETE" });
      showToast("设备已移除");
      load();
      onRefreshGlobal();
    } catch (err) { showToast(err.message); }
  };

  const db = collector?.db;
  const st = collector?.stats || {};
  const [uploading, setUploading] = useState(false);

  const handlePcapUpload = async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    setUploading(true);
    try {
      const buf = await file.arrayBuffer();
      const token = window.NFUtils.getToken();
      const headers = { "Content-Type": "application/vnd.tcpdump.pcap", "X-Filename": encodeURIComponent(file.name) };
      if (token) headers["X-Auth-Token"] = token;
      const res = await fetch("/api/ingest/pcap", { method: "POST", headers, body: buf });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      showToast(`PCAP「${file.name}」解析完成：入库 ${data.ingested} 条双向会话（L7 DPI 特征识别 ${data.dpi_identified} 条）`);
      load();
      onRefreshGlobal();
    } catch (err) {
      showToast("PCAP 解析失败: " + err.message);
    } finally {
      setUploading(false);
      e.target.value = "";
    }
  };

  return (
    <>
      {/* Live Local NIC / SPAN Mirror Sniffer Card */}
      <div className="card" style={{ borderColor: "rgba(16,185,129,0.4)" }}>
        <div className="card-header">
          <div>
            <div className="card-title">🧲 本机网卡 / 交换机镜像口实时抓包采集 (Linux AF_PACKET 零依赖)</div>
            <div className="card-subtitle">
              直接抓取本机或交换机 SPAN 镜像口真实流量并执行 L7 DPI（HTTPS SNI/JA3、HTTP、DNS、SQL、SSH 等），每 5 秒聚合入库 SQLite3
            </div>
          </div>
          <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, color: "#cbd5e1", cursor: "pointer" }}>
            <input type="checkbox" checked={promisc} onChange={(e) => setPromisc(e.target.checked)} />
            <span>开启混杂模式 (SPAN 镜像口必选)</span>
          </label>
        </div>

        {snifferInfo && !snifferInfo.af_packet_supported && (
          <div style={{ marginBottom: 10, padding: "8px 12px", borderRadius: 6, background: "rgba(245,158,11,0.12)", border: "1px solid rgba(245,158,11,0.35)", color: "#fcd34d", fontSize: 12 }}>
            当前运行环境为 <b>{snifferInfo.platform}</b>（非 Linux）。本机网卡 AF_PACKET 实时抓包将在部署至 Linux 服务器（Ubuntu / CentOS / 麒麟 / 欧拉 / UOS 等）后直接可用。
          </div>
        )}

        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>网卡名称</th><th>IPv4 地址</th><th>MAC 地址</th><th>链路状态</th><th>已捕获包数</th><th>已入库会话</th><th>采集状态</th><th>操作</th></tr>
            </thead>
            <tbody>
              {(snifferInfo?.interfaces || []).map((ifc) => (
                <tr key={ifc.name}>
                  <td className="mono" style={{ fontWeight: 600, color: "#38bdf8" }}>{ifc.name}</td>
                  <td className="mono">{ifc.ip}</td>
                  <td className="mono" style={{ color: "#94a3b8" }}>{ifc.mac}</td>
                  <td><span className={`badge ${ifc.state === "up" ? "badge-emerald" : "badge-slate"}`}>{ifc.state}</span></td>
                  <td className="mono">{formatNum(ifc.packets_captured)}</td>
                  <td className="mono">{formatNum(ifc.flows_flushed)}</td>
                  <td>
                    <span className={`badge ${ifc.capturing ? "badge-emerald" : "badge-slate"}`}>
                      {ifc.capturing ? "● 抓包中" : "未开启"}
                    </span>
                  </td>
                  <td>
                    <button
                      className={`btn btn-sm ${ifc.capturing ? "btn-danger" : "btn-primary"}`}
                      disabled={!snifferInfo?.af_packet_supported}
                      onClick={() => toggleNicCapture(ifc)}
                    >
                      {ifc.capturing ? "停止抓包" : "开启抓包"}
                    </button>
                  </td>
                </tr>
              ))}
              {(!snifferInfo?.interfaces || snifferInfo.interfaces.length === 0) && (
                <tr><td colSpan={8} style={{ textAlign: "center", color: "#64748b", padding: 14 }}>未检测到可用物理/虚拟网卡</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card" style={{ borderColor: "rgba(6,182,212,0.4)" }}>
        <div className="card-header">
          <div>
            <div className="card-title">📥 真实抓包文件深度分析 (PCAP L2–L7 DPI Ingestion)</div>
            <div className="card-subtitle">上传 Wireshark / tcpdump / 镜像口捕获的 .pcap 文件，自动解析 L7 应用（TLS SNI/JA3、HTTP、DNS、SQL、SSH、SMB、QUIC）及真实 TCP RTT/重传</div>
          </div>
          <label className="btn btn-primary btn-sm" style={{ cursor: "pointer" }}>
            {uploading ? "解析中..." : "上传 .pcap 文件并深度分析"}
            <input type="file" accept=".pcap,.cap" style={{ display: "none" }} onChange={handlePcapUpload} disabled={uploading} />
          </label>
        </div>
        <div style={{ fontSize: 12, color: "#94a3b8", lineHeight: 1.7 }}>
          <b>生产设备对接地址：</b>
          <span className="mono" style={{ color: "#38bdf8", marginLeft: 8 }}>NetFlow v5/v9/IPFIX(NBAR2) → UDP:{collector?.udp_port || 2055}</span>
          <span style={{ margin: "0 10px", color: "#475569" }}>|</span>
          <span className="mono" style={{ color: "#34d399" }}>sFlow v5 (含 L7 DPI) → UDP:{collector?.sflow_port || 6343}</span>
          <span style={{ margin: "0 10px", color: "#475569" }}>|</span>
          <span className="mono" style={{ color: "#c084fc" }}>PCAP API → POST /api/ingest/pcap</span>
        </div>
      </div>
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">采集探针与接口利用率 (Exporters & Interfaces)</div>
            <div className="card-subtitle">支持 NetFlow v5 / NetFlow v9 / IPFIX / sFlow v5 自动发现与云流日志接入</div>
          </div>
          <button className="btn btn-primary btn-sm" onClick={() => setShowModal(true)}>+ 添加采集设备</button>
        </div>
        <div style={{ display: "grid", gap: 12 }}>
          {devices.map((d) => (
            <div key={d.id} style={{ background: "#0b1220", border: "1px solid #1e293b", borderRadius: 8, padding: 14 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10, flexWrap: "wrap", gap: 8 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span className="dot green" /><strong>{d.name}</strong>
                  <span className="mono" style={{ color: "#38bdf8" }}>{d.ip}</span>
                  <span className="badge badge-cyan">{d.protocol}</span>
                  <span className="badge badge-slate">{d.vendor} {d.model}</span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span className="mono" style={{ color: "#94a3b8", fontSize: 12 }}>1h: {formatNum(d.flows_1h)} flows ({formatBytes(d.bytes_1h)})</span>
                  <button className="btn btn-danger btn-sm" onClick={() => removeDevice(d.id)}>移除</button>
                </div>
              </div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>接口</th><th>描述</th><th>速率</th><th>入向 (In)</th><th>出向 (Out)</th><th>状态</th></tr></thead>
                  <tbody>
                    {(d.interfaces || []).map((iface) => (
                      <tr key={iface.id}>
                        <td className="mono">{iface.name}</td>
                        <td style={{ color: "#94a3b8" }}>{iface.description}</td>
                        <td className="mono">{iface.speed_mbps / 1000} Gbps</td>
                        <td className="mono" style={{ color: "#34d399" }}>{formatBps(iface.in_bps)}</td>
                        <td className="mono" style={{ color: "#38bdf8" }}>{formatBps(iface.out_bps)}</td>
                        <td><span className="badge badge-emerald">{iface.status.toUpperCase()}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <div className="card-header"><div className="card-title">多协议采集引擎与 SQLite3 分层降采样存储状态</div></div>
        <div className="kv-grid">
          <div className="kv-k">多协议 UDP 采集</div>
          <div className="kv-v">
            NetFlow v5/v9/IPFIX (UDP:{collector?.udp_port}) · sFlow v5 (UDP:{collector?.sflow_port}) · 已缓存模板: {collector?.templates_cached || 0}
          </div>
          <div className="kv-k">协议包计数</div>
          <div className="kv-v">
            NFv5: {st.nf5_packets || 0} · NFv9: {st.nf9_packets || 0} · IPFIX: {st.ipfix_packets || 0} · sFlow v5: {st.sflow_packets || 0} · Cloud: {st.cloud_ingested || 0}
          </div>
          <div className="kv-k">SQLite3 存储引擎</div>
          <div className="kv-v">{db?.sqlite_version} (WAL) · 文件: {formatBytes(db?.size_bytes || 0)} + WAL {formatBytes(db?.wal_bytes || 0)}</div>
          <div className="kv-k">原始表 & 降采样表</div>
          <div className="kv-v">
            flows: {formatNum(db?.tables?.flows)} · rollup_1m: {formatNum(db?.tables?.flow_rollup_1m)} · rollup_1h: {formatNum(db?.tables?.flow_rollup_1h)} · iocs: {db?.tables?.threat_iocs} · assets: {db?.tables?.assets}
          </div>
        </div>
      </div>

      {showModal && (
        <div className="modal-center" onClick={() => setShowModal(false)}>
          <form className="modal-box" onClick={(e) => e.stopPropagation()} onSubmit={addDevice}>
            <div className="card-title" style={{ marginBottom: 14 }}>添加网络采集设备</div>
            <div className="form-group"><label>设备名称</label><input className="input" required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div className="form-group"><label>管理 IP</label><input className="input mono" required value={form.ip} onChange={(e) => setForm({ ...form, ip: e.target.value })} /></div>
            <div className="form-group"><label>协议</label>
              <select className="select" value={form.protocol} onChange={(e) => setForm({ ...form, protocol: e.target.value })}>
                <option value="NetFlow v9">NetFlow v9</option><option value="NetFlow v5">NetFlow v5</option><option value="IPFIX">IPFIX</option><option value="sFlow v5">sFlow v5</option>
              </select>
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setShowModal(false)}>取消</button>
              <button type="submit" className="btn btn-primary">确认添加</button>
            </div>
          </form>
        </div>
      )}
    </>
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(<App />);
