// Enterprise Modules for Allenit流量分析系统:
// 1. NPMD & QoS Performance Analytics
// 2. Threat Intelligence (IOC) & SOAR Blocklist
// 3. CMDB Assets & Cloud Flow Log Ingestion
// 4. Enterprise Governance (Alert Channels, Reports, RBAC Audit Logs)

const { useState: useSt, useEffect: useEf, useCallback: useCb } = React;

/* ================= NPMD & QoS PERFORMANCE PAGE ================= */
function NpmQosPage({ range, autoRefresh, onDrill }) {
  const { formatBytes, formatNum, apiFetch } = window.NFUtils;
  const { LatencyTrendChart } = window.NFCharts;
  const [data, setData] = useSt(null);

  const load = useCb(async () => {
    try {
      setData(await apiFetch(`/api/npm?range=${range}`));
    } catch (_) {}
  }, [range]);

  useEf(() => {
    load();
    if (!autoRefresh) return;
    const t = setInterval(load, 6000);
    return () => clearInterval(t);
  }, [load, autoRefresh]);

  if (!data) return <div className="card">正在加载网络性能与 QoS 数据...</div>;
  const o = data.overall || {};

  return (
    <>
      <div className="kpi-grid">
        <div className="kpi-card" style={{ "--kpi-color": "#06b6d4" }}>
          <div className="kpi-label"><span>平均网络时延 (TCP RTT)</span><span className="badge badge-cyan">NET</span></div>
          <div className="kpi-value">{o.avg_rtt_ms || 0} ms</div>
          <div className="kpi-sub">峰值 RTT {o.max_rtt_ms || 0} ms</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": "#a855f7" }}>
          <div className="kpi-label"><span>应用首包响应 (TTFB)</span><span className="badge badge-purple">APP</span></div>
          <div className="kpi-value">{o.avg_ttfb_ms || 0} ms</div>
          <div className="kpi-sub">用于定界“网络慢 vs 应用服务器慢”</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": o.retrans_rate_pct > 1 ? "#f43f5e" : "#10b981" }}>
          <div className="kpi-label"><span>TCP 重传率 (Retrans)</span><span className="badge badge-amber">LOSS</span></div>
          <div className="kpi-value">{o.retrans_rate_pct || 0}%</div>
          <div className="kpi-sub">累计重传包 {formatNum(o.retrans_packets)} pkts</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": "#f59e0b" }}>
          <div className="kpi-label"><span>TCP 零窗口拥塞 (ZeroWin)</span><span className="badge badge-rose">CONG</span></div>
          <div className="kpi-value">{formatNum(o.zero_window_events)}</div>
          <div className="kpi-sub">接收端缓冲区满事件计数</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <div>
              <div className="card-title">网络时延 (RTT) vs 应用响应 (TTFB) 趋势</div>
              <div className="card-subtitle">青线: 网络往返时延 RTT · 紫线: 服务端应用响应 TTFB</div>
            </div>
          </div>
          <LatencyTrendChart data={data.latency_trend} />
        </div>

        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <div className="card-title">QoS / DSCP 队列流量分布 (CBQoS)</div>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>QoS 类别</th><th>流数</th><th>平均 RTT</th><th>流量体积</th></tr>
              </thead>
              <tbody>
                {(data.qos || []).map((q) => (
                  <tr key={q.qos_class}>
                    <td><span className="badge badge-cyan">{q.qos_class}</span></td>
                    <td className="mono">{formatNum(q.flows)}</td>
                    <td className="mono">{q.avg_rtt} ms</td>
                    <td className="mono">{formatBytes(q.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="grid-2-equal">
        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <div>
              <div className="card-title">业务系统 SLA 健康度视图</div>
              <div className="card-subtitle">基于 CMDB 资产自动按业务系统聚合时延与吞吐</div>
            </div>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>业务系统</th><th>主机数</th><th>RTT / TTFB</th><th>重传</th><th>流量</th></tr>
              </thead>
              <tbody>
                {(data.business_health || []).map((b) => (
                  <tr key={b.business_group}>
                    <td style={{ fontWeight: 600 }}>{b.business_group}</td>
                    <td className="mono">{b.host_count}</td>
                    <td className="mono">{b.avg_rtt}ms / {b.avg_ttfb}ms</td>
                    <td className="mono" style={{ color: b.retrans > 20 ? "#fb7185" : "#34d399" }}>{b.retrans}</td>
                    <td className="mono">{formatBytes(b.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <div>
              <div className="card-title">高时延 / 异常性能 Top 会话对</div>
              <div className="card-subtitle">点击下钻查看对应流明细并下载 PCAP</div>
            </div>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>会话对</th><th>应用</th><th>RTT</th><th>TTFB</th><th>重传/零窗</th></tr>
              </thead>
              <tbody>
                {(data.slow_pairs || []).slice(0, 8).map((p, idx) => (
                  <tr key={idx} className="clickable" onClick={() => onDrill({ src_ip: p.src_ip, dst_ip: p.dst_ip })}>
                    <td className="mono">{p.src_ip} → {p.dst_ip}</td>
                    <td><span className="badge badge-slate">{p.app_name}</span></td>
                    <td className="mono" style={{ color: p.avg_rtt > 80 ? "#fb7185" : "#38bdf8" }}>{p.avg_rtt}ms</td>
                    <td className="mono" style={{ color: "#c084fc" }}>{p.avg_ttfb}ms</td>
                    <td className="mono">{p.retrans} / {p.zero_win}</td>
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

/* ================= THREAT INTEL (IOC) & SOAR PAGE ================= */
function ThreatIntelSoarPage({ showToast, onDrill }) {
  const { formatTime, apiFetch } = window.NFUtils;
  const [iocs, setIocs] = useSt([]);
  const [blocks, setBlocks] = useSt([]);
  const [newIoc, setNewIoc] = useSt({ indicator: "", ioc_type: "ip", threat_type: "C2", severity: "critical", source: "人工情报录入" });
  const [newBlock, setNewBlock] = useSt({ ip: "", reason: "异常外连/恶意扫描", action_target: "BJ-EDGE-FW-01 (ACL Deny)" });

  const load = useCb(async () => {
    try {
      const [iRes, bRes] = await Promise.all([apiFetch("/api/iocs"), apiFetch("/api/blocklist")]);
      setIocs(iRes.iocs || []);
      setBlocks(bRes.items || []);
    } catch (_) {}
  }, []);

  useEf(() => { load(); }, [load]);

  const addIoc = async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/iocs", { method: "POST", body: JSON.stringify(newIoc) });
      setNewIoc({ indicator: "", ioc_type: "ip", threat_type: "C2", severity: "critical", source: "人工情报录入" });
      showToast("威胁情报 IOC 已入库并实时生效");
      load();
    } catch (err) { showToast("添加失败: " + err.message); }
  };

  const delIoc = async (id) => {
    try {
      await apiFetch(`/api/iocs/${id}`, { method: "DELETE" });
      showToast("IOC 已删除");
      load();
    } catch (err) { showToast(err.message); }
  };

  const addBlock = async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/blocklist", { method: "POST", body: JSON.stringify(newBlock) });
      setNewBlock({ ip: "", reason: "异常外连/恶意扫描", action_target: "BJ-EDGE-FW-01 (ACL Deny)" });
      showToast("SOAR 封禁策略已下发至边界防火墙");
      load();
    } catch (err) { showToast("封禁失败: " + err.message); }
  };

  const unblock = async (id) => {
    try {
      await apiFetch(`/api/blocklist/${id}`, { method: "DELETE" });
      showToast("已解除 IP 封禁");
      load();
    } catch (err) { showToast(err.message); }
  };

  return (
    <>
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">🧬 威胁情报库 (Threat Intelligence IOC 实时碰撞)</div>
            <div className="card-subtitle">支持 IP / 恶意域名 (SNI & DNS) / TLS JA3 指纹实时匹配，命中即触发 MITRE ATT&CK 告警</div>
          </div>
        </div>
        <form className="filter-bar" onSubmit={addIoc}>
          <input className="input mono" required placeholder="指标值 (IP / 域名 / JA3)" value={newIoc.indicator} onChange={(e) => setNewIoc({ ...newIoc, indicator: e.target.value })} style={{ width: 220 }} />
          <select className="select" value={newIoc.ioc_type} onChange={(e) => setNewIoc({ ...newIoc, ioc_type: e.target.value })}>
            <option value="ip">IP 地址</option>
            <option value="domain">恶意域名</option>
            <option value="ja3">JA3 指纹</option>
          </select>
          <input className="input" placeholder="威胁类型 (如 C2/Botnet)" value={newIoc.threat_type} onChange={(e) => setNewIoc({ ...newIoc, threat_type: e.target.value })} style={{ width: 140 }} />
          <select className="select" value={newIoc.severity} onChange={(e) => setNewIoc({ ...newIoc, severity: e.target.value })}>
            <option value="critical">CRITICAL</option>
            <option value="high">HIGH</option>
            <option value="medium">MEDIUM</option>
          </select>
          <button type="submit" className="btn btn-primary btn-sm">+ 添加 IOC</button>
        </form>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>IOC 指标</th><th>类型</th><th>威胁分类</th><th>级别</th><th>ATT&CK 战术</th><th>情报来源</th><th>命中次数</th><th>操作</th></tr>
            </thead>
            <tbody>
              {iocs.map((i) => (
                <tr key={i.id}>
                  <td className="mono" style={{ color: "#fb7185", cursor: "pointer" }} onClick={() => onDrill(i.ioc_type === "ip" ? { ip: i.indicator } : { sni: i.indicator })}>{i.indicator}</td>
                  <td><span className="badge badge-slate">{i.ioc_type.toUpperCase()}</span></td>
                  <td>{i.threat_type}</td>
                  <td><span className={`badge ${i.severity === "critical" ? "badge-rose" : "badge-amber"}`}>{i.severity.toUpperCase()}</span></td>
                  <td className="mono" style={{ color: "#94a3b8" }}>{i.mitre_tactic} ({i.mitre_technique})</td>
                  <td style={{ color: "#94a3b8" }}>{i.source}</td>
                  <td className="mono" style={{ color: i.hits > 0 ? "#fbbf24" : "#64748b" }}>{i.hits}</td>
                  <td><button className="btn btn-danger btn-sm" onClick={() => delIoc(i.id)}>删除</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">🚧 SOAR 自动化响应与防火墙封禁列表 (Blocklist)</div>
            <div className="card-subtitle">联动边界防火墙 / 核心交换机 ACL 执行源 IP 阻断，所有操作写入审计日志</div>
          </div>
        </div>
        <form className="filter-bar" onSubmit={addBlock}>
          <input className="input mono" required placeholder="需封禁的 IP" value={newBlock.ip} onChange={(e) => setNewBlock({ ...newBlock, ip: e.target.value })} style={{ width: 170 }} />
          <input className="input" placeholder="封禁原因" value={newBlock.reason} onChange={(e) => setNewBlock({ ...newBlock, reason: e.target.value })} style={{ width: 220 }} />
          <input className="input" placeholder="执行设备" value={newBlock.action_target} onChange={(e) => setNewBlock({ ...newBlock, action_target: e.target.value })} style={{ width: 200 }} />
          <button type="submit" className="btn btn-danger btn-sm">下发封禁</button>
        </form>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>封禁 IP</th><th>封禁原因</th><th>联动设备</th><th>操作人</th><th>下发时间</th><th>状态</th><th>操作</th></tr>
            </thead>
            <tbody>
              {blocks.map((b) => (
                <tr key={b.id}>
                  <td className="mono" style={{ color: "#fb7185" }}>{b.ip}</td>
                  <td>{b.reason}</td>
                  <td className="mono">{b.action_target}</td>
                  <td>{b.blocked_by}</td>
                  <td className="mono" style={{ color: "#94a3b8" }}>{formatTime(b.created_at)}</td>
                  <td><span className="badge badge-rose">BLOCKED</span></td>
                  <td><button className="btn btn-sm" onClick={() => unblock(b.id)}>解封</button></td>
                </tr>
              ))}
              {blocks.length === 0 && (
                <tr><td colSpan={7} style={{ textAlign: "center", color: "#64748b", padding: 18 }}>当前无活跃封禁 IP（可在告警页一键联动封禁或在此手动添加）</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}

/* ================= CMDB ASSETS & CLOUD FLOWS PAGE ================= */
function AssetsCloudPage({ showToast, onDrill }) {
  const { formatBytes, apiFetch } = window.NFUtils;
  const [assets, setAssets] = useSt([]);
  const [form, setForm] = useSt({ ip_cidr: "", hostname: "", business_group: "核心交易系统", zone: "Core-App", owner: "基础架构部", criticality: "high" });
  const [cloudText, setCloudText] = useSt("");

  const load = useCb(async () => {
    try {
      const res = await apiFetch("/api/assets");
      setAssets(res.assets || []);
    } catch (_) {}
  }, []);

  useEf(() => { load(); }, [load]);

  const addAsset = async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/assets", { method: "POST", body: JSON.stringify(form) });
      setForm({ ip_cidr: "", hostname: "", business_group: "核心交易系统", zone: "Core-App", owner: "基础架构部", criticality: "high" });
      showToast("资产已录入 CMDB");
      load();
    } catch (err) { showToast("添加失败: " + err.message); }
  };

  const delAsset = async (id) => {
    try {
      await apiFetch(`/api/assets/${id}`, { method: "DELETE" });
      showToast("资产已移除");
      load();
    } catch (err) { showToast(err.message); }
  };

  const [provider, setProvider] = useSt("AWS VPC Flow");

  const ingestCloud = async () => {
    if (!cloudText.trim()) return;
    try {
      const res = await apiFetch("/api/ingest/cloud-flows", {
        method: "POST",
        body: JSON.stringify({ provider, lines: cloudText }),
      });
      showToast(`已成功解析并入库 ${res.ingested} 条云流日志`);
      setCloudText("");
    } catch (err) { showToast("导入失败: " + err.message); }
  };

  return (
    <>
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">📦 资产与业务分组管理 (CMDB Asset Inventory)</div>
            <div className="card-subtitle">关联主机 IP、业务系统、责任团队与重要等级，自动支撑业务 SLA 视图与告警溯源</div>
          </div>
        </div>
        <form className="filter-bar" onSubmit={addAsset}>
          <input className="input mono" required placeholder="IP / CIDR" value={form.ip_cidr} onChange={(e) => setForm({ ...form, ip_cidr: e.target.value })} style={{ width: 140 }} />
          <input className="input" required placeholder="主机名" value={form.hostname} onChange={(e) => setForm({ ...form, hostname: e.target.value })} style={{ width: 140 }} />
          <input className="input" placeholder="所属业务系统" value={form.business_group} onChange={(e) => setForm({ ...form, business_group: e.target.value })} style={{ width: 140 }} />
          <input className="input" placeholder="责任团队" value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} style={{ width: 120 }} />
          <select className="select" value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value })}>
            <option value="critical">核心 Critical</option>
            <option value="high">重要 High</option>
            <option value="medium">一般 Medium</option>
          </select>
          <button type="submit" className="btn btn-primary btn-sm">+ 录入资产</button>
        </form>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>IP / CIDR</th><th>主机名</th><th>所属业务系统</th><th>安全域</th><th>责任人</th><th>重要级</th><th>1h 流量</th><th>未处理告警</th><th>操作</th></tr>
            </thead>
            <tbody>
              {assets.map((a) => (
                <tr key={a.id}>
                  <td className="mono" style={{ color: "#38bdf8", cursor: "pointer" }} onClick={() => onDrill({ ip: a.ip_cidr })}>{a.ip_cidr}</td>
                  <td className="mono">{a.hostname}</td>
                  <td style={{ fontWeight: 500 }}>{a.business_group}</td>
                  <td><span className="badge badge-slate">{a.zone}</span></td>
                  <td style={{ color: "#94a3b8" }}>{a.owner}</td>
                  <td><span className={`badge ${a.criticality === "critical" ? "badge-rose" : a.criticality === "high" ? "badge-amber" : "badge-blue"}`}>{a.criticality.toUpperCase()}</span></td>
                  <td className="mono">{formatBytes(a.bytes_1h)}</td>
                  <td className="mono" style={{ color: a.open_alerts > 0 ? "#fb7185" : "#34d399" }}>{a.open_alerts}</td>
                  <td><button className="btn btn-danger btn-sm" onClick={() => delAsset(a.id)}>删除</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">☁️ 云流日志接入 (AWS VPC Flow Logs / 阿里云 / Azure NSG)</div>
            <div className="card-subtitle">粘贴标准 AWS VPC Flow Log v2 文本行，系统自动解析入库 SQLite3 并触发威胁情报与安全规则检测</div>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <select className="select" value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="AWS VPC Flow">AWS VPC Flow Logs</option>
              <option value="Aliyun Flow Log">阿里云 VPC 流日志</option>
              <option value="Azure NSG Flow">Azure NSG Flow Logs</option>
              <option value="Huawei Cloud VPC">华为云 VPC 流日志</option>
            </select>
            <button className="btn btn-primary btn-sm" onClick={ingestCloud}>解析并入库</button>
          </div>
        </div>
        <textarea
          className="input mono"
          rows={4}
          style={{ width: "100%", resize: "vertical" }}
          placeholder="例如: 2 123456789010 eni-xxxx 10.200.1.15 52.94.236.248 54312 443 6 420 584200 1700000000 1700000030 ACCEPT OK"
          value={cloudText}
          onChange={(e) => setCloudText(e.target.value)}
        />
      </div>
    </>
  );
}

/* ================= GOVERNANCE: CHANNELS, REPORTS & AUDIT ================= */
function GovernancePage({ range, showToast }) {
  const { formatBytes, formatNum, formatTime, apiFetch } = window.NFUtils;
  const [subTab, setSubTab] = useSt("channels");
  const [channels, setChannels] = useSt([]);
  const [notifLogs, setNotifLogs] = useSt([]);
  const [auditLogs, setAuditLogs] = useSt([]);
  const [report, setReport] = useSt(null);
  const [chForm, setChForm] = useSt({ name: "", channel_type: "dingtalk", endpoint: "", min_severity: "high" });

  const load = useCb(async () => {
    try {
      const [c, nl, al, rp] = await Promise.all([
        apiFetch("/api/channels"),
        apiFetch("/api/notification-logs"),
        apiFetch("/api/audit-logs"),
        apiFetch(`/api/reports/summary?range=${range}`),
      ]);
      setChannels(c.channels || []);
      setNotifLogs(nl.logs || []);
      setAuditLogs(al.logs || []);
      setReport(rp);
    } catch (_) {}
  }, [range]);

  useEf(() => { load(); }, [load]);

  const addChannel = async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/channels", { method: "POST", body: JSON.stringify(chForm) });
      setChForm({ name: "", channel_type: "dingtalk", endpoint: "", min_severity: "high" });
      showToast("告警通知渠道已添加");
      load();
    } catch (err) { showToast(err.message); }
  };

  const testChannel = async (id) => {
    try {
      await apiFetch(`/api/channels/${id}/test`, { method: "POST" });
      showToast("已发送连通性测试消息，请查看推送记录");
      load();
    } catch (err) { showToast(err.message); }
  };

  const delChannel = async (id) => {
    try {
      await apiFetch(`/api/channels/${id}`, { method: "DELETE" });
      showToast("渠道已删除");
      load();
    } catch (err) { showToast(err.message); }
  };

  return (
    <div className="card">
      <div className="tabs">
        <button className={`tab-btn ${subTab === "channels" ? "active" : ""}`} onClick={() => setSubTab("channels")}>
          📢 外部告警推送渠道 ({channels.length})
        </button>
        <button className={`tab-btn ${subTab === "reports" ? "active" : ""}`} onClick={() => setSubTab("reports")}>
          📄 运营报表中心
        </button>
        <button className={`tab-btn ${subTab === "audit" ? "active" : ""}`} onClick={() => setSubTab("audit")}>
          🔐 RBAC 操作审计日志 ({auditLogs.length})
        </button>
      </div>

      {subTab === "channels" && (
        <>
          <form className="filter-bar" onSubmit={addChannel}>
            <input className="input" required placeholder="渠道名称" value={chForm.name} onChange={(e) => setChForm({ ...chForm, name: e.target.value })} style={{ width: 160 }} />
            <select className="select" value={chForm.channel_type} onChange={(e) => setChForm({ ...chForm, channel_type: e.target.value })}>
              <option value="dingtalk">钉钉机器人</option>
              <option value="wecom">企业微信</option>
              <option value="feishu">飞书 Webhook</option>
              <option value="webhook">通用 Webhook</option>
              <option value="syslog">SIEM Syslog</option>
            </select>
            <input className="input mono" required placeholder="Webhook URL / Syslog 地址" value={chForm.endpoint} onChange={(e) => setChForm({ ...chForm, endpoint: e.target.value })} style={{ width: 260 }} />
            <select className="select" value={chForm.min_severity} onChange={(e) => setChForm({ ...chForm, min_severity: e.target.value })}>
              <option value="critical">仅 Critical</option>
              <option value="high">High 及以上</option>
              <option value="medium">Medium 及以上</option>
            </select>
            <button type="submit" className="btn btn-primary btn-sm">+ 添加渠道</button>
          </form>

          <div className="table-wrap" style={{ marginBottom: 18 }}>
            <table>
              <thead>
                <tr><th>渠道名称</th><th>类型</th><th>目标地址</th><th>最低级别</th><th>操作</th></tr>
              </thead>
              <tbody>
                {channels.map((ch) => (
                  <tr key={ch.id}>
                    <td style={{ fontWeight: 500 }}>{ch.name}</td>
                    <td><span className="badge badge-cyan">{ch.channel_type.toUpperCase()}</span></td>
                    <td className="mono" style={{ color: "#94a3b8" }}>{ch.endpoint}</td>
                    <td><span className="badge badge-amber">{ch.min_severity.toUpperCase()}</span></td>
                    <td>
                      <div style={{ display: "flex", gap: 6 }}>
                        <button className="btn btn-success btn-sm" onClick={() => testChannel(ch.id)}>测试推送</button>
                        <button className="btn btn-danger btn-sm" onClick={() => delChannel(ch.id)}>删除</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="card-title" style={{ marginBottom: 8 }}>近期推送记录 (Notification Delivery Logs)</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>时间</th><th>渠道</th><th>告警摘要</th><th>状态</th><th>详情</th></tr>
              </thead>
              <tbody>
                {notifLogs.map((l) => (
                  <tr key={l.id}>
                    <td className="mono" style={{ color: "#94a3b8" }}>{formatTime(l.created_at)}</td>
                    <td>{l.channel_name}</td>
                    <td>{l.alert_summary}</td>
                    <td><span className={`badge ${l.status === "failed" ? "badge-rose" : "badge-emerald"}`}>{l.status.toUpperCase()}</span></td>
                    <td style={{ color: "#94a3b8" }}>{l.detail}</td>
                  </tr>
                ))}
                {notifLogs.length === 0 && (
                  <tr><td colSpan={5} style={{ textAlign: "center", color: "#64748b", padding: 16 }}>暂无推送记录，点击上方“测试推送”或触发告警后即可查看</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {subTab === "reports" && report && (
        <div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
            <div>
              <div className="card-title">全流量分析与安全运营汇总报告 ({report.range})</div>
              <div className="card-subtitle">支持一键导出可打印 HTML / PDF 归档报告</div>
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <button className="btn btn-primary btn-sm" onClick={() => window.NFUtils.openHtmlReport(`/api/reports/export-html?range=${range}`).catch((e) => showToast(e.message))}>
                🖨️ 导出 / 打印 HTML 报告
              </button>
              <button className="btn btn-sm" onClick={() => window.NFUtils.downloadFile(`/api/reports/summary?range=${range}`, `allenit_report_${range}.json`).catch((e) => showToast(e.message))}>
                下载 JSON 报表
              </button>
            </div>
          </div>

          <div className="kpi-grid">
            <div className="kpi-card"><div className="kpi-label">窗口总流量</div><div className="kpi-value">{formatBytes(report.traffic.bytes)}</div><div className="kpi-sub">{formatNum(report.traffic.flows)} flows</div></div>
            <div className="kpi-card"><div className="kpi-label">平均网络时延</div><div className="kpi-value">{report.traffic.avg_rtt} ms</div><div className="kpi-sub">重传 {formatNum(report.traffic.retrans)} pkts</div></div>
            <div className="kpi-card"><div className="kpi-label">SOAR 封禁 IP</div><div className="kpi-value">{report.blocked_ips_count}</div><div className="kpi-sub">当前活跃阻断策略</div></div>
            <div className="kpi-card"><div className="kpi-label">告警分级统计</div><div className="kpi-value">{(report.alerts_by_severity || []).reduce((a, b) => a + b.cnt, 0)}</div><div className="kpi-sub">{(report.alerts_by_severity || []).map((x) => `${x.severity}:${x.cnt}`).join(" · ")}</div></div>
          </div>
        </div>
      )}

      {subTab === "audit" && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>时间</th><th>操作账号</th><th>角色</th><th>动作</th><th>目标对象</th><th>详情</th></tr>
            </thead>
            <tbody>
              {auditLogs.map((l) => (
                <tr key={l.id}>
                  <td className="mono" style={{ color: "#94a3b8" }}>{formatTime(l.created_at)}</td>
                  <td className="mono" style={{ color: "#38bdf8" }}>{l.username}</td>
                  <td><span className="badge badge-purple">{l.role.toUpperCase()}</span></td>
                  <td className="mono">{l.action}</td>
                  <td className="mono">{l.target}</td>
                  <td style={{ color: "#cbd5e1" }}>{l.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

window.NFEnterprisePages = { NpmQosPage, ThreatIntelSoarPage, AssetsCloudPage, GovernancePage };
