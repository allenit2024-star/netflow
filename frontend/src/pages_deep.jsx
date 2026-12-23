// Deep Traffic Analysis Workbench Views (Colasoft nChronos / ExtraHop / Kentik / QAX Tianyan grade)

const { useState: dUseState, useEffect: dUseEffect, useCallback: dUseCallback } = React;

/* ================= 1. PROTOCOL HIERARCHY, PACKET SIZE & ZONE MATRIX ================= */
function ProtocolAnalysisPage({ range, autoRefresh, onDrill }) {
  const { formatBytes, formatNum, apiFetch } = window.NFUtils;
  const { PacketSizeHistogram, ZoneMatrixHeatmap } = window.NFDeepCharts;
  const [protoData, setProtoData] = dUseState(null);
  const [zoneData, setZoneData] = dUseState(null);
  const [collapsed, setCollapsed] = dUseState({});

  const load = dUseCallback(async () => {
    try {
      const [p, z] = await Promise.all([
        apiFetch(`/api/analysis/protocol-hierarchy?range=${range}`),
        apiFetch(`/api/analysis/zone-matrix?range=${range}`),
      ]);
      setProtoData(p);
      setZoneData(z);
    } catch (_) {}
  }, [range]);

  dUseEffect(() => {
    load();
    if (!autoRefresh) return;
    const t = setInterval(load, 8000);
    return () => clearInterval(t);
  }, [load, autoRefresh]);

  const toggleNode = (key) => setCollapsed((prev) => ({ ...prev, [key]: !prev[key] }));

  if (!protoData) return <div className="card">正在加载 L2-L7 协议层级树与包长分布...</div>;

  const renderTreeRows = (node, depth = 0, prefix = "") => {
    const key = `${prefix}/${node.name}`;
    const hasKids = node.children && node.children.length > 0;
    const isCollapsed = !!collapsed[key];
    const layerColor =
      node.layer === "L2/L3" ? "badge-purple" :
      node.layer === "L4" ? "badge-blue" :
      node.layer === "L7-Cat" ? "badge-amber" : "badge-cyan";

    const rows = [
      <tr key={key}>
        <td style={{ paddingLeft: 10 + depth * 22 }}>
          {hasKids ? (
            <span onClick={() => toggleNode(key)} style={{ cursor: "pointer", marginRight: 6, color: "#38bdf8", fontFamily: "monospace" }}>
              {isCollapsed ? "▸" : "▾"}
            </span>
          ) : (
            <span style={{ marginRight: 14, color: "#475569" }}>•</span>
          )}
          <span className={`badge ${layerColor}`} style={{ marginRight: 6 }}>{node.layer}</span>
          <strong style={{ color: depth === 0 ? "#f8fafc" : "#e2e8f0" }}>{node.name}</strong>
        </td>
        <td>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <div className="bar-track" style={{ width: 95 }}>
              <div className="bar-fill" style={{ width: `${Math.min(100, node.pct)}%` }} />
            </div>
            <span className="mono">{node.pct}%</span>
          </div>
        </td>
        <td className="mono">{formatBytes(node.bytes)}</td>
        <td className="mono">{formatNum(node.packets)}</td>
        <td className="mono">{formatNum(node.flows)}</td>
        <td className="mono" style={{ color: "#94a3b8" }}>{node.avg_pkt_size} B</td>
        <td>
          {node.layer === "L7" && (
            <button className="btn btn-sm" onClick={() => onDrill({ app: node.name })}>下钻流</button>
          )}
          {node.layer === "L4" && (
            <button className="btn btn-sm" onClick={() => onDrill({ protocol: node.name })}>下钻协议</button>
          )}
        </td>
      </tr>,
    ];

    if (hasKids && !isCollapsed) {
      node.children.forEach((child) => {
        rows.push(...renderTreeRows(child, depth + 1, key));
      });
    }
    return rows;
  };

  return (
    <>
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">🌲 L2–L7 协议层级树分析 (Protocol Hierarchy Tree)</div>
            <div className="card-subtitle">参考科来 nChronos / Wireshark 协议树：支持逐层折叠展开，透视各层字节占比、平均包长与流数</div>
          </div>
          <span className="badge badge-cyan">总计 {formatBytes(protoData.total_bytes)} · {formatNum(protoData.total_packets)} pkts</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>协议层级 (L2 → L4 → 分类 → L7)</th><th>流量占比</th><th>总字节</th><th>包数</th><th>流数</th><th>平均包长</th><th>操作</th></tr>
            </thead>
            <tbody>{renderTreeRows(protoData.tree)}</tbody>
          </table>
        </div>
      </div>

      <div className="grid-2-equal">
        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <div>
              <div className="card-title">📊 数据包包长分布直方图 (Packet Size Distribution)</div>
              <div className="card-subtitle">小包(&lt;128B)激增常对应 SYN Flood/扫描/VoIP，大包(1024-1518B)对应文件/备份传输</div>
            </div>
          </div>
          <PacketSizeHistogram data={protoData.packet_sizes} />
        </div>

        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <div>
              <div className="card-title">🔥 安全域间通信矩阵热力图 (Zone-to-Zone Matrix)</div>
              <div className="card-subtitle">展示 External / DMZ / Core-App / Database / Office 跨域流量与平均时延</div>
            </div>
          </div>
          {zoneData && (
            <ZoneMatrixHeatmap
              zones={zoneData.zones}
              matrix={zoneData.matrix}
              onCellClick={(sz, dz) => onDrill({ direction: sz === "External" ? "INBOUND" : dz === "External" ? "OUTBOUND" : "EAST-WEST" })}
            />
          )}
        </div>
      </div>
    </>
  );
}

/* ================= 2. DEEP TCP EXPERT DIAGNOSTICS & SESSION RECONSTRUCTION ================= */
function TcpDiagnosticsPage({ range, autoRefresh, showToast }) {
  const { formatBytes, formatNum, formatTime, apiFetch } = window.NFUtils;
  const { LatencyBreakdownBar, TcpLadderDiagram } = window.NFDeepCharts;
  const [data, setData] = dUseState(null);
  const [sessionDetail, setSessionDetail] = dUseState(null);
  const [verdictFilter, setVerdictFilter] = dUseState("ALL");

  const load = dUseCallback(async () => {
    try { setData(await apiFetch(`/api/analysis/tcp-diagnostics?range=${range}`)); } catch (_) {}
  }, [range]);

  dUseEffect(() => {
    load();
    if (!autoRefresh) return;
    const t = setInterval(load, 8000);
    return () => clearInterval(t);
  }, [load, autoRefresh]);

  const openSession = async (flowId) => {
    try {
      const res = await apiFetch(`/api/analysis/session/${flowId}`);
      setSessionDetail(res);
    } catch (e) {
      showToast("会话还原失败: " + e.message);
    }
  };

  if (!data) return <div className="card">正在执行 TCP 专家诊断分析...</div>;
  const s = data.summary || {};
  const sessions = verdictFilter === "ALL" ? data.sessions : data.sessions.filter((x) => x.verdict === verdictFilter);

  const sevBadge = { critical: "badge-rose", high: "badge-amber", medium: "badge-purple", ok: "badge-emerald" };

  return (
    <>
      <div className="kpi-grid">
        <div className="kpi-card" style={{ "--kpi-color": "#06b6d4" }}>
          <div className="kpi-label"><span>TCP 诊断会话数</span><span className="badge badge-cyan">TCP</span></div>
          <div className="kpi-value">{formatNum(s.total_tcp_flows)}</div>
          <div className="kpi-sub">SYN:{data.flag_counts?.SYN || 0} · ACK:{data.flag_counts?.ACK || 0} · FIN:{data.flag_counts?.FIN || 0}</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": s.handshake_fail_rate > 2 ? "#f43f5e" : "#10b981" }}>
          <div className="kpi-label"><span>TCP 半连接 / 握手失败率</span><span className="badge badge-rose">SYN-ONLY</span></div>
          <div className="kpi-value">{s.handshake_fail_rate}%</div>
          <div className="kpi-sub">半连接异常流 {s.syn_only_flows} 条 · RST 重置率 {s.rst_rate}%</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": "#a855f7" }}>
          <div className="kpi-label"><span>服务端应用瓶颈会话</span><span className="badge badge-purple">APP SLOW</span></div>
          <div className="kpi-value">{s.app_slow_flows}</div>
          <div className="kpi-sub">TTFB 显著高于网络 RTT（服务器处理慢）</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": "#f59e0b" }}>
          <div className="kpi-label"><span>网络劣化 / 零窗口会话</span><span className="badge badge-amber">NET ISSUE</span></div>
          <div className="kpi-value">{s.high_rtt_flows + s.high_retrans_flows} / {s.zero_win_flows}</div>
          <div className="kpi-sub">高时延重传会话 / 客户端 Zero-Window 会话</div>
        </div>
      </div>

      {/* Verdict Summary Filter Pills */}
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">🔬 TCP 专家故障定界与会话还原 (Client vs Network vs Server)</div>
            <div className="card-subtitle">参考科来 / ExtraHop：自动拆解客户端、网络 RTT、服务端 TTFB 三段时延，点击任意行进入会话还原与时序图</div>
          </div>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button className={`btn btn-sm ${verdictFilter === "ALL" ? "btn-primary" : ""}`} onClick={() => setVerdictFilter("ALL")}>
              全部 ({data.sessions.length})
            </button>
            {(data.verdict_breakdown || []).filter((v) => v.count > 0).map((v) => (
              <button
                key={v.verdict}
                className={`btn btn-sm ${verdictFilter === v.verdict ? "btn-primary" : ""}`}
                onClick={() => setVerdictFilter(v.verdict)}
              >
                {v.verdict} ({v.count})
              </button>
            ))}
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>时间</th>
                <th>会话 (源 IP → 目的 IP:端口)</th>
                <th>应用</th>
                <th>三段时延拆解 (Client / Net / Server)</th>
                <th>重传率 / 零窗</th>
                <th>专家诊断结论</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((x) => (
                <tr key={x.id} className="clickable" onClick={() => openSession(x.id)}>
                  <td className="mono" style={{ color: "#94a3b8" }}>{formatTime(x.ts)}</td>
                  <td className="mono"><span style={{ color: "#38bdf8" }}>{x.src_ip}</span> → <span style={{ color: "#34d399" }}>{x.dst_ip}:{x.dst_port}</span></td>
                  <td><span className="badge badge-slate">{x.app_name}</span></td>
                  <td><LatencyBreakdownBar clientMs={x.client_ms} networkMs={x.network_rtt_ms} serverMs={x.server_ttfb_ms} /></td>
                  <td className="mono" style={{ color: x.retrans_pct > 2 ? "#fb7185" : "#94a3b8" }}>{x.retrans_pct}% / {x.zero_window}</td>
                  <td><span className={`badge ${sevBadge[x.severity] || "badge-slate"}`}>{x.verdict}</span></td>
                  <td><button className="btn btn-primary btn-sm" onClick={(e) => { e.stopPropagation(); openSession(x.id); }}>会话还原</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Session Reconstruction Drawer / Modal */}
      {sessionDetail && (
        <div className="overlay" onClick={() => setSessionDetail(null)}>
          <div className="drawer" style={{ width: 680 }} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div className="card-title">🧵 深度会话还原与时序诊断 (Flow #{sessionDetail.flow.id})</div>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="btn btn-primary btn-sm" onClick={() => window.NFUtils.downloadFile(`/api/flows/${sessionDetail.flow.id}/pcap`, `flow_${sessionDetail.flow.id}.pcap`).catch((e) => showToast(e.message))}>
                  📥 下载 PCAP
                </button>
                <button className="btn btn-sm" onClick={() => setSessionDetail(null)}>关闭</button>
              </div>
            </div>

            <div>
              <div style={{ fontSize: 12, fontWeight: 600, color: "#cbd5e1", marginBottom: 6 }}>1. TCP / L4 双向交互时序图 (Sequence Ladder Diagram)</div>
              <TcpLadderDiagram flow={sessionDetail.flow} steps={sessionDetail.ladder} />
            </div>

            <div>
              <div style={{ fontSize: 12, fontWeight: 600, color: "#cbd5e1", marginBottom: 6 }}>2. L7 应用层协议解码还原 ({sessionDetail.flow.app_name})</div>
              <div style={{ background: "#091020", border: "1px solid #1e293b", borderRadius: 8, padding: 10, display: "flex", flexDirection: "column", gap: 6 }}>
                {(sessionDetail.l7_transcript || []).map((l, idx) => (
                  <div key={idx} style={{ fontSize: 11.5, fontFamily: "monospace", display: "flex", gap: 8, alignItems: "flex-start" }}>
                    <span className={`badge ${l.dir === "C->S" ? "badge-cyan" : "badge-emerald"}`}>{l.dir}</span>
                    <span className="badge badge-slate">{l.type}</span>
                    <span style={{ color: "#e2e8f0", wordBreak: "break-all" }}>{l.content}</span>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <div style={{ fontSize: 12, fontWeight: 600, color: "#cbd5e1", marginBottom: 6 }}>3. 原始报文十六进制与 ASCII 解码预览 (Packet Hex Dump)</div>
              <pre style={{ background: "#060a14", border: "1px solid #1e293b", borderRadius: 8, padding: 10, fontSize: 11, color: "#94a3b8", overflowX: "auto", fontFamily: "monospace", lineHeight: 1.55 }}>
                {(sessionDetail.hex_dump || []).join("\n")}
              </pre>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

/* ================= 3. 360° HOST BEHAVIORAL PROFILER ================= */
function HostProfilePage({ range, initialIp, onDrill }) {
  const { formatBytes, formatNum, formatTime, apiFetch } = window.NFUtils;
  const { HostHourlyChart } = window.NFDeepCharts;
  const [ip, setIp] = dUseState(initialIp || "");
  const [data, setData] = dUseState(null);

  const load = dUseCallback(async (targetIp) => {
    try {
      const q = targetIp ? `&ip=${encodeURIComponent(targetIp)}` : "";
      const res = await apiFetch(`/api/analysis/host-profile?range=${range}${q}`);
      setData(res);
      if (!targetIp && res.ip) setIp(res.ip);
    } catch (_) {}
  }, [range]);

  dUseEffect(() => {
    load(initialIp || ip);
  }, [range, initialIp]);

  if (!data) return <div className="card">正在构建 360° 主机行为画像...</div>;
  const st = data.stats || {};
  const riskColor = data.risk_score >= 60 ? "#f43f5e" : data.risk_score >= 30 ? "#f59e0b" : "#10b981";

  return (
    <>
      <div className="card">
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div>
            <div className="card-title">🕵️ 360° 主机流量行为画像 (Host Behavioral Profiler)</div>
            <div className="card-subtitle">整合资产身份、风险评分、24 小时活跃周期、出入站外泄比与端口指纹</div>
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <select className="select mono" value={data.ip} onChange={(e) => { setIp(e.target.value); load(e.target.value); }}>
              {(data.active_hosts || []).map((h) => <option key={h} value={h}>{h}</option>)}
            </select>
            <input className="input mono" placeholder="输入任意 IP 回车" value={ip} onChange={(e) => setIp(e.target.value)} onKeyDown={(e) => e.key === "Enter" && load(ip)} style={{ width: 150 }} />
            <button className="btn btn-primary btn-sm" onClick={() => load(ip)}>分析画像</button>
            <button className="btn btn-sm" onClick={() => onDrill({ ip: data.ip })}>查看原始流 →</button>
          </div>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card" style={{ "--kpi-color": riskColor }}>
          <div className="kpi-label"><span>主机综合风险评分</span><span className={`badge ${data.blocked ? "badge-rose" : "badge-slate"}`}>{data.blocked ? "SOAR 已封禁" : "正常放行"}</span></div>
          <div className="kpi-value" style={{ color: riskColor }}>{data.risk_score} / 100</div>
          <div className="kpi-sub">{data.asset ? `${data.asset.hostname} · ${data.asset.business_group}` : "未纳管 / 外部主机"}</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": "#06b6d4" }}>
          <div className="kpi-label"><span>出站 / 入站流量比</span><span className="badge badge-cyan">EXFIL RATIO</span></div>
          <div className="kpi-value">{data.out_in_ratio} : 1</div>
          <div className="kpi-sub">出站 {formatBytes(st.out_bytes)} · 入站 {formatBytes(st.in_bytes)}</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": "#a855f7" }}>
          <div className="kpi-label"><span>通信广度 (对端 / 端口)</span><span className="badge badge-purple">FAN-OUT</span></div>
          <div className="kpi-value">{st.unique_peers} / {st.unique_ports}</div>
          <div className="kpi-sub">活跃会话 {formatNum(st.total_flows)} 条 · RTT {st.avg_rtt}ms</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": "#f59e0b" }}>
          <div className="kpi-label"><span>关联安全告警</span><span className="badge badge-amber">ALERTS</span></div>
          <div className="kpi-value">{(data.alerts || []).length}</div>
          <div className="kpi-sub">责任团队: {data.asset ? data.asset.owner : "未知 / 外部"}</div>
        </div>
      </div>

      <div className="grid-2-equal">
        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <div>
              <div className="card-title">24 小时出入站行为画像 (青: 出站 / 绿: 入站)</div>
              <div className="card-subtitle">用于识别非工作时间异常外联或定时 C2 心跳</div>
            </div>
          </div>
          <HostHourlyChart data={data.hourly} />
        </div>

        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header"><div className="card-title">端口与应用指纹 (Port & L7 Fingerprint)</div></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>端口</th><th>协议</th><th>识别应用</th><th>流数</th><th>流量</th></tr></thead>
              <tbody>
                {(data.ports || []).slice(0, 7).map((p, i) => (
                  <tr key={i}>
                    <td className="mono" style={{ color: "#fbbf24" }}>{p.dst_port}</td>
                    <td className="mono">{p.protocol}</td>
                    <td><span className="badge badge-cyan">{p.app_name}</span></td>
                    <td className="mono">{formatNum(p.flows)}</td>
                    <td className="mono">{formatBytes(p.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="card" style={{ marginTop: 14 }}>
        <div className="card-header"><div className="card-title">关联通信对端 Top 列表 (Peers)</div></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>对端 IP</th><th>方向</th><th>交互应用</th><th>流数</th><th>流量体积</th><th>操作</th></tr></thead>
            <tbody>
              {(data.top_peers || []).map((p, i) => (
                <tr key={i}>
                  <td className="mono" style={{ color: "#38bdf8", cursor: "pointer" }} onClick={() => { setIp(p.peer_ip); load(p.peer_ip); }}>{p.peer_ip}</td>
                  <td><span className={`badge ${p.rel === "OUTBOUND" ? "badge-cyan" : "badge-emerald"}`}>{p.rel}</span></td>
                  <td style={{ color: "#94a3b8" }}>{p.apps}</td>
                  <td className="mono">{formatNum(p.flows)}</td>
                  <td className="mono">{formatBytes(p.bytes)}</td>
                  <td><button className="btn btn-sm" onClick={() => onDrill({ ip: p.peer_ip })}>查流明细</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}

/* ================= 4. AD-HOC FLOW SQL HUNTING LAB (KENTIK STYLE) ================= */
function FlowSqlPage({ showToast }) {
  const { apiFetch } = window.NFUtils;
  const [templates, setTemplates] = dUseState([]);
  const [sql, setSql] = dUseState("SELECT src_ip, dst_ip, app_name, COUNT(*) AS flows, ROUND(SUM(bytes)/1048576.0, 2) AS total_mb, ROUND(AVG(rtt_ms), 2) AS avg_rtt FROM flows GROUP BY src_ip, dst_ip, app_name ORDER BY total_mb DESC LIMIT 20");
  const [result, setResult] = dUseState(null);
  const [running, setRunning] = dUseState(false);

  dUseEffect(() => {
    apiFetch("/api/analysis/sql-templates").then((r) => setTemplates(r.templates || [])).catch(() => {});
  }, []);

  const runQuery = async (customSql) => {
    const q = typeof customSql === "string" ? customSql : sql;
    setRunning(true);
    try {
      const res = await apiFetch("/api/analysis/sql-query", { method: "POST", body: JSON.stringify({ sql: q }) });
      setResult(res);
    } catch (err) {
      showToast("查询失败: " + err.message);
    } finally {
      setRunning(false);
    }
  };

  dUseEffect(() => { runQuery(); }, []);

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <div className="card-title">💻 高级流量 SQL 狩猎与即席分析台 (Kentik Data Explorer)</div>
          <div className="card-subtitle">直连 SQLite3 只读分析引擎（支持 flows / alerts / assets / flow_rollup_1m 表），内置专家级威胁与性能狩猎模板</div>
        </div>
        <button className="btn btn-primary btn-sm" disabled={running} onClick={() => runQuery()}>
          {running ? "执行中..." : "▶ 执行 SQL 查询"}
        </button>
      </div>

      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 10 }}>
        {templates.map((t) => (
          <button
            key={t.id}
            className="btn btn-sm"
            onClick={() => { setSql(t.sql); runQuery(t.sql); }}
          >
            📌 {t.name}
          </button>
        ))}
      </div>

      <textarea
        className="input mono"
        rows={4}
        style={{ width: "100%", marginBottom: 12, fontSize: 12.5, lineHeight: 1.5 }}
        value={sql}
        onChange={(e) => setSql(e.target.value)}
      />

      {result && (
        <>
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8, fontSize: 12, color: "#94a3b8" }}>
            <span>返回 <strong style={{ color: "#38bdf8" }}>{result.row_count}</strong> 行 · SQLite3 耗时 <strong style={{ color: "#34d399" }}>{result.elapsed_ms} ms</strong></span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>{(result.columns || []).map((c) => <th key={c}>{c}</th>)}</tr>
              </thead>
              <tbody>
                {(result.rows || []).map((r, i) => (
                  <tr key={i}>
                    {(result.columns || []).map((c) => <td key={c} className="mono">{r[c] == null ? "-" : String(r[c])}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

window.NFDeepPages = { ProtocolAnalysisPage, TcpDiagnosticsPage, HostProfilePage, FlowSqlPage };
