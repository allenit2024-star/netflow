// Deep Diagnostic SVG Charts (Colasoft nChronos / ExtraHop / Kentik style)

function PacketSizeHistogram({ data }) {
  if (!data || data.length === 0) return null;
  const maxPct = Math.max(5, ...data.map((d) => d.pct || 0));
  const colors = ["#f43f5e", "#f59e0b", "#eab308", "#10b981", "#06b6d4", "#3b82f6"];

  return (
    <div style={{ display: "flex", alignItems: "flex-end", gap: 10, height: 175, paddingTop: 22 }}>
      {data.map((d, i) => {
        const hPct = Math.max(4, (d.pct / maxPct) * 100);
        return (
          <div key={d.bucket} style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", height: "100%", justifyContent: "flex-end" }}>
            <div className="mono" style={{ fontSize: 10, color: "#cbd5e1", marginBottom: 4 }}>{d.pct}%</div>
            <div
              title={`${d.bucket}: ${NFUtils.formatNum(d.packets)} pkts (${NFUtils.formatBytes(d.bytes)})`}
              style={{
                width: "100%",
                maxWidth: 52,
                height: `${hPct}%`,
                background: `linear-gradient(180deg, ${colors[i % colors.length]}, rgba(15,23,42,0.5))`,
                border: `1px solid ${colors[i % colors.length]}`,
                borderRadius: "5px 5px 0 0",
                transition: "height 0.3s",
              }}
            />
            <div className="mono" style={{ fontSize: 10, color: "#94a3b8", marginTop: 6, textAlign: "center" }}>{d.bucket}</div>
          </div>
        );
      })}
    </div>
  );
}

function LatencyBreakdownBar({ clientMs, networkMs, serverMs }) {
  const total = Math.max(0.1, (clientMs || 0) + (networkMs || 0) + (serverMs || 0));
  const cPct = ((clientMs || 0) / total) * 100;
  const nPct = ((networkMs || 0) / total) * 100;
  const sPct = ((serverMs || 0) / total) * 100;
  return (
    <div style={{ minWidth: 140 }}>
      <div style={{ display: "flex", height: 8, borderRadius: 4, overflow: "hidden", background: "#1e293b" }}>
        <div style={{ width: `${cPct}%`, background: "#3b82f6" }} title={`客户端时延: ${clientMs}ms`} />
        <div style={{ width: `${nPct}%`, background: "#06b6d4" }} title={`网络 RTT: ${networkMs}ms`} />
        <div style={{ width: `${sPct}%`, background: "#a855f7" }} title={`服务端 TTFB: ${serverMs}ms`} />
      </div>
      <div className="mono" style={{ fontSize: 10, color: "#94a3b8", marginTop: 3 }}>
        <span style={{ color: "#60a5fa" }}>C:{clientMs}</span> / <span style={{ color: "#22d3ee" }}>N:{networkMs}</span> / <span style={{ color: "#c084fc" }}>S:{serverMs}ms</span>
      </div>
    </div>
  );
}

function TcpLadderDiagram({ flow, steps }) {
  if (!steps || steps.length === 0) return null;
  const width = 620;
  const rowH = 42;
  const height = 58 + steps.length * rowH;
  const leftX = 115;
  const rightX = 505;

  return (
    <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", height: "auto", background: "#091020", borderRadius: 8, border: "1px solid #1e293b" }}>
      <defs>
        <marker id="arrowR" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
          <polygon points="0 0, 8 3, 0 6" fill="#38bdf8" />
        </marker>
        <marker id="arrowL" markerWidth="8" markerHeight="6" refX="1" refY="3" orient="auto">
          <polygon points="8 0, 0 3, 8 6" fill="#a855f7" />
        </marker>
      </defs>

      {/* Endpoint Headers */}
      <rect x={leftX - 88} y={10} width={176} height={26} rx={5} fill="#0f172a" stroke="#06b6d4" strokeOpacity="0.6" />
      <text x={leftX} y={27} textAnchor="middle" fill="#38bdf8" fontSize="11" fontFamily="monospace" fontWeight="600">
        {flow.src_ip}:{flow.src_port}
      </text>

      <rect x={rightX - 88} y={10} width={176} height={26} rx={5} fill="#0f172a" stroke="#10b981" strokeOpacity="0.6" />
      <text x={rightX} y={27} textAnchor="middle" fill="#34d399" fontSize="11" fontFamily="monospace" fontWeight="600">
        {flow.dst_ip}:{flow.dst_port}
      </text>

      {/* Lifelines */}
      <line x1={leftX} x2={leftX} y1={36} y2={height - 12} stroke="#334155" strokeDasharray="4 4" />
      <line x1={rightX} x2={rightX} y1={36} y2={height - 12} stroke="#334155" strokeDasharray="4 4" />

      {/* Steps */}
      {steps.map((s, idx) => {
        const y = 64 + idx * rowH;
        const c2s = s.dir === "C->S";
        return (
          <g key={idx}>
            <text x={14} y={y + 4} fill="#64748b" fontSize="10" fontFamily="monospace">+{s.t_ms}ms</text>
            <line
              x1={c2s ? leftX + 4 : rightX - 4}
              x2={c2s ? rightX - 6 : leftX + 6}
              y1={y}
              y2={y}
              stroke={s.color || "#38bdf8"}
              strokeWidth="2"
              markerEnd={c2s ? "url(#arrowR)" : "url(#arrowL)"}
            />
            <rect x={(leftX + rightX) / 2 - 150} y={y - 17} width={300} height={15} rx={3} fill="rgba(9,16,32,0.88)" />
            <text x={(leftX + rightX) / 2} y={y - 6} textAnchor="middle" fill={s.color || "#e2e8f0"} fontSize="10.5" fontFamily="monospace">
              {s.label}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

function ZoneMatrixHeatmap({ zones, matrix, onCellClick }) {
  if (!zones || !matrix) return null;
  const cellMap = {};
  matrix.forEach((m) => { cellMap[`${m.src_zone}__${m.dst_zone}`] = m; });

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>源安全域 \ 目的安全域</th>
            {zones.map((z) => <th key={z} style={{ textAlign: "center" }}>{z}</th>)}
          </tr>
        </thead>
        <tbody>
          {zones.map((sz) => (
            <tr key={sz}>
              <td style={{ fontWeight: 600, color: "#cbd5e1" }}>{sz}</td>
              {zones.map((dz) => {
                const c = cellMap[`${sz}__${dz}`] || { bytes: 0, flows: 0, intensity: 0, avg_rtt: 0 };
                const alpha = c.bytes > 0 ? 0.14 + c.intensity * 0.55 : 0.03;
                const bg = sz === "External" && dz === "Database" && c.bytes > 0
                  ? `rgba(244, 63, 94, ${alpha})`
                  : `rgba(6, 182, 212, ${alpha})`;
                return (
                  <td
                    key={dz}
                    onClick={() => c.flows > 0 && onCellClick && onCellClick(sz, dz)}
                    style={{
                      textAlign: "center",
                      background: bg,
                      border: "1px solid #1e293b",
                      cursor: c.flows > 0 ? "pointer" : "default",
                      padding: "10px 8px",
                    }}
                  >
                    {c.flows > 0 ? (
                      <>
                        <div className="mono" style={{ fontWeight: 700, color: "#f8fafc", fontSize: 12 }}>{NFUtils.formatBytes(c.bytes)}</div>
                        <div className="mono" style={{ fontSize: 10, color: "#cbd5e1" }}>{c.flows} flows · {c.avg_rtt}ms</div>
                      </>
                    ) : (
                      <span style={{ color: "#334155" }}>-</span>
                    )}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function HostHourlyChart({ data }) {
  if (!data || data.length === 0) {
    return <div style={{ color: "#64748b", padding: 20, textAlign: "center" }}>暂无 24 小时时段数据</div>;
  }
  const maxB = Math.max(1, ...data.map((d) => Math.max(d.in_bytes || 0, d.out_bytes || 0)));
  return (
    <div style={{ display: "flex", alignItems: "flex-end", gap: 6, height: 140, paddingTop: 12 }}>
      {data.map((d, idx) => {
        const outH = Math.max(3, ((d.out_bytes || 0) / maxB) * 100);
        const inH = Math.max(3, ((d.in_bytes || 0) / maxB) * 100);
        const hr = new Date(d.hts * 1000).getHours();
        return (
          <div key={idx} style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", height: "100%", justifyContent: "flex-end" }}>
            <div style={{ display: "flex", gap: 2, alignItems: "flex-end", height: "100%", width: "100%", justifyContent: "center" }}>
              <div title={`出站 ${NFUtils.formatBytes(d.out_bytes)}`} style={{ width: 8, height: `${outH}%`, background: "#06b6d4", borderRadius: "3px 3px 0 0" }} />
              <div title={`入站 ${NFUtils.formatBytes(d.in_bytes)}`} style={{ width: 8, height: `${inH}%`, background: "#10b981", borderRadius: "3px 3px 0 0" }} />
            </div>
            <div className="mono" style={{ fontSize: 9, color: "#64748b", marginTop: 4 }}>{String(hr).padStart(2, "0")}h</div>
          </div>
        );
      })}
    </div>
  );
}

window.NFDeepCharts = { PacketSizeHistogram, LatencyBreakdownBar, TcpLadderDiagram, ZoneMatrixHeatmap, HostHourlyChart };
