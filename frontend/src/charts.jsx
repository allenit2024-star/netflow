// Custom Interactive SVG Charts for Allenit流量分析系统 (Zero external chart dependencies)

const { useState, useMemo } = React;

const CHART_PALETTE = [
  "#06b6d4",
  "#3b82f6",
  "#10b981",
  "#f59e0b",
  "#a855f7",
  "#f43f5e",
  "#ec4899",
  "#14b8a6",
];

function computeXTicks(len, xScale, minGapPx = 64) {
  if (len <= 0) return [];
  if (len === 1) return [0];
  const lastIdx = len - 1;
  const startX = xScale(0);
  const endX = xScale(lastIdx);
  const maxTicks = Math.min(len, 7, Math.max(2, Math.floor((endX - startX) / minGapPx) + 1));
  const step = Math.max(1, Math.round(lastIdx / (maxTicks - 1)));
  const ticks = [0];
  let prevX = startX;
  for (let i = step; i < lastIdx; i += step) {
    const cx = xScale(i);
    if (cx - prevX >= minGapPx && endX - cx >= minGapPx) {
      ticks.push(i);
      prevX = cx;
    }
  }
  ticks.push(lastIdx);
  return ticks;
}

function TrafficTrendChart({ data, mode = "bps" }) {
  const [hoverIdx, setHoverIdx] = useState(null);
  const width = 760;
  const height = 230;
  const pad = { top: 18, right: 24, bottom: 28, left: 68 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  if (!data || data.length === 0) {
    return (
      <div style={{ height: 220, display: "flex", alignItems: "center", justifyContent: "center", color: "#64748b" }}>
        暂无流量趋势数据
      </div>
    );
  }

  const getVal = (d, key) => (d[key] || 0);
  const maxVal = useMemo(() => {
    let m = 1;
    for (const d of data) {
      if (mode === "direction") {
        m = Math.max(m, d.in_bps || 0, d.out_bps || 0, d.ew_bps || 0);
      } else if (mode === "pps") {
        m = Math.max(m, d.pps || 0);
      } else {
        m = Math.max(m, d.bps || 0);
      }
    }
    return m * 1.15;
  }, [data, mode]);

  const xScale = (i) =>
    pad.left + (data.length === 1 ? plotW / 2 : (i / (data.length - 1)) * plotW);
  const yScale = (v) => pad.top + plotH - (v / maxVal) * plotH;

  const buildPath = (key) =>
    data
      .map((d, i) => `${i === 0 ? "M" : "L"}${xScale(i).toFixed(1)},${yScale(getVal(d, key)).toFixed(1)}`)
      .join(" ");

  const buildArea = (key) => {
    const line = buildPath(key);
    const lastX = xScale(data.length - 1).toFixed(1);
    const firstX = xScale(0).toFixed(1);
    const baseY = (pad.top + plotH).toFixed(1);
    return `${line} L${lastX},${baseY} L${firstX},${baseY} Z`;
  };

  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((t) => ({
    val: maxVal * t,
    y: yScale(maxVal * t),
  }));

  const xTickIndices = computeXTicks(data.length, xScale, 64);
  const hovered = hoverIdx != null ? data[hoverIdx] : null;

  return (
    <div style={{ position: "relative", width: "100%" }}>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        style={{ width: "100%", height: "auto", display: "block" }}
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id="gradCyan" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#06b6d4" stopOpacity="0.35" />
            <stop offset="100%" stopColor="#06b6d4" stopOpacity="0.02" />
          </linearGradient>
          <linearGradient id="gradAmber" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#f59e0b" stopOpacity="0.32" />
            <stop offset="100%" stopColor="#f59e0b" stopOpacity="0.02" />
          </linearGradient>
        </defs>

        {/* Horizontal grid lines */}
        {yTicks.map((tk, idx) => (
          <g key={idx}>
            <line
              x1={pad.left}
              x2={width - pad.right}
              y1={tk.y}
              y2={tk.y}
              stroke="#1e293b"
              strokeDasharray="3 3"
            />
            <text
              x={pad.left - 8}
              y={tk.y + 4}
              textAnchor="end"
              fill="#64748b"
              fontSize="10"
              fontFamily="monospace"
            >
              {mode === "pps" ? NFUtils.formatPps(tk.val) : NFUtils.formatBps(tk.val)}
            </text>
          </g>
        ))}

        {/* X Axis labels */}
        {xTickIndices.map((i) => (
          <text
            key={i}
            x={xScale(i)}
            y={height - 6}
            textAnchor={i === data.length - 1 ? "end" : i === 0 ? "start" : "middle"}
            fill="#64748b"
            fontSize="10"
            fontFamily="monospace"
          >
            {NFUtils.formatShortTime(data[i].ts)}
          </text>
        ))}

        {/* Series */}
        {mode === "direction" ? (
          <>
            <path d={buildPath("out_bps")} fill="none" stroke="#06b6d4" strokeWidth="2" />
            <path d={buildPath("in_bps")} fill="none" stroke="#10b981" strokeWidth="2" />
            <path d={buildPath("ew_bps")} fill="none" stroke="#a855f7" strokeWidth="2" />
          </>
        ) : mode === "pps" ? (
          <>
            <path d={buildArea("pps")} fill="url(#gradAmber)" />
            <path d={buildPath("pps")} fill="none" stroke="#f59e0b" strokeWidth="2.2" />
          </>
        ) : (
          <>
            <path d={buildArea("bps")} fill="url(#gradCyan)" />
            <path d={buildPath("bps")} fill="none" stroke="#06b6d4" strokeWidth="2.2" />
            {data[0] && data[0].baseline_upper > 0 && (
              <line
                x1={pad.left}
                x2={width - pad.right}
                y1={yScale(Math.min(maxVal * 0.96, data[0].baseline_upper))}
                y2={yScale(Math.min(maxVal * 0.96, data[0].baseline_upper))}
                stroke="#f43f5e"
                strokeWidth="1.2"
                strokeDasharray="6 4"
                strokeOpacity="0.7"
              />
            )}
          </>
        )}

        {/* Hover crosshair */}
        {hoverIdx != null && (
          <g>
            <line
              x1={xScale(hoverIdx)}
              x2={xScale(hoverIdx)}
              y1={pad.top}
              y2={pad.top + plotH}
              stroke="#475569"
              strokeDasharray="2 2"
            />
            {mode !== "direction" && (
              <circle
                cx={xScale(hoverIdx)}
                cy={yScale(mode === "pps" ? hovered.pps : hovered.bps)}
                r="4"
                fill={mode === "pps" ? "#f59e0b" : "#06b6d4"}
                stroke="#0f172a"
                strokeWidth="2"
              />
            )}
          </g>
        )}

        {/* Invisible hover targets */}
        {data.map((d, i) => {
          const stepW = plotW / Math.max(data.length, 1);
          return (
            <rect
              key={i}
              x={xScale(i) - stepW / 2}
              y={pad.top}
              width={Math.max(stepW, 8)}
              height={plotH}
              fill="transparent"
              onMouseEnter={() => setHoverIdx(i)}
            />
          );
        })}
      </svg>

      {hovered && (
        <div
          style={{
            position: "absolute",
            top: 8,
            right: 16,
            background: "rgba(15, 23, 42, 0.95)",
            border: "1px solid #334155",
            borderRadius: 7,
            padding: "8px 11px",
            fontSize: 11,
            pointerEvents: "none",
            boxShadow: "0 8px 20px rgba(0,0,0,0.45)",
          }}
        >
          <div className="mono" style={{ color: "#94a3b8", marginBottom: 4 }}>
            {NFUtils.formatTime(hovered.ts)}
          </div>
          {mode === "direction" ? (
            <>
              <div style={{ color: "#22d3ee" }}>出站 Outbound: {NFUtils.formatBps(hovered.out_bps)}</div>
              <div style={{ color: "#34d399" }}>入站 Inbound: {NFUtils.formatBps(hovered.in_bps)}</div>
              <div style={{ color: "#c084fc" }}>东西向 East-West: {NFUtils.formatBps(hovered.ew_bps)}</div>
            </>
          ) : (
            <>
              <div style={{ color: "#22d3ee" }}>吞吐量: {NFUtils.formatBps(hovered.bps)}</div>
              <div style={{ color: "#fbbf24" }}>包速率: {NFUtils.formatPps(hovered.pps)}</div>
              <div style={{ color: "#cbd5e1" }}>活跃流: {hovered.flows} flows</div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function DonutChart({ items, labelKey = "app_name", valueKey = "bytes", onSelect }) {
  const total = (items || []).reduce((acc, x) => acc + (x[valueKey] || 0), 0) || 1;
  const r = 56;
  const cx = 74;
  const cy = 74;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div style={{ display: "flex", alignItems: "center", gap: 16, flexWrap: "wrap" }}>
      <svg width="148" height="148" viewBox="0 0 148 148" style={{ flexShrink: 0 }}>
        <circle cx={cx} cy={cy} r={r} fill="none" stroke="#1e293b" strokeWidth="18" />
        {(items || []).map((item, idx) => {
          const val = item[valueKey] || 0;
          const frac = val / total;
          const dash = frac * circ;
          const el = (
            <circle
              key={idx}
              cx={cx}
              cy={cy}
              r={r}
              fill="none"
              stroke={CHART_PALETTE[idx % CHART_PALETTE.length]}
              strokeWidth="18"
              strokeDasharray={`${dash} ${circ - dash}`}
              strokeDashoffset={-offset}
              transform={`rotate(-90 ${cx} ${cy})`}
              style={{ cursor: onSelect ? "pointer" : "default" }}
              onClick={() => onSelect && onSelect(item[labelKey])}
            />
          );
          offset += dash;
          return el;
        })}
        <text x={cx} y={cy - 3} textAnchor="middle" fill="#f1f5f9" fontSize="13" fontWeight="700" fontFamily="monospace">
          {NFUtils.formatBytes(total)}
        </text>
        <text x={cx} y={cy + 13} textAnchor="middle" fill="#64748b" fontSize="10">
          总流量
        </text>
      </svg>

      <div style={{ flex: 1, minWidth: 150, display: "flex", flexDirection: "column", gap: 6 }}>
        {(items || []).slice(0, 6).map((item, idx) => {
          const pct = ((item[valueKey] / total) * 100).toFixed(1);
          return (
            <div
              key={idx}
              onClick={() => onSelect && onSelect(item[labelKey])}
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                fontSize: 12,
                cursor: onSelect ? "pointer" : "default",
                padding: "2px 4px",
                borderRadius: 4,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                <span
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: 2,
                    background: CHART_PALETTE[idx % CHART_PALETTE.length],
                    flexShrink: 0,
                  }}
                />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {item[labelKey]}
                </span>
              </div>
              <span className="mono" style={{ color: "#94a3b8", marginLeft: 8 }}>
                {pct}%
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function TopologyGraph({ nodes, edges, selectedNode, onSelectNode }) {
  const width = 920;
  const height = 470;

  // Group nodes into columns by security zone
  const zoneColumns = {
    External: 0,
    DMZ: 1,
    "Core-App": 2,
    Database: 3,
    Office: 4,
    Internal: 2,
  };

  const zoneTitles = [
    { col: 0, label: "外部互联网 (External)", color: "#f43f5e" },
    { col: 1, label: "边界区 (DMZ)", color: "#f59e0b" },
    { col: 2, label: "核心业务区 (Core)", color: "#06b6d4" },
    { col: 3, label: "数据存储区 (DB)", color: "#a855f7" },
    { col: 4, label: "办公终端区 (Office)", color: "#10b981" },
  ];

  const positions = useMemo(() => {
    const cols = [[], [], [], [], []];
    (nodes || []).forEach((n) => {
      const c = zoneColumns[n.zone] !== undefined ? zoneColumns[n.zone] : 2;
      cols[c].push(n);
    });
    const pos = {};
    cols.forEach((list, colIdx) => {
      const x = 95 + colIdx * 182;
      const spacing = Math.min(68, (height - 90) / Math.max(list.length, 1));
      const startY = 64 + ((height - 90) - spacing * Math.max(list.length - 1, 0)) / 2;
      list.forEach((n, i) => {
        pos[n.id] = { x, y: startY + i * spacing, color: zoneTitles[colIdx].color };
      });
    });
    return pos;
  }, [nodes]);

  const maxEdgeBytes = Math.max(1, ...(edges || []).map((e) => e.bytes || 1));

  return (
    <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", height: "auto", background: "#091020", borderRadius: 8, border: "1px solid #1e293b" }}>
      {/* Zone Column Headers */}
      {zoneTitles.map((z) => {
        const x = 95 + z.col * 182;
        return (
          <g key={z.col}>
            <rect x={x - 74} y={14} width={148} height={24} rx={5} fill="rgba(30,41,59,0.75)" stroke={z.color} strokeOpacity="0.4" />
            <text x={x} y={30} textAnchor="middle" fill="#cbd5e1" fontSize="11" fontWeight="600">
              {z.label}
            </text>
          </g>
        );
      })}

      {/* Edges */}
      {(edges || []).map((e, i) => {
        const p1 = positions[e.source];
        const p2 = positions[e.target];
        if (!p1 || !p2) return null;
        const isSelected = selectedNode && (selectedNode.id === e.source || selectedNode.id === e.target);
        const strokeW = 1 + (Math.log10(e.bytes + 10) / Math.log10(maxEdgeBytes + 10)) * 3;
        const midX = (p1.x + p2.x) / 2;
        const midY = (p1.y + p2.y) / 2 - (p1.x === p2.x ? 0 : 14);
        return (
          <path
            key={i}
            d={`M ${p1.x} ${p1.y} Q ${midX} ${midY} ${p2.x} ${p2.y}`}
            fill="none"
            stroke={e.alert ? "#f43f5e" : isSelected ? "#38bdf8" : "#334155"}
            strokeWidth={e.alert ? Math.max(2.4, strokeW) : strokeW}
            strokeOpacity={e.alert ? 0.95 : isSelected ? 0.9 : 0.45}
            strokeDasharray={e.alert ? "5 3" : undefined}
          />
        );
      })}

      {/* Nodes */}
      {(nodes || []).map((n) => {
        const p = positions[n.id];
        if (!p) return null;
        const isSel = selectedNode && selectedNode.id === n.id;
        return (
          <g key={n.id} style={{ cursor: "pointer" }} onClick={() => onSelectNode(n)}>
            {n.alert && (
              <circle cx={p.x} cy={p.y} r="17" fill="rgba(244, 63, 94, 0.22)" stroke="#f43f5e" strokeWidth="1.5" />
            )}
            <circle
              cx={p.x}
              cy={p.y}
              r={isSel ? 12 : 9.5}
              fill={n.alert ? "#f43f5e" : p.color}
              stroke={isSel ? "#ffffff" : "#0f172a"}
              strokeWidth={isSel ? 2.5 : 2}
            />
            <text
              x={p.x}
              y={p.y + 22}
              textAnchor="middle"
              fill={n.alert ? "#fda4af" : "#cbd5e1"}
              fontSize="10"
              fontFamily="monospace"
            >
              {n.id}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

function LatencyTrendChart({ data }) {
  const width = 760;
  const height = 210;
  const pad = { top: 18, right: 24, bottom: 28, left: 56 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  if (!data || data.length === 0) {
    return <div style={{ height: 180, display: "flex", alignItems: "center", justifyContent: "center", color: "#64748b" }}>暂无性能时延数据</div>;
  }

  const maxVal = Math.max(10, ...data.map((d) => Math.max(d.rtt_ms || 0, d.ttfb_ms || 0))) * 1.15;
  const xScale = (i) => pad.left + (data.length === 1 ? plotW / 2 : (i / (data.length - 1)) * plotW);
  const yScale = (v) => pad.top + plotH - (v / maxVal) * plotH;
  const pathFor = (k) => data.map((d, i) => `${i === 0 ? "M" : "L"}${xScale(i).toFixed(1)},${yScale(d[k] || 0).toFixed(1)}`).join(" ");
  const xTickIndices = computeXTicks(data.length, xScale, 64);

  return (
    <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", height: "auto", display: "block" }}>
      {[0, 0.33, 0.66, 1].map((t, idx) => (
        <g key={idx}>
          <line x1={pad.left} x2={width - pad.right} y1={yScale(maxVal * t)} y2={yScale(maxVal * t)} stroke="#1e293b" strokeDasharray="3 3" />
          <text x={pad.left - 8} y={yScale(maxVal * t) + 4} textAnchor="end" fill="#64748b" fontSize="10" fontFamily="monospace">
            {(maxVal * t).toFixed(0)}ms
          </text>
        </g>
      ))}
      {xTickIndices.map((i) => (
        <text
          key={i}
          x={xScale(i)}
          y={height - 6}
          textAnchor={i === data.length - 1 ? "end" : i === 0 ? "start" : "middle"}
          fill="#64748b"
          fontSize="10"
          fontFamily="monospace"
        >
          {NFUtils.formatShortTime(data[i].ts)}
        </text>
      ))}
      <path d={pathFor("ttfb_ms")} fill="none" stroke="#a855f7" strokeWidth="2.2" />
      <path d={pathFor("rtt_ms")} fill="none" stroke="#06b6d4" strokeWidth="2.2" />
    </svg>
  );
}

window.NFCharts = { TrafficTrendChart, DonutChart, TopologyGraph, LatencyTrendChart };
