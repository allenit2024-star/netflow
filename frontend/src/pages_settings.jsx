// System Settings Modules:
// 1. UserRbacPage (用户权限: 用户管理 + 多维度角色权限矩阵 + 角色视角切换)
// 2. OtherAuthPage (其他鉴权: LDAP/AD, OIDC, SAML2, RADIUS + API Key 令牌管理)

const { useState: sUseState, useEffect: sUseEffect, useCallback: sUseCallback } = React;

const MODULE_LABELS = {
  traffic_overview: "流量总览与 Top 排行",
  deep_analysis: "深度协议树与 TCP 诊断",
  sql_hunting: "SQL 高级狩猎台",
  alerts_soar: "安全告警与 SOAR 封禁",
  threat_intel: "威胁情报 IOC 维护",
  assets_devices: "CMDB 资产与探针管理",
  system_rbac: "系统设置与用户权限",
};

/* ================= 1. 用户权限 (USER & MULTI-DIMENSIONAL RBAC) ================= */
function UserRbacPage({ currentUser, onSwitchUser, showToast }) {
  const { formatTime, apiFetch } = window.NFUtils;
  const [subTab, setSubTab] = sUseState("users");
  const [users, setUsers] = sUseState([]);
  const [perms, setPerms] = sUseState([]);
  const [selectedRole, setSelectedRole] = sUseState("secops");
  const [newUser, setNewUser] = sUseState({ username: "", password: "", display_name: "", role: "secops", department: "安全运营部" });

  const load = sUseCallback(async () => {
    try {
      const [u, m] = await Promise.all([apiFetch("/api/users"), apiFetch("/api/rbac/matrix")]);
      setUsers(u.users || []);
      setPerms(m.permissions || []);
    } catch (_) {}
  }, []);

  sUseEffect(() => { load(); }, [load]);

  const createUser = async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/users", { method: "POST", body: JSON.stringify(newUser) });
      setNewUser({ username: "", password: "", display_name: "", role: "secops", department: "安全运营部" });
      showToast("用户账号已创建");
      load();
    } catch (err) { showToast(err.message); }
  };

  const changeUserRole = async (u, role) => {
    try {
      await apiFetch(`/api/users/${u.id}`, { method: "PATCH", body: JSON.stringify({ role }) });
      showToast(`已将 ${u.username} 角色更新为 ${role}`);
      load();
    } catch (err) { showToast(err.message); }
  };

  const deleteUser = async (u) => {
    try {
      await apiFetch(`/api/users/${u.id}`, { method: "DELETE" });
      showToast(`已删除用户 ${u.username}`);
      load();
    } catch (err) { showToast(err.message); }
  };

  const togglePerm = async (p, field) => {
    const next = {
      role: p.role,
      module_key: p.module_key,
      can_read: p.can_read,
      can_write: p.can_write,
      can_execute: p.can_execute,
      [field]: p[field] ? 0 : 1,
    };
    try {
      await apiFetch("/api/rbac/matrix", { method: "PATCH", body: JSON.stringify(next) });
      showToast(`已更新角色 [${p.role}] 的多维度权限策略`);
      load();
    } catch (err) { showToast(err.message); }
  };

  const rolePerms = perms.filter((p) => p.role === selectedRole);

  return (
    <>
      <div className="card">
        <div className="tabs">
          <button className={`tab-btn ${subTab === "users" ? "active" : ""}`} onClick={() => setSubTab("users")}>
            👥 用户账号管理 ({users.length})
          </button>
          <button className={`tab-btn ${subTab === "matrix" ? "active" : ""}`} onClick={() => setSubTab("matrix")}>
            🛡️ 多维度角色权限矩阵 (RBAC Matrix)
          </button>
        </div>

        {subTab === "users" && (
          <>
            <form className="filter-bar" onSubmit={createUser}>
              <input className="input mono" required placeholder="登录用户名" value={newUser.username} onChange={(e) => setNewUser({ ...newUser, username: e.target.value })} style={{ width: 130 }} />
              <input className="input" required type="password" placeholder="初始密码(>=6位)" value={newUser.password} onChange={(e) => setNewUser({ ...newUser, password: e.target.value })} style={{ width: 135 }} />
              <input className="input" placeholder="显示姓名" value={newUser.display_name} onChange={(e) => setNewUser({ ...newUser, display_name: e.target.value })} style={{ width: 130 }} />
              <input className="input" placeholder="所属部门" value={newUser.department} onChange={(e) => setNewUser({ ...newUser, department: e.target.value })} style={{ width: 130 }} />
              <select className="select" value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}>
                <option value="admin">Admin (超级管理员)</option>
                <option value="secops">SecOps (安全分析员)</option>
                <option value="viewer">Viewer (只读审计员)</option>
              </select>
              <button type="submit" className="btn btn-primary btn-sm">+ 新建用户</button>
            </form>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>用户名</th><th>显示名称</th><th>所属部门</th><th>分配角色</th><th>创建时间</th><th>操作</th></tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id}>
                      <td className="mono" style={{ color: "#38bdf8" }}>{u.username}</td>
                      <td style={{ fontWeight: 500 }}>{u.display_name}</td>
                      <td style={{ color: "#94a3b8" }}>{u.department}</td>
                      <td>
                        <select
                          className="select"
                          style={{ padding: "3px 8px", fontSize: 11 }}
                          value={u.role}
                          disabled={u.username === "admin"}
                          onChange={(e) => changeUserRole(u, e.target.value)}
                        >
                          <option value="admin">admin</option>
                          <option value="secops">secops</option>
                          <option value="viewer">viewer</option>
                        </select>
                      </td>
                      <td className="mono" style={{ color: "#94a3b8" }}>{formatTime(u.created_at)}</td>
                      <td>
                        <button
                          className="btn btn-danger btn-sm"
                          disabled={u.username === "admin" || u.username === currentUser.username}
                          onClick={() => deleteUser(u)}
                        >
                          删除
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {subTab === "matrix" && (
          <>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12, flexWrap: "wrap", gap: 8 }}>
              <div className="card-subtitle">按功能维度精细控制各角色的「读取」「配置写入」「响应执行」三类权限（仅 Admin 可修改）</div>
              <div className="range-group">
                {["admin", "secops", "viewer"].map((r) => (
                  <button key={r} className={`range-btn ${selectedRole === r ? "active" : ""}`} onClick={() => setSelectedRole(r)}>
                    角色: {r.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>业务功能维度</th>
                    <th style={{ textAlign: "center" }}>读取查看 (Read)</th>
                    <th style={{ textAlign: "center" }}>配置写入 (Write)</th>
                    <th style={{ textAlign: "center" }}>响应执行 / 封禁 (Execute)</th>
                  </tr>
                </thead>
                <tbody>
                  {rolePerms.map((p) => (
                    <tr key={p.module_key}>
                      <td style={{ fontWeight: 500 }}>
                        {MODULE_LABELS[p.module_key] || p.module_key}{" "}
                        <span className="mono" style={{ color: "#64748b", fontSize: 11 }}>({p.module_key})</span>
                      </td>
                      {["can_read", "can_write", "can_execute"].map((field) => (
                        <td key={field} style={{ textAlign: "center" }}>
                          <button
                            className={`btn btn-sm ${p[field] ? "btn-success" : ""}`}
                            onClick={() => togglePerm(p, field)}
                          >
                            {p[field] ? "✓ 允许" : "✕ 拒绝"}
                          </button>
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </>
  );
}

/* ================= 2. 其他鉴权 (EXTERNAL AUTH & API TOKENS) ================= */
function OtherAuthPage({ showToast }) {
  const { formatTime, apiFetch } = window.NFUtils;
  const [providers, setProviders] = sUseState([]);
  const [tokens, setTokens] = sUseState([]);
  const [editing, setEditing] = sUseState(null);
  const [tokForm, setTokForm] = sUseState({ name: "", role: "viewer", days: 90 });
  const [newRawToken, setNewRawToken] = sUseState("");

  const load = sUseCallback(async () => {
    try {
      const [p, t] = await Promise.all([apiFetch("/api/auth-providers"), apiFetch("/api/api-tokens")]);
      setProviders(p.providers || []);
      setTokens(t.tokens || []);
    } catch (_) {}
  }, []);

  sUseEffect(() => { load(); }, [load]);

  const toggleProvider = async (p) => {
    try {
      await apiFetch(`/api/auth-providers/${p.id}`, { method: "PATCH", body: JSON.stringify({ enabled: p.enabled ? 0 : 1 }) });
      showToast(`${p.name} 已${p.enabled ? "停用" : "启用"}`);
      load();
    } catch (err) { showToast(err.message); }
  };

  const saveProvider = async (e) => {
    e.preventDefault();
    try {
      await apiFetch(`/api/auth-providers/${editing.id}`, {
        method: "PATCH",
        body: JSON.stringify({ endpoint: editing.endpoint, config_json: editing.config_json }),
      });
      setEditing(null);
      showToast("外部认证配置已保存至 SQLite3");
      load();
    } catch (err) { showToast(err.message); }
  };

  const testProvider = async (p) => {
    try {
      const res = await apiFetch(`/api/auth-providers/${p.id}/test`, { method: "POST" });
      showToast(res.message || "测试完成");
    } catch (err) { showToast(err.message); }
  };

  const createToken = async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/api-tokens", { method: "POST", body: JSON.stringify(tokForm) });
      setNewRawToken(res.token);
      setTokForm({ name: "", role: "viewer", days: 90 });
      showToast("API 访问令牌已签发，请妥善保存明文密钥");
      load();
    } catch (err) { showToast(err.message); }
  };

  const revokeToken = async (id) => {
    try {
      await apiFetch(`/api/api-tokens/${id}`, { method: "DELETE" });
      showToast("API 令牌已吊销");
      load();
    } catch (err) { showToast(err.message); }
  };

  return (
    <>
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">🔗 外部身份源与统一认证集成 (SSO / LDAP / OIDC / SAML2 / RADIUS)</div>
            <div className="card-subtitle">对接企业目录服务、统一单点登录与网络设备 AAA 鉴权，配置实时持久化至 SQLite3</div>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>认证源名称</th><th>协议</th><th>服务地址 (Endpoint)</th><th>状态</th><th>操作</th></tr>
            </thead>
            <tbody>
              {providers.map((p) => (
                <tr key={p.id}>
                  <td style={{ fontWeight: 600 }}>{p.name}</td>
                  <td><span className="badge badge-cyan">{p.protocol}</span></td>
                  <td className="mono" style={{ color: "#94a3b8" }}>{p.endpoint}</td>
                  <td><span className={`badge ${p.enabled ? "badge-emerald" : "badge-slate"}`}>{p.enabled ? "已启用" : "未启用"}</span></td>
                  <td>
                    <div style={{ display: "flex", gap: 6 }}>
                      <button className="btn btn-sm" onClick={() => setEditing({ ...p })}>配置</button>
                      <button className="btn btn-success btn-sm" onClick={() => testProvider(p)}>连通性测试</button>
                      <button className="btn btn-sm" onClick={() => toggleProvider(p)}>{p.enabled ? "停用" : "启用"}</button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">🔑 API Key / 机器访问令牌管理 (X-API-Key Header)</div>
            <div className="card-subtitle">用于 SIEM / SOAR / 自动化脚本免密调用 REST API，支持角色最小权限绑定与一键吊销</div>
          </div>
        </div>

        <form className="filter-bar" onSubmit={createToken}>
          <input className="input" required placeholder="令牌用途名称 (如 SIEM同步)" value={tokForm.name} onChange={(e) => setTokForm({ ...tokForm, name: e.target.value })} style={{ width: 200 }} />
          <select className="select" value={tokForm.role} onChange={(e) => setTokForm({ ...tokForm, role: e.target.value })}>
            <option value="viewer">viewer (只读)</option>
            <option value="secops">secops (安全处置)</option>
            <option value="admin">admin (全权限)</option>
          </select>
          <input className="input mono" type="number" min={1} max={365} value={tokForm.days} onChange={(e) => setTokForm({ ...tokForm, days: Number(e.target.value) })} style={{ width: 90 }} />
          <span style={{ color: "#94a3b8", fontSize: 12 }}>天有效</span>
          <button type="submit" className="btn btn-primary btn-sm">+ 签发 API Token</button>
        </form>

        {newRawToken && (
          <div style={{ marginBottom: 14, padding: 12, background: "rgba(16,185,129,0.12)", border: "1px solid rgba(16,185,129,0.45)", borderRadius: 8 }}>
            <div style={{ fontSize: 12, color: "#6ee7b7", marginBottom: 4 }}>✅ 新签发令牌（仅显示一次，请在请求头中携带 <code>X-API-Key</code>）：</div>
            <div className="mono" style={{ color: "#f8fafc", wordBreak: "break-all", fontWeight: 600 }}>{newRawToken}</div>
          </div>
        )}

        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>名称</th><th>令牌掩码</th><th>绑定角色</th><th>签发人</th><th>有效期至</th><th>最近使用</th><th>操作</th></tr>
            </thead>
            <tbody>
              {tokens.map((t) => (
                <tr key={t.id}>
                  <td style={{ fontWeight: 500 }}>{t.name}</td>
                  <td className="mono" style={{ color: "#38bdf8" }}>{t.token_prefix}</td>
                  <td><span className="badge badge-purple">{t.role.toUpperCase()}</span></td>
                  <td>{t.created_by}</td>
                  <td className="mono" style={{ color: "#94a3b8" }}>{formatTime(t.expires_at)}</td>
                  <td className="mono" style={{ color: "#94a3b8" }}>{t.last_used ? formatTime(t.last_used) : "未使用"}</td>
                  <td><button className="btn btn-danger btn-sm" onClick={() => revokeToken(t.id)}>吊销</button></td>
                </tr>
              ))}
              {tokens.length === 0 && (
                <tr><td colSpan={7} style={{ textAlign: "center", color: "#64748b", padding: 16 }}>暂无签发的 API 令牌</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {editing && (
        <div className="modal-center" onClick={() => setEditing(null)}>
          <form className="modal-box" onClick={(e) => e.stopPropagation()} onSubmit={saveProvider}>
            <div className="card-title" style={{ marginBottom: 14 }}>配置 {editing.name} ({editing.protocol})</div>
            <div className="form-group">
              <label>服务地址 (Endpoint URL)</label>
              <input className="input mono" required value={editing.endpoint} onChange={(e) => setEditing({ ...editing, endpoint: e.target.value })} />
            </div>
            <div className="form-group">
              <label>高级参数配置 (JSON)</label>
              <textarea className="input mono" rows={5} value={editing.config_json} onChange={(e) => setEditing({ ...editing, config_json: e.target.value })} />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setEditing(null)}>取消</button>
              <button type="submit" className="btn btn-primary">保存配置</button>
            </div>
          </form>
        </div>
      )}
    </>
  );
}

/* ================= 3. 系统更新 (ONLINE CHECK & AUTO-UPDATE) ================= */
function SystemUpdatePage({ showToast }) {
  const { formatTime, apiFetch } = window.NFUtils;
  const [st, setSt] = sUseState(null);
  const [checking, setChecking] = sUseState(false);
  const [applying, setApplying] = sUseState(false);
  const [cfg, setCfg] = sUseState({ auto_check_enabled: true, auto_update_enabled: false, check_interval_hours: 6 });

  const load = sUseCallback(async () => {
    try {
      const res = await apiFetch("/api/system/update-status");
      setSt(res);
      if (res.config) setCfg(res.config);
    } catch (err) {
      showToast("获取更新状态失败: " + err.message);
    }
  }, [showToast]);

  sUseEffect(() => { load(); }, [load]);

  const checkNow = async () => {
    setChecking(true);
    try {
      const res = await apiFetch("/api/system/check-update", { method: "POST" });
      setSt(res.status);
      showToast(res.status.has_update ? `发现新版本 ${res.status.latest?.tag_name}` : `当前已是最新版本 (${res.status.current_version})`);
    } catch (err) {
      showToast("检查更新失败: " + err.message);
    } finally {
      setChecking(false);
    }
  };

  const saveConfig = async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/system/update-config", { method: "PATCH", body: JSON.stringify(cfg) });
      setCfg(res.config);
      showToast("自动更新策略已保存");
    } catch (err) {
      showToast("保存失败: " + err.message);
    }
  };

  const applyUpdate = async () => {
    if (!window.confirm(`确认立即在线升级到 ${st?.latest?.tag_name} 吗？\n系统将自动备份代码、校验 SHA-256 并平滑重启，SQLite3 数据库与配置完整保留。`)) {
      return;
    }
    setApplying(true);
    try {
      const res = await apiFetch("/api/system/apply-update", { method: "POST" });
      showToast(res.message || "升级完成，服务正在重启，请 5 秒后刷新页面");
      setTimeout(() => window.location.reload(), 5000);
    } catch (err) {
      showToast("升级失败: " + err.message);
      setApplying(false);
    }
  };

  if (!st) return <div className="card">正在加载系统更新状态...</div>;
  const latest = st.latest;

  return (
    <>
      <div className="kpi-grid">
        <div className="kpi-card" style={{ "--kpi-color": "#06b6d4" }}>
          <div className="kpi-label"><span>当前运行版本</span><span className="badge badge-cyan">LOCAL</span></div>
          <div className="kpi-value">{st.current_version}</div>
          <div className="kpi-sub">仓库: {st.repo}</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": st.has_update ? "#f59e0b" : "#10b981" }}>
          <div className="kpi-label"><span>GitHub 最新版本</span><span className={`badge ${st.has_update ? "badge-amber" : "badge-emerald"}`}>{st.has_update ? "有新版本" : "已是最新"}</span></div>
          <div className="kpi-value">{latest?.tag_name || "-"}</div>
          <div className="kpi-sub">上次检测: {st.last_check_at ? formatTime(st.last_check_at) : "尚未检测"}</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": "#a855f7" }}>
          <div className="kpi-label"><span>自动检查策略</span><span className="badge badge-purple">SCHEDULER</span></div>
          <div className="kpi-value">{cfg.auto_check_enabled ? `每 ${cfg.check_interval_hours}h` : "已关闭"}</div>
          <div className="kpi-sub">静默自动更新: {cfg.auto_update_enabled ? "已开启" : "已关闭 (手动确认)"}</div>
        </div>
        <div className="kpi-card" style={{ "--kpi-color": "#3b82f6" }}>
          <div className="kpi-label"><span>安全校验机制</span><span className="badge badge-blue">SHA-256</span></div>
          <div className="kpi-value">已启用</div>
          <div className="kpi-sub">自动备份旧版 + Tar-Slip 防护 + 保留数据库</div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">🔄 在线版本检测与一键热升级</div>
            <div className="card-subtitle">直接对接 GitHub Releases 发布包，升级过程自动保留 SQLite3 数据库与环境配置（仅 Admin 可操作）</div>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn btn-sm" disabled={checking || applying} onClick={checkNow}>
              {checking ? "检测中..." : "🔍 立即检查更新"}
            </button>
            <button className="btn btn-primary btn-sm" disabled={!st.has_update || applying} onClick={applyUpdate}>
              {applying ? "正在升级并重启..." : `🚀 一键在线升级${latest?.tag_name ? " (" + latest.tag_name + ")" : ""}`}
            </button>
          </div>
        </div>

        {st.last_error && (
          <div style={{ marginBottom: 12, padding: 10, borderRadius: 6, background: "rgba(244,63,94,0.14)", border: "1px solid rgba(244,63,94,0.4)", color: "#fda4af", fontSize: 12 }}>
            最近错误：{st.last_error}
          </div>
        )}
        {st.last_update_log && (
          <div style={{ marginBottom: 12, padding: 10, borderRadius: 6, background: "rgba(16,185,129,0.12)", border: "1px solid rgba(16,185,129,0.35)", color: "#6ee7b7", fontSize: 12 }}>
            最近升级记录：{st.last_update_log}
          </div>
        )}

        {latest ? (
          <div style={{ background: "#0b1220", border: "1px solid #1e293b", borderRadius: 8, padding: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8, flexWrap: "wrap", gap: 8 }}>
              <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                {latest.name} <span className="badge badge-cyan">{latest.tag_name}</span>
              </div>
              <a href={latest.html_url} target="_blank" rel="noreferrer" className="footer-link" style={{ fontSize: 12 }}>
                查看 GitHub Release 详情 ↗
              </a>
            </div>
            <pre style={{ whiteSpace: "pre-wrap", fontFamily: "inherit", fontSize: 12, color: "#cbd5e1", lineHeight: 1.6, margin: 0 }}>
              {latest.body || "暂无发布说明"}
            </pre>
          </div>
        ) : (
          <div style={{ color: "#64748b", padding: 12 }}>点击右上角「立即检查更新」拉取最新 Release 信息。</div>
        )}
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">⚙️ 自动检查与自动更新策略配置</div>
            <div className="card-subtitle">生产环境建议开启「定时自动检查」，按需决定是否开启「自动静默升级」</div>
          </div>
        </div>
        <form onSubmit={saveConfig} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={cfg.auto_check_enabled}
              onChange={(e) => setCfg({ ...cfg, auto_check_enabled: e.target.checked })}
            />
            <span>开启后台定时自动检查 GitHub 新版本</span>
          </label>
          <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={cfg.auto_update_enabled}
              onChange={(e) => setCfg({ ...cfg, auto_update_enabled: e.target.checked })}
            />
            <span>检测到新版本后自动下载校验并静默升级重启（需先开启自动检查）</span>
          </label>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ color: "#94a3b8" }}>检查间隔：</span>
            <select
              className="select"
              value={cfg.check_interval_hours}
              onChange={(e) => setCfg({ ...cfg, check_interval_hours: Number(e.target.value) })}
            >
              <option value={1}>每 1 小时</option>
              <option value={6}>每 6 小时（推荐）</option>
              <option value={12}>每 12 小时</option>
              <option value={24}>每 24 小时</option>
            </select>
            <button type="submit" className="btn btn-primary btn-sm">保存策略</button>
          </div>
        </form>
      </div>
    </>
  );
}

window.NFSettingsPages = { UserRbacPage, OtherAuthPage, SystemUpdatePage };
