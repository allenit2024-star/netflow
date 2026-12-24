# Allenit流量分析系统 (React 18 + SQLite3)

参考主流商用 NTA / NPMD / NDR 产品（**SolarWinds NTA**、**Kentik**、**科来网络回溯分析系统**、**ExtraHop Reveal(x)**、**奇安信天眼**）的核心能力构建的生产级轻量企业流量分析平台。零第三方依赖，开箱即用。

## 技术架构

- **前端**：React 18 + 自定义交互式 SVG 诊断图表（流量趋势+基线、L7 环形图、安全域拓扑图、包长直方图、TCP 时序交互图、5×5 安全域矩阵热力图、主机 24h 行为画像图）。
- **后端**：Python 3 标准库多线程 HTTP REST API + 原生多协议采集引擎 + 纯 Python L2–L7 深度包检测（DPI）与 PCAP 解析引擎。
- **存储**：SQLite3（WAL 模式），内置原始流表与 `1m / 1h` 多级降采样归档表（Rollup）。

## 核心功能

1. **生产级多协议采集与真实 L7 DPI 识别**
   - **NetFlow v5 / NetFlow v9（RFC 3954）/ IPFIX v10（RFC 7011）**（默认 `UDP:2055`）：支持 IPv4/IPv6 与 Cisco NBAR2（IE 95/96）应用字段模板解码。
   - **sFlow v5（RFC 3176）**（默认 `UDP:6343`）：支持 802.1Q VLAN、IPv4/IPv6 与采样载荷实时 L7 DPI 识别。
   - **PCAP 文件深度分析（`POST /api/ingest/pcap`）**：直接上传 Wireshark / tcpdump `.pcap` 文件，自动提取真实 **TLS SNI / MD5 JA3 指纹、HTTP Host/URI、DNS 查询域名、MySQL/PostgreSQL SQL、Redis RESP、SSH Banner、SMB2/3、RDP、QUIC/HTTP3、SMTP/FTP/SIP/SNMP/BGP**，并计算真实 TCP RTT、重传、Zero-Window 与 TTFB。
   - **云流日志接入（`POST /api/ingest/cloud-flows`）**：支持 AWS VPC Flow Logs v2 与阿里云/Azure/华为云 JSON 流日志。
2. **深度流量分析工作台**
   - **L2–L7 协议层级树**、**数据包包长分布直方图**、**5×5 安全域间通信矩阵热力图**。
   - **TCP 专家诊断与会话还原**：Client / Network RTT / Server TTFB 三段时延定界、TCP 双向交互时序图、L7 解码与报文 Hex 转储、Wireshark `.pcap` 导出。
   - **360° 主机行为画像**与 **SQL 高级狩猎台**（只读表白名单保护）。
3. **安全监测与企业级治理**
   - **威胁情报（IOC）实时碰撞**、**MITRE ATT&CK 告警归类**、**3-Sigma 动态基线检测**、**SOAR 联动封禁**。
   - **性能与 QoS（NPMD / CBQoS）**、**CMDB 资产业务 SLA**、**Webhook / Syslog 真实推送**、**HTML/JSON 运营报表导出**。
   - **RBAC 多维度权限管理**、**LDAP / OIDC / SAML2 / RADIUS 外部鉴权配置**、**API Key（`X-API-Key`）令牌管理**、**PBKDF2-HMAC-SHA256 密码存储**、**登录防爆破**、**XSS/SSRF/CSV 注入防护**与**操作审计日志**。

## 快速启动

```bash
python3 backend/server.py
```

启动后访问：**http://localhost:8080**

- 首次部署默认管理员账号：`admin` / `admin123`（登录后请立即通过右上角「修改密码」修改）
- 可选环境变量：
  - `NETFLOW_PORT`：HTTP 服务端口（默认 `8080`）
  - `NETFLOW_UDP_PORT`：NetFlow v5/v9/IPFIX UDP 端口（默认 `2055`）
  - `NETFLOW_SFLOW_PORT`：sFlow v5 UDP 端口（默认 `6343`）
  - `NETFLOW_DB_PATH`：SQLite3 数据库路径（默认 `data/netflow.db`）
  - `NETFLOW_CORS_ORIGIN`：允许的跨域源（默认不开启通配符 CORS）

---
请我喝杯咖啡，感谢支持。。</br>
<img width="300" height="300" alt="1E1FD965-6F35-4602-A7B4-7F465F20E923_1_102_o" src="https://github.com/user-attachments/assets/dffcb07d-139f-48b3-9211-df33b3d39558" />


版权所有 [Allenit信息小站](https://allenit.top)
