# Allenit流量分析系统 (React 18 + SQLite3)

[![Version](https://img.shields.io/badge/release-v1.3-06b6d4.svg)](https://github.com/allenit2024-star/netflow/releases)
[![Arch](https://img.shields.io/badge/arch-x86__64%20%7C%20ARM64%20%7C%20LoongArch-10b981.svg)](#三系统要求与国产化兼容矩阵)
[![Zero Dependency](https://img.shields.io/badge/backend-Python3%20Stdlib%20%2B%20SQLite3-3b82f6.svg)](#二技术架构)
[![License](https://img.shields.io/badge/license-MIT-a855f7.svg)](LICENSE)

**Allenit流量分析系统** 是一套参考主流商用 NTA / NPMD / NDR 产品（**SolarWinds NTA**、**Kentik**、**科来网络回溯分析系统**、**ExtraHop Reveal(x)**、**奇安信天眼**）核心能力构建的生产级企业全流量分析平台。

系统采用 **React 18 + Python 3 标准库 + SQLite3 (WAL)** 零第三方依赖架构，开箱即用，天然跨平台支持 **x86_64、ARM64（鲲鹏/飞腾）、龙芯（LoongArch）** 及各类主流与国产 Linux 操作系统，具备 **多协议真实采集、非端口依赖 L7 DPI 深度识别、PCAP 全包分析、TCP 专家故障定界、威胁情报与 SOAR 封禁、RBAC 多维权限与企业级安全加固**。

---

## 一、核心功能全景

### 1. 多协议生产级采集与真实 L7 DPI 识别
- **本机网卡 / 交换机 SPAN 镜像口实时抓包（Linux `AF_PACKET` 零依赖）**：
  - 在 Web「探针与 SQLite 存储」页自动列出服务器全部网卡（如 `eth0`、`ens192`），支持一键开启/停止实时抓包与混杂模式，每 5 秒聚合双向会话并直接执行 L7 DPI 识别与真实 TCP RTT/重传计算，无需额外部署 `softflowd` 或 `tcpdump`。
- **NetFlow v5 / NetFlow v9 (RFC 3954) / IPFIX v10 (RFC 7011)**（默认 `UDP:2055`）：
  - 动态缓存与解码多 Exporter 模板，支持 IPv4 / IPv6、自动发现采集设备与接口索引。
  - 原生解析 **Cisco NBAR2 / IPFIX L7 应用字段（IE 95 / IE 96）**。
- **sFlow v5 (RFC 3176)**（默认 `UDP:6343`）：
  - 原生解码 802.1Q/802.1ad VLAN、IPv4/IPv6、TCP/UDP 原始采样报文头，并直接联动 L7 DPI 引擎识别应用。
- **真实 L7 DPI 载荷特征识别引擎**（非端口依赖，跑在非标端口同样精准识别）：
  - **TLS / HTTPS**：解析真实 ClientHello、ServerHello 与 X.509 证书，提取 **SNI 域名、ALPN（h2/http1.1）、MD5 JA3 客户端指纹、JA3S 服务端指纹、X.509 证书 CN/颁发者与自签名证书风险标记**。
  - **HTTP/1.x**：提取请求方法、`Host`、URI、响应状态行。
  - **DNS (RFC 1035)**：线格式解析查询域名、记录类型（A/AAAA/CNAME/TXT/MX/SRV）与事务 ID。
  - **数据库与基础协议**：MySQL（Greeting / `COM_QUERY` 真实 SQL）、PostgreSQL（Simple Query）、Redis（RESP 指令）、SSH Banner、SMB1/2/3（`\xfeSMB`）、RDP（TPKT/X.224）、QUIC/HTTP3、SMTP、FTP、SIP/VoIP、SNMP、BGP。
- **PCAP 抓包文件深度分析（`POST /api/ingest/pcap`）**：
  - 支持在 Web 界面直接上传或通过 API 提交 Wireshark / tcpdump / 交换机镜像口捕获的 `.pcap` 文件，自动按双向五元组聚合，提取真实 L7 DPI 信息并计算 **真实 TCP RTT（SYN→SYN/ACK）、重传包（重复 Seq）、Zero-Window 零窗口与首包响应 TTFB**。
- **云厂商流日志接入（`POST /api/ingest/cloud-flows`）**：
  - 支持 AWS VPC Flow Logs v2 文本格式，以及阿里云 / Azure NSG / 华为云 JSON 格式流日志。

### 2. 深度流量分析工作台（科来 / Kentik / ExtraHop 风格）
- **流量总览与动态基线**：实时 bps/pps/RTT/重传率 KPI、支持总带宽+动态基线上限 / 方向分流（Inbound / Outbound / East-West）/ 包速率切换的趋势图、L7 应用分布环形图。
- **协议树与域矩阵**：可逐层折叠展开的 **L2–L7 协议层级树**、**数据包包长分布直方图（`<64B` ~ `1518B`）**、**5×5 安全域间通信矩阵热力图**。
- **TCP 专家诊断与会话还原**：Client / Network RTT / Server TTFB 三段时延拆解与自动故障定界（网络劣化 vs 服务端慢 vs 零窗口 vs 半连接异常）；支持查看 **TCP 双向交互时序图（Ladder Diagram）**、真实 L7 解码记录、报文 Hex+ASCII 转储及一键下载 Wireshark `.pcap`。
- **360° 主机行为画像**：综合风险评分（0–100）、出站/入站外泄比、24 小时活跃时段画像、端口与应用指纹、关联通信对端追踪。
- **SQL 高级狩猎台**：内置 5 套专家级只读 SQLite3 分析模板，支持自定义只读 `SELECT` 即席分析（内置敏感表白名单保护）。

### 3. 安全检测、性能监测与企业治理
- **NDR 安全检测**：内置 SYN Flood、内网端口扫描、敏感数据外泄、单流带宽突增、高危端口暴露、3-Sigma 动态基线 6 类检测策略；支持 IP / 恶意域名 / JA3 **威胁情报（IOC）实时碰撞**、**MITRE ATT&CK 战术归类** 与 **SOAR 一键封禁列表**。
- **NPMD 与 QoS**：TCP RTT vs 应用 TTFB 对比趋势、QoS/DSCP 队列分布、基于 CMDB 资产的业务系统 SLA 健康度视图。
- **企业级治理与安全加固**：
  - 严格生产级登录鉴权（`X-Auth-Token` / `X-API-Key`），**PBKDF2-HMAC-SHA256（200,000 次迭代 + 随机盐）** 密码加密，单 IP 登录防爆破限流。
  - **RBAC 多维度权限管理**（用户管理 + 7 大业务模块 `Read/Write/Execute` 矩阵）、**外部统一认证配置**（LDAP/AD、OIDC、SAML2、RADIUS）、**API Key 令牌管理**、**操作审计日志**。
  - 外部告警通知支持真实 **HTTP Webhook（钉钉/企业微信/飞书）** 与 **UDP Syslog (RFC 5424)** 发送（内置 SSRF 防护），支持 HTML/JSON 运营报表导出（内置 XSS 与 CSV 公式注入防护）。

---

## 界面截图展示

### 1. 流量总览（实时吞吐趋势 + 动态基线 + L7 应用分布）
![流量总览](docs/screenshots/overview.png)

### 2. 协议树与域矩阵（L2–L7 协议层级树 + 包长分布 + 5×5 安全域矩阵）
![协议树与域矩阵](docs/screenshots/protocol.png)

### 3. TCP 专家诊断与会话还原（三段时延拆解 + 双向时序图 + L7 DPI 解码 + Hex 转储）
![TCP 专家诊断与会话还原](docs/screenshots/tcp_replay.png)

### 4. 通信拓扑视图（多安全域实时通信矩阵）
![通信拓扑视图](docs/screenshots/topology.png)

---

## 二、技术架构

```mermaid
flowchart LR
    subgraph Sources["生产流量接入源"]
        RTR["路由器 / 防火墙\nNetFlow v5/v9/IPFIX(NBAR2)\nUDP:2055"]
        SW["核心交换机 / 服务器\nsFlow v5 (含采样载荷)\nUDP:6343"]
        PCAP["Wireshark / 镜像口\n.pcap 抓包上传\nPOST /api/ingest/pcap"]
        CLOUD["AWS / 阿里云 / Azure\nVPC 云流日志\nPOST /api/ingest/cloud-flows"]
    end

    subgraph Engine["Allenit流量分析引擎 (Python 3 零依赖)"]
        COL["多协议采集器\ncollector.py"]
        DPI["L2-L7 DPI & PCAP 引擎\ndpi.py"]
        SEC["规则 / IOC / 3-Sigma 基线\n& Webhook/Syslog 推送"]
        ANA["深度分析引擎\n协议树 / TCP诊断 / 画像 / SQL"]
        API["REST API & RBAC 鉴权\nserver.py (HTTP:8080)"]
    end

    subgraph Storage["持久化存储"]
        DB[("SQLite3 (WAL 模式)\nflows + rollup_1m/1h\nalerts / iocs / assets / rbac")]
    end

    subgraph UI["Web 控制台"]
        REACT["React 18 + 自定义 SVG 图表\n零打包直接运行"]
    end

    RTR --> COL
    SW --> COL
    PCAP --> DPI
    CLOUD --> COL
    COL <--> DPI
    COL --> SEC
    COL --> DB
    SEC --> DB
    DB <--> ANA
    ANA <--> API
    API <--> REACT
```

---

## 三、系统要求与国产化兼容矩阵

得益于纯 Python 3 标准库 + SQLite3 架构，无需编译 C/Rust/Node 原生扩展，全面兼容主流 x86 与信创国产化环境：

| 维度 | 支持范围 |
| :--- | :--- |
| **CPU 架构** | `x86_64 (amd64)`、`aarch64 / arm64`（华为鲲鹏 Kunpeng、飞腾 Phytium、树莓派、Apple Silicon）、`armv7l`、`loongarch64`（龙芯）、`riscv64` |
| **主流 Linux** | Ubuntu 18.04–24.04、Debian 10–12、CentOS 7/8、RHEL 8/9、Rocky Linux、AlmaLinux、openSUSE、Alpine Linux |
| **国产信创 OS** | **银河麒麟 KylinOS V10**、**统信 UOS**、**华为欧拉 openEuler**、**龙蜥 AnolisOS**、**OpenCloudOS** |
| **最低配置** | 1 核 CPU、512 MB 内存、Python >= 3.7（含内置 `sqlite3` 模块） |

---

## 四、一键安装与运维管理指南

### 方式一：在线一键安装（推荐）

在 Linux 服务器上以 `root` 权限执行：

```bash
curl -fsSL https://raw.githubusercontent.com/allenit2024-star/netflow/main/install.sh -o install.sh && sudo bash install.sh
```

### 方式二：离线安装包部署（适合内网 / 信创隔离环境）

1. 从 [GitHub Releases](https://github.com/allenit2024-star/netflow/releases) 下载生产安装包 `allenit-netflow-v1.1.tar.gz` 并上传至目标服务器。
2. 解压并运行安装脚本（自动识别当前目录离线包，全程无需外网）：

```bash
tar -xzf allenit-netflow-v1.1.tar.gz
cd allenit-netflow-v1.1
sudo bash install.sh
```

也可以直接指定离线包路径一键安装：

```bash
sudo bash install.sh --package ./allenit-netflow-v1.1.tar.gz install
```

### 运维管理菜单与快捷命令

安装完成后，脚本会自动注册系统服务（`systemd`）和全局快捷命令 **`allenit-netflow`**，随时在终端输入 `sudo allenit-netflow` 即可打开管理菜单：

```text
==============================================================
         Allenit流量分析系统 运维管理控制台 (v1.1)
==============================================================
  1. 一键安装流量分析系统      (自动检测环境、安装依赖、配置防火墙与 systemd)
  2. 一键升级流量分析系统      (自动备份程序，完整保留 SQLite3 数据库与配置)
  3. 管理服务状态              (查看运行状态、监听端口、数据库大小与版本)
  4. 重启服务
  5. 停止服务
  6. 重置管理员密码            (重置 admin 密码为新 PBKDF2 哈希并踢出旧会话)
  7. 查看日志                  (实时跟踪 /var/log/allenit-netflow/server.log)
  8. 卸载系统                  (可选是否保留历史数据库)
  0. 退出
==============================================================
```

也支持命令行非交互快捷操作：

```bash
sudo allenit-netflow status      # 查看服务状态
sudo allenit-netflow restart     # 重启服务
sudo allenit-netflow stop        # 停止服务
sudo allenit-netflow reset-pwd   # 重置管理员密码
sudo allenit-netflow logs        # 查看实时日志
```

### 目录结构与默认凭据

- **程序目录**：`/opt/allenit-netflow`
- **数据目录**：`/var/lib/allenit-netflow/netflow.db`（升级时自动保留）
- **环境配置**：`/etc/allenit-netflow/env`
- **日志目录**：`/var/log/allenit-netflow/server.log`
- **默认访问**：`http://<服务器IP>:8080`
- **初始账号**：`admin` / `admin123`（**首次登录后请立即点击右上角「修改密码」修改**）

---

## 五、主流网络设备对接配置示例

假设 Allenit流量分析系统 部署在 `10.0.0.100`：

### 1. Cisco IOS / IOS-XE（NetFlow v9 + NBAR2 应用识别）
```cisco
flow record ALLENIT-REC
 match ipv4 source address
 match ipv4 destination address
 match ipv4 protocol
 match transport source-port
 match transport destination-port
 match interface input
 match application name
 collect counter bytes
 collect counter packets
 collect timestamp sys-uptime first
 collect timestamp sys-uptime last

flow exporter ALLENIT-EXP
 destination 10.0.0.100
 transport udp 2055
 export-protocol netflow-v9

flow monitor ALLENIT-MON
 exporter ALLENIT-EXP
 record ALLENIT-REC

interface GigabitEthernet0/0/0
 ip flow monitor ALLENIT-MON input
 ip flow monitor ALLENIT-MON output
```

### 2. 华为 VRP（NetStream v9 / sFlow v5）
```text
ip netstream export version 9
ip netstream export host 10.0.0.100 2055
interface GigabitEthernet0/0/1
 ip netstream inbound
 ip netstream outbound
```

### 3. Linux 服务器 / 旁路镜像口（Host-sFlow / softflowd）
```bash
# 使用 softflowd 将网卡流量以 NetFlow v9 发送到本系统
softflowd -i eth0 -v 9 -n 10.0.0.100:2055

# 或直接通过 API 上传 tcpdump 抓包文件进行 L7 DPI 分析
tcpdump -i eth0 -c 5000 -w capture.pcap
curl -X POST "http://10.0.0.100:8080/api/ingest/pcap" \
  -H "X-API-Key: <你的API令牌>" \
  -H "Content-Type: application/vnd.tcpdump.pcap" \
  -H "X-Filename: capture.pcap" \
  --data-binary @capture.pcap
```

---

## 六、环境变量说明

编辑 `/etc/allenit-netflow/env` 后执行 `sudo allenit-netflow restart` 生效：

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `NETFLOW_PORT` | `8080` | Web 控制台与 REST API 监听端口 |
| `NETFLOW_UDP_PORT` | `2055` | NetFlow v5 / v9 / IPFIX UDP 采集端口 |
| `NETFLOW_SFLOW_PORT` | `6343` | sFlow v5 (含 L7 DPI) UDP 采集端口 |
| `NETFLOW_DB_PATH` | `data/netflow.db` | SQLite3 数据库文件路径（一键安装默认为 `/var/lib/allenit-netflow/netflow.db`） |
| `NETFLOW_CAPTURE_IFACES` | 空 | 启动时自动开启实时抓包的 Linux 网卡名（逗号分隔，如 `eth0,ens192`） |
| `NETFLOW_CORS_ORIGIN` | 空（关闭） | 如需跨域访问，指定允许的 Origin（不建议使用 `*`） |

---
请我喝杯咖啡，感谢支持。。</br>
<img width="300" height="300" alt="1E1FD965-6F35-4602-A7B4-7F465F20E923_1_102_o" src="https://github.com/user-attachments/assets/dffcb07d-139f-48b3-9211-df33b3d39558" />


版权所有 [Allenit信息小站](https://allenit.top)
