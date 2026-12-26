"""
Allenit流量分析系统 - Production Collector & Analytics Engine
100% Real Traffic Ingestion (Zero Simulation / Zero Demo Data):
- NetFlow v5, NetFlow v9 (RFC 3954 + Cisco NBAR2 IE 95/96), IPFIX v10 (RFC 7011, IPv4 & IPv6) on UDP:2055
- sFlow v5 (RFC 3176) on UDP:6343 with 802.1Q VLAN + IPv4/IPv6 + Real L7 DPI payload dissection
- PCAP (.pcap) Binary File Ingestion with Real L2-L7 DPI + Real TCP RTT / Retrans / Zero-Window / TTFB
- Cloud VPC Flow Logs Ingestion (AWS VPC Flow v2 / Aliyun / Azure NSG / Huawei Cloud JSON)
- Real CMDB Asset Zone Mapping (IP/CIDR lookup)
- Real Threat Intelligence (IOC) Matching + Detection Rules + 3-Sigma Baseline + Multi-Tier Rollup
- Real HTTP Webhook & UDP Syslog Notification Delivery
"""

import ipaddress
import json
import math
import socket
import struct
import threading
import time
import urllib.parse
import urllib.request
from typing import Dict, List, Tuple

from db import db_write, get_connection
from dpi import (
    NBAR2_APP_MAP,
    PROTO_MAP,
    classify_by_port,
    decode_raw_packet,
    parse_pcap_bytes,
)

QOS_MAP = {
    46: "EF (Voice)",
    34: "AF41 (Video)",
    26: "AF31 (Signaling)",
    18: "AF21 (Critical Data)",
    40: "CS5 (Broadcast)",
    0: "CS0 (Best Effort)",
}

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def decode_tcp_flags(flag_byte: int) -> str:
    names = []
    if flag_byte & 0x02:
        names.append("SYN")
    if flag_byte & 0x10:
        names.append("ACK")
    if flag_byte & 0x01:
        names.append("FIN")
    if flag_byte & 0x04:
        names.append("RST")
    if flag_byte & 0x08:
        names.append("PSH")
    if flag_byte & 0x20:
        names.append("URG")
    return ",".join(names)


def qos_label(tos_dscp: int) -> str:
    dscp = tos_dscp >> 2 if tos_dscp > 63 else tos_dscp
    return QOS_MAP.get(dscp, QOS_MAP.get(tos_dscp, f"DSCP-{dscp}" if dscp else "CS0 (Best Effort)"))


def is_private_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


class TrafficEngine:
    def __init__(self, udp_port: int = 2055, sflow_port: int = 6343):
        self.udp_port = udp_port
        self.sflow_port = sflow_port
        self.udp_running = False
        self.sflow_running = False
        self.stats = {
            "nf5_packets": 0,
            "nf9_packets": 0,
            "ipfix_packets": 0,
            "sflow_packets": 0,
            "pcap_flows_ingested": 0,
            "cloud_ingested": 0,
            "udp_flows_ingested": 0,
        }
        self._templates: Dict[Tuple[str, int, int], List[Tuple[int, int]]] = {}
        self._stop_event = threading.Event()
        self._device_names: Dict[int, str] = {}
        self._asset_zones: List[Tuple[ipaddress._BaseNetwork, str]] = []
        self._last_baseline_alert_ts = 0

    def start(self):
        self.refresh_caches()
        self._start_netflow_udp_collector()
        self._start_sflow_udp_collector()
        threading.Thread(target=self._maintenance_loop, daemon=True, name="netflow-maint").start()

    def stop(self):
        self._stop_event.set()

    def refresh_caches(self):
        conn = get_connection()
        self._device_names = {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM devices").fetchall()}
        zones = []
        for r in conn.execute("SELECT ip_cidr, zone FROM assets").fetchall():
            try:
                net = ipaddress.ip_network(r["ip_cidr"], strict=False)
                zones.append((net, r["zone"]))
            except ValueError:
                continue
        self._asset_zones = zones

    def _resolve_zone(self, ip_str: str) -> str:
        try:
            addr = ipaddress.ip_address(ip_str)
            for net, z in self._asset_zones:
                if addr.version == net.version and addr in net:
                    return z
            return "Internal" if addr.is_private else "External"
        except ValueError:
            return "Unknown"

    def _resolve_direction(self, src_ip: str, dst_ip: str) -> Tuple[str, str, str]:
        sz = self._resolve_zone(src_ip)
        dz = self._resolve_zone(dst_ip)
        sp, dp = is_private_ip(src_ip), is_private_ip(dst_ip)
        if sp and dp:
            return ("EAST-WEST", sz, dz)
        if sp and not dp:
            return ("OUTBOUND", sz, dz)
        if not sp and dp:
            return ("INBOUND", sz, dz)
        return ("TRANSIT", sz, dz)

    def _ensure_exporter(self, exporter_ip: str, protocol: str, name_prefix: str = "") -> int:
        conn = get_connection()
        dev = conn.execute("SELECT id FROM devices WHERE ip = ?", (exporter_ip,)).fetchone()
        if dev:
            return dev["id"]
        now = int(time.time())
        dev_name = f"{name_prefix or protocol.replace(' ', '')}-{exporter_ip}"
        with db_write() as wconn:
            cur = wconn.execute(
                """
                INSERT OR IGNORE INTO devices (name, ip, vendor, model, protocol, location, status, last_seen, created_at)
                VALUES (?, ?, 'Auto-Discovered', ?, ?, '生产采集接入', 'online', ?, ?)
                """,
                (dev_name, exporter_ip, f"{protocol} Exporter", protocol, now, now),
            )
            did = cur.lastrowid
            if not did:
                row = wconn.execute("SELECT id FROM devices WHERE ip = ?", (exporter_ip,)).fetchone()
                did = row["id"]
        self.refresh_caches()
        return did

    def _ensure_interface(self, device_id: int, if_index: int):
        if if_index <= 0:
            return
        with db_write() as wconn:
            wconn.execute(
                """
                INSERT OR IGNORE INTO interfaces (device_id, if_index, name, description, speed_mbps, status, in_bps, out_bps)
                VALUES (?, ?, ?, 'Auto-Discovered Interface', 10000, 'up', 0, 0)
                """,
                (device_id, if_index, f"ifIndex-{if_index}"),
            )

    def _build_flow_tuple(
        self,
        ts: int,
        dev_id: int,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str,
        octets: int,
        pkts: int,
        dur_ms: int,
        flags: str,
        tos: int,
        in_if: int,
        out_if: int,
        dst_as: int,
        source_type: str,
        dpi: dict = None,
        rtt_ms: float = 0.0,
        retrans: int = 0,
        zero_win: int = 0,
        ttfb_ms: float = 0.0,
    ) -> tuple:
        if dpi and dpi.get("app_name"):
            app_name = dpi["app_name"]
            app_cat = dpi.get("app_category", "Other")
            sni_host = dpi.get("sni_host", "")
            dns_query = dpi.get("dns_query", "")
            ja3_hash = dpi.get("ja3_hash", "")
            ja3s_hash = dpi.get("ja3s_hash", "")
            tls_alpn = dpi.get("tls_alpn", "")
            tls_cert_cn = dpi.get("tls_cert_cn", "")
            tls_cert_issuer = dpi.get("tls_cert_issuer", "")
            tls_cert_flags = dpi.get("tls_cert_flags", "")
            http_host = dpi.get("http_host", "")
            http_uri = dpi.get("http_uri", "")
            l7_detail = dpi.get("l7_detail", "")
            dpi_conf = dpi.get("dpi_confidence", "PORT")
        else:
            app_name, app_cat = classify_by_port(proto, src_port, dst_port)
            sni_host = dns_query = ja3_hash = ja3s_hash = tls_alpn = tls_cert_cn = tls_cert_issuer = tls_cert_flags = http_host = http_uri = l7_detail = ""
            dpi_conf = "PORT"

        direction, sz, dz = self._resolve_direction(src_ip, dst_ip)
        asn_str = f"AS{dst_as}" if dst_as else ("Private LAN" if direction == "EAST-WEST" else "-")
        return (
            ts, dev_id, src_ip, dst_ip, src_port, dst_port, proto, app_name, app_cat,
            max(1, octets), max(1, pkts), max(0, dur_ms), flags, tos, in_if, out_if,
            sz, dz, "-", "-", asn_str, direction,
            sni_host, dns_query, ja3_hash, ja3s_hash, tls_alpn, tls_cert_cn, tls_cert_issuer, tls_cert_flags,
            http_host, http_uri, l7_detail, dpi_conf,
            round(rtt_ms, 2), retrans, zero_win, round(ttfb_ms, 2), qos_label(tos), source_type,
        )

    def _insert_flows(self, rows: List[tuple]):
        if not rows:
            return
        dev_ifaces = set()
        dev_ids = set()
        for r in rows:
            dev_ids.add(r[1])
            if r[14] > 0:
                dev_ifaces.add((r[1], r[14]))
            if r[15] > 0:
                dev_ifaces.add((r[1], r[15]))

        with db_write() as conn:
            for did, idx in dev_ifaces:
                conn.execute(
                    "INSERT OR IGNORE INTO interfaces (device_id, if_index, name, description, speed_mbps, status, in_bps, out_bps) VALUES (?, ?, ?, 'Exporter Interface', 10000, 'up', 0, 0)",
                    (did, idx, f"ifIndex-{idx}"),
                )
            conn.executemany(
                """
                INSERT INTO flows (
                    ts, device_id, src_ip, dst_ip, src_port, dst_port, protocol,
                    app_name, app_category, bytes, packets, duration_ms, tcp_flags,
                    tos_dscp, in_if, out_if, src_zone, dst_zone, src_country,
                    dst_country, dst_asn, direction, sni_host, dns_query, ja3_hash,
                    ja3s_hash, tls_alpn, tls_cert_cn, tls_cert_issuer, tls_cert_flags,
                    http_host, http_uri, l7_detail, dpi_confidence,
                    rtt_ms, retrans_packets, zero_window, app_latency_ms, qos_class, source_type
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            now = int(time.time())
            for did in dev_ids:
                conn.execute("UPDATE devices SET last_seen = ?, status = 'online' WHERE id = ?", (now, did))
            # Retention cap for single-node SQLite3 (keep latest 200,000 raw flows; older history preserved in rollup tables)
            conn.execute(
                """
                DELETE FROM flows WHERE id IN (
                    SELECT id FROM flows ORDER BY id DESC LIMIT -1 OFFSET 200000
                )
                """
            )
        self._evaluate_rules_and_iocs(rows)

    def _update_interface_rates(self):
        conn = get_connection()
        since = int(time.time()) - 60
        rows = conn.execute(
            "SELECT device_id, in_if, out_if, SUM(bytes) AS total_bytes FROM flows WHERE ts >= ? GROUP BY device_id, in_if, out_if",
            (since,),
        ).fetchall()
        in_map: Dict[Tuple[int, int], float] = {}
        out_map: Dict[Tuple[int, int], float] = {}
        for r in rows:
            bps = (r["total_bytes"] * 8.0) / 60.0
            in_map[(r["device_id"], r["in_if"])] = in_map.get((r["device_id"], r["in_if"]), 0.0) + bps
            out_map[(r["device_id"], r["out_if"])] = out_map.get((r["device_id"], r["out_if"]), 0.0) + bps
        with db_write() as wconn:
            ifaces = wconn.execute("SELECT id, device_id, if_index FROM interfaces").fetchall()
            wconn.executemany(
                "UPDATE interfaces SET in_bps = ?, out_bps = ? WHERE id = ?",
                [(in_map.get((i["device_id"], i["if_index"]), 0.0), out_map.get((i["device_id"], i["if_index"]), 0.0), i["id"]) for i in ifaces],
            )

    def run_rollup(self):
        with db_write() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO flow_rollup_1m (
                    bucket_ts, total_bytes, total_packets, flow_count,
                    in_bytes, out_bytes, ew_bytes, avg_rtt_ms, retrans_packets
                )
                SELECT (ts / 60) * 60 AS bts, SUM(bytes), SUM(packets), COUNT(*),
                       SUM(CASE WHEN direction='INBOUND' THEN bytes ELSE 0 END),
                       SUM(CASE WHEN direction='OUTBOUND' THEN bytes ELSE 0 END),
                       SUM(CASE WHEN direction='EAST-WEST' THEN bytes ELSE 0 END),
                       ROUND(AVG(rtt_ms), 2), SUM(retrans_packets)
                FROM flows WHERE ts >= ? GROUP BY bts
                """,
                (int(time.time()) - 7200,),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO flow_rollup_1h (
                    bucket_ts, total_bytes, total_packets, flow_count,
                    in_bytes, out_bytes, ew_bytes, avg_rtt_ms, retrans_packets
                )
                SELECT (ts / 3600) * 3600 AS bts, SUM(bytes), SUM(packets), COUNT(*),
                       SUM(CASE WHEN direction='INBOUND' THEN bytes ELSE 0 END),
                       SUM(CASE WHEN direction='OUTBOUND' THEN bytes ELSE 0 END),
                       SUM(CASE WHEN direction='EAST-WEST' THEN bytes ELSE 0 END),
                       ROUND(AVG(rtt_ms), 2), SUM(retrans_packets)
                FROM flows GROUP BY bts
                """
            )

    def _maintenance_loop(self):
        while not self._stop_event.is_set():
            self._stop_event.wait(20.0)
            if not self._stop_event.is_set():
                try:
                    self._update_interface_rates()
                    self.run_rollup()
                except Exception as exc:
                    print(f"[Maintenance] Error: {exc}")

    # ================= REAL NOTIFICATION DELIVERY =================

    def _is_safe_webhook_host(self, url: str) -> Tuple[bool, str]:
        """SSRF protection: block loopback, link-local, and cloud metadata IPs."""
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").strip().lower()
        if not host or host in ("localhost", "metadata.google.internal"):
            return (False, f"SSRF 防护拦截禁止目标: {host}")
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
                    return (False, f"SSRF 防护拦截回环/元数据地址: {ip}")
        except Exception as exc:
            return (False, f"目标域名解析失败: {exc}")
        return (True, "")

    def send_notification(self, channel: dict, summary: str, detail_text: str) -> Tuple[str, str]:
        """Real production delivery with SSRF guard: HTTP POST for Webhooks or UDP RFC5424 for Syslog."""
        endpoint = (channel.get("endpoint") or "").strip()
        ctype = channel.get("channel_type", "webhook")
        if ctype == "syslog" or endpoint.startswith("udp://"):
            try:
                parsed = urllib.parse.urlparse(endpoint if "://" in endpoint else f"udp://{endpoint}")
                host = parsed.hostname or ""
                if not host or host in ("localhost", "127.0.0.1", "::1"):
                    return ("failed", "SSRF 防护：禁止指向本机回环地址")
                port = parsed.port or 514
                msg = f"<134>1 - AllenitNTA - - - {summary} | {detail_text}".encode("utf-8")
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.sendto(msg, (host, port))
                s.close()
                return ("sent", f"UDP Syslog -> {host}:{port}")
            except Exception as exc:
                return ("failed", str(exc)[:160])

        if endpoint.startswith(("http://", "https://")):
            ok, reason = self._is_safe_webhook_host(endpoint)
            if not ok:
                return ("failed", reason)
            try:
                payload = json.dumps({"msgtype": "text", "text": {"content": f"{summary}\n{detail_text}"}}).encode("utf-8")
                req = urllib.request.Request(endpoint, data=payload, headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=4) as resp:
                    return ("sent", f"HTTP {resp.status} -> {endpoint}")
            except Exception as exc:
                return ("failed", str(exc)[:160])
        return ("failed", f"无效的目标地址格式: {endpoint}")

    def _dispatch_notifications(self, alerts_list: List[tuple]):
        if not alerts_list:
            return
        conn = get_connection()
        channels = [dict(r) for r in conn.execute("SELECT * FROM notification_channels WHERE enabled = 1").fetchall()]
        if not channels:
            return
        now = int(time.time())
        logs = []
        for al in alerts_list[:3]:
            rule_name, sev, src_ip, dst_ip, desc = al[1], al[3], al[4], al[5], al[8]
            for ch in channels:
                if SEV_RANK.get(sev, 1) < SEV_RANK.get(ch["min_severity"], 2):
                    continue
                summary = f"[{sev.upper()}] {rule_name}: {src_ip} -> {dst_ip}"
                status, detail = self.send_notification(ch, summary, desc)
                logs.append((ch["id"], ch["name"], summary, status, detail, now))
        if logs:
            with db_write() as wconn:
                wconn.executemany(
                    "INSERT INTO notification_logs (channel_id, channel_name, alert_summary, status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    logs,
                )

    # ================= REAL DETECTION & IOC ENGINE =================

    def _evaluate_rules_and_iocs(self, batch: List[tuple]):
        conn = get_connection()
        rules = conn.execute("SELECT * FROM alert_rules WHERE enabled = 1").fetchall()
        iocs = conn.execute("SELECT * FROM threat_iocs WHERE enabled = 1").fetchall()
        ioc_map = {r["indicator"].lower(): dict(r) for r in iocs}

        now = int(time.time())
        new_alerts = []
        ioc_hits: Dict[int, int] = {}

        syn_by_pair: Dict[Tuple[str, str, int], int] = {}
        ports_by_src: Dict[Tuple[str, str, int], set] = {}
        exfil_by_pair: Dict[Tuple[str, str, int], int] = {}

        for f in batch:
            dev_id, src_ip, dst_ip, dst_port, proto = f[1], f[2], f[3], f[5], f[6]
            b, pkts, dur_ms, flags, direction = f[9], f[10], f[11], f[12], f[21]
            sni_host, dns_query, ja3_hash, ja3s_hash, tls_cert_cn = f[22], f[23], f[24], f[25], f[27]
            http_host = f[30]

            for cand in (src_ip, dst_ip, sni_host, dns_query, ja3_hash, ja3s_hash, tls_cert_cn, http_host):
                if cand and cand.lower() in ioc_map:
                    ioc = ioc_map[cand.lower()]
                    ioc_hits[ioc["id"]] = ioc_hits.get(ioc["id"], 0) + 1
                    new_alerts.append((
                        None, f"威胁情报 IOC 命中 ({ioc['threat_type']})", "threat_ioc", ioc["severity"],
                        src_ip, dst_ip, self._device_names.get(dev_id, f"Device-{dev_id}"),
                        f"{ioc['ioc_type'].upper()}: {ioc['indicator']}",
                        f"真实流量命中威胁情报 [{ioc['source']}] 指标 {ioc['indicator']}，通信对 {src_ip} → {dst_ip}:{dst_port}",
                        "open", ioc["mitre_tactic"], ioc["mitre_technique"], now, now,
                    ))
                    break

            if flags == "SYN":
                syn_by_pair[(src_ip, dst_ip, dev_id)] = syn_by_pair.get((src_ip, dst_ip, dev_id), 0) + pkts
            ports_by_src.setdefault((src_ip, dst_ip, dev_id), set()).add(dst_port)
            if direction == "OUTBOUND":
                exfil_by_pair[(src_ip, dst_ip, dev_id)] = exfil_by_pair.get((src_ip, dst_ip, dev_id), 0) + b

            for rule in rules:
                rtype = rule["rule_type"]
                if rtype == "bandwidth" and dur_ms > 0:
                    mbps = (b * 8.0) / max(dur_ms / 1000.0, 0.5) / 1_000_000.0
                    if mbps >= rule["threshold_value"]:
                        new_alerts.append((
                            rule["id"], rule["name"], rtype, rule["severity"], src_ip, dst_ip,
                            self._device_names.get(dev_id, f"Device-{dev_id}"), f"{mbps:.1f} Mbps",
                            f"单流速率达到 {mbps:.1f} Mbps ({src_ip} → {dst_ip}:{dst_port})，超过阈值 {rule['threshold_value']} Mbps",
                            "open", "TA0010 Exfiltration", "T1567", now, now,
                        ))
                elif rtype == "suspicious_port":
                    if direction == "INBOUND" and dst_port in (3389, 445, 23) and proto == "TCP":
                        new_alerts.append((
                            rule["id"], rule["name"], rtype, rule["severity"], src_ip, dst_ip,
                            self._device_names.get(dev_id, f"Device-{dev_id}"), f"TCP/{dst_port}",
                            f"检测到外部 IP {src_ip} 访问内网主机 {dst_ip} 高危端口 TCP/{dst_port}",
                            "open", "TA0001 Initial Access", "T1133", now, now,
                        ))

        for rule in rules:
            rtype = rule["rule_type"]
            if rtype == "syn_flood":
                for (src_ip, dst_ip, dev_id), syn_pkts in syn_by_pair.items():
                    if syn_pkts >= rule["threshold_value"]:
                        new_alerts.append((
                            rule["id"], rule["name"], rtype, rule["severity"], src_ip, dst_ip,
                            self._device_names.get(dev_id, f"Device-{dev_id}"), f"{syn_pkts:,} SYN pkts",
                            f"检测到来自 {src_ip} 指向 {dst_ip} 的高频 SYN 半连接包 ({syn_pkts:,} pkts)",
                            "open", "TA0040 Impact", "T1498", now, now,
                        ))
            elif rtype == "port_scan":
                for (src_ip, dst_ip, dev_id), port_set in ports_by_src.items():
                    if len(port_set) >= rule["threshold_value"]:
                        new_alerts.append((
                            rule["id"], rule["name"], rtype, rule["severity"], src_ip, dst_ip,
                            self._device_names.get(dev_id, f"Device-{dev_id}"), f"{len(port_set)} ports",
                            f"主机 {src_ip} 短时间内探测 {dst_ip} 的 {len(port_set)} 个不同端口",
                            "open", "TA0007 Discovery", "T1046", now, now,
                        ))
            elif rtype == "exfiltration":
                for (src_ip, dst_ip, dev_id), total_b in exfil_by_pair.items():
                    mb = total_b / (1024 * 1024)
                    if mb >= rule["threshold_value"]:
                        new_alerts.append((
                            rule["id"], rule["name"], rtype, rule["severity"], src_ip, dst_ip,
                            self._device_names.get(dev_id, f"Device-{dev_id}"), f"{mb:.1f} MB",
                            f"内网主机 {src_ip} 向外部地址 {dst_ip} 外发 {mb:.1f} MB 数据",
                            "open", "TA0010 Exfiltration", "T1041", now, now,
                        ))
            elif rtype == "baseline" and (now - self._last_baseline_alert_ts) > 120:
                hist = [r["total_bytes"] for r in conn.execute("SELECT total_bytes FROM flow_rollup_1m ORDER BY bucket_ts DESC LIMIT 60").fetchall()]
                if len(hist) >= 10:
                    mean_v = sum(hist) / len(hist)
                    std_v = math.sqrt(sum((x - mean_v) ** 2 for x in hist) / len(hist)) or 1.0
                    batch_bytes = sum(x[9] for x in batch)
                    if batch_bytes > mean_v + rule["threshold_value"] * std_v and batch_bytes > 50_000_000:
                        self._last_baseline_alert_ts = now
                        sigma_val = (batch_bytes - mean_v) / std_v
                        new_alerts.append((
                            rule["id"], rule["name"], "baseline", rule["severity"], batch[0][2], batch[0][3],
                            "基线分析引擎", f"+{sigma_val:.1f}σ",
                            f"瞬时流量 ({batch_bytes/1048576:.1f} MB) 偏离历史滚动基线均值 ({mean_v/1048576:.1f} MB)",
                            "open", "TA0040 Impact", "T1499", now, now,
                        ))

        if ioc_hits:
            with db_write() as wconn:
                for ioc_id, inc in ioc_hits.items():
                    wconn.execute("UPDATE threat_iocs SET hits = hits + ? WHERE id = ?", (inc, ioc_id))

        if new_alerts:
            with db_write() as wconn:
                wconn.executemany(
                    """
                    INSERT INTO alerts (
                        rule_id, rule_name, category, severity, src_ip, dst_ip,
                        device_name, metric_value, description, status, mitre_tactic, mitre_technique, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    new_alerts[:10],
                )
            self._dispatch_notifications(new_alerts)

    # ================= PCAP & CLOUD FLOW INGESTION =================

    def ingest_pcap(self, raw_bytes: bytes, filename: str = "upload.pcap") -> dict:
        """Ingest a real libpcap (.pcap) file with full L2-L7 DPI and TCP performance metrics."""
        sessions = parse_pcap_bytes(raw_bytes)
        if not sessions:
            return {"ok": True, "ingested": 0, "dpi_identified": 0, "filename": filename}
        dev_id = self._ensure_exporter("127.0.0.2", "PCAP-DPI", name_prefix="PCAP")
        rows = []
        dpi_hits = 0
        for s in sessions:
            dur_ms = int(max(1, (s["last_ts"] - s["first_ts"]) * 1000.0))
            if s["dpi"]["dpi_confidence"] == "DPI-SIGNATURE":
                dpi_hits += 1
            rows.append(self._build_flow_tuple(
                int(s["ts"]), dev_id, s["src_ip"], s["dst_ip"], s["src_port"], s["dst_port"],
                s["protocol"], s["bytes"], s["packets"], dur_ms, decode_tcp_flags(s["flags_mask"]),
                s["tos"], 1, 2, 0, f"PCAP ({filename})",
                dpi=s["dpi"], rtt_ms=s["rtt_ms"], retrans=s["retrans"], zero_win=s["zero_win"], ttfb_ms=s["ttfb_ms"],
            ))
        self.stats["pcap_flows_ingested"] += len(rows)
        self._insert_flows(rows)
        self._update_interface_rates()
        self.run_rollup()
        return {"ok": True, "ingested": len(rows), "dpi_identified": dpi_hits, "filename": filename}

    def ingest_cloud_flows(self, payload: dict) -> dict:
        """Ingest AWS VPC Flow Logs v2 (space-separated) or JSON cloud flow records (Aliyun/Azure/Huawei)."""
        now = int(time.time())
        provider = payload.get("provider", "AWS VPC Flow")
        dev_id = self._ensure_exporter("169.254.169.254", provider, name_prefix="Cloud")
        rows = []

        if "lines" in payload and isinstance(payload["lines"], str):
            for line in payload["lines"].strip().splitlines():
                parts = line.strip().split()
                if len(parts) >= 12 and parts[0].isdigit():
                    src_ip, dst_ip = parts[3], parts[4]
                    src_port, dst_port = int(parts[5]), int(parts[6])
                    proto = PROTO_MAP.get(int(parts[7]), f"IP-{parts[7]}")
                    pkts, octets = int(parts[8]), int(parts[9])
                    start_ts, end_ts = int(parts[10]), int(parts[11])
                    rows.append(self._build_flow_tuple(
                        end_ts or now, dev_id, src_ip, dst_ip, src_port, dst_port, proto,
                        octets, pkts, max(0, (end_ts - start_ts) * 1000), "", 0, 1, 2, 0, provider,
                    ))
        elif "records" in payload and isinstance(payload["records"], list):
            for rec in payload["records"]:
                src_ip = rec.get("src_ip")
                dst_ip = rec.get("dst_ip")
                if not src_ip or not dst_ip:
                    continue
                src_port = int(rec.get("src_port", 0))
                dst_port = int(rec.get("dst_port", 0))
                proto = str(rec.get("protocol", "TCP")).upper()
                octets = int(rec.get("bytes", 0))
                pkts = int(rec.get("packets", 1))
                dpi = None
                if rec.get("app_name") or rec.get("sni_host") or rec.get("dns_query"):
                    dpi = {
                        "app_name": rec.get("app_name") or classify_by_port(proto, src_port, dst_port)[0],
                        "app_category": rec.get("app_category", "Cloud"),
                        "sni_host": rec.get("sni_host", ""),
                        "dns_query": rec.get("dns_query", ""),
                        "ja3_hash": rec.get("ja3_hash", ""),
                        "http_host": rec.get("http_host", ""),
                        "http_uri": rec.get("http_uri", ""),
                        "l7_detail": rec.get("l7_detail", ""),
                        "dpi_confidence": "CLOUD-META",
                    }
                rows.append(self._build_flow_tuple(
                    int(rec.get("ts", now)), dev_id, src_ip, dst_ip, src_port, dst_port, proto,
                    octets, pkts, int(rec.get("duration_ms", 0)), rec.get("tcp_flags", ""),
                    int(rec.get("tos_dscp", 0)), 1, 2, int(rec.get("dst_as", 0)), provider,
                    dpi=dpi, rtt_ms=float(rec.get("rtt_ms", 0.0)),
                ))

        if rows:
            self.stats["cloud_ingested"] += len(rows)
            self._insert_flows(rows)
            self._update_interface_rates()
            self.run_rollup()
        return {"ok": True, "ingested": len(rows), "provider": provider}

    # ================= MULTI-PROTOCOL UDP COLLECTORS =================

    def _start_netflow_udp_collector(self):
        def _loop():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("0.0.0.0", self.udp_port))
                sock.settimeout(1.0)
                self.udp_running = True
                print(f"[Production Collector] NetFlow v5/v9 & IPFIX listening on UDP 0.0.0.0:{self.udp_port}")
            except OSError as exc:
                print(f"[Production Collector] UDP:{self.udp_port} bind failed: {exc}")
                return

            while not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if len(data) < 2:
                    continue
                version = struct.unpack("!H", data[:2])[0]
                parsed = []
                if version == 5:
                    self.stats["nf5_packets"] += 1
                    parsed = self._parse_netflow_v5(data, addr[0])
                elif version == 9:
                    self.stats["nf9_packets"] += 1
                    parsed = self._parse_netflow_v9_or_ipfix(data, addr[0], is_ipfix=False)
                elif version == 10:
                    self.stats["ipfix_packets"] += 1
                    parsed = self._parse_netflow_v9_or_ipfix(data, addr[0], is_ipfix=True)
                if parsed:
                    self.stats["udp_flows_ingested"] += len(parsed)
                    self._insert_flows(parsed)
            sock.close()

        threading.Thread(target=_loop, daemon=True, name="netflow-udp").start()

    def _start_sflow_udp_collector(self):
        def _loop():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("0.0.0.0", self.sflow_port))
                sock.settimeout(1.0)
                self.sflow_running = True
                print(f"[Production Collector] sFlow v5 (with L7 DPI) listening on UDP 0.0.0.0:{self.sflow_port}")
            except OSError as exc:
                print(f"[Production Collector] sFlow UDP:{self.sflow_port} bind failed: {exc}")
                return

            while not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                parsed = self._parse_sflow_v5(data, addr[0])
                if parsed:
                    self.stats["sflow_packets"] += 1
                    self.stats["udp_flows_ingested"] += len(parsed)
                    self._insert_flows(parsed)
            sock.close()

        threading.Thread(target=_loop, daemon=True, name="sflow-udp").start()

    def _parse_netflow_v5(self, data: bytes, exporter_ip: str) -> List[tuple]:
        if len(data) < 24:
            return []
        version, count, _, unix_secs, _, _, _, _, _ = struct.unpack("!HHIIIIBBH", data[:24])
        if version != 5 or count == 0:
            return []
        dev_id = self._ensure_exporter(exporter_ip, "NetFlow v5")
        rows = []
        offset = 24
        for _ in range(min(count, 30)):
            if offset + 48 > len(data):
                break
            rec = struct.unpack("!IIIHHIIIIHHBBBBHHBBH", data[offset : offset + 48])
            offset += 48
            src_ip = socket.inet_ntoa(struct.pack("!I", rec[0]))
            dst_ip = socket.inet_ntoa(struct.pack("!I", rec[1]))
            proto = PROTO_MAP.get(rec[13], f"IP-{rec[13]}")
            rows.append(self._build_flow_tuple(
                unix_secs or int(time.time()), dev_id, src_ip, dst_ip, rec[9], rec[10], proto,
                rec[6], rec[5], max(0, rec[8] - rec[7]), decode_tcp_flags(rec[12]), rec[14],
                rec[3], rec[4], rec[16], "NetFlow v5",
            ))
        return rows

    def _parse_netflow_v9_or_ipfix(self, data: bytes, exporter_ip: str, is_ipfix: bool = False) -> List[tuple]:
        """Template-driven NetFlow v9 (RFC 3954) & IPFIX v10 (RFC 7011) with IPv4/IPv6 + Cisco NBAR2 L7 IE 95/96."""
        if is_ipfix:
            if len(data) < 16:
                return []
            _ver, _length, export_time, _seq, domain_id = struct.unpack("!HHIII", data[:16])
            offset, template_set_id, proto_label = 16, 2, "IPFIX"
        else:
            if len(data) < 20:
                return []
            _ver, _count, _uptime, export_time, _seq, domain_id = struct.unpack("!HHIIII", data[:20])
            offset, template_set_id, proto_label = 20, 0, "NetFlow v9"

        dev_id = self._ensure_exporter(exporter_ip, proto_label)
        rows = []
        ts = export_time or int(time.time())

        while offset + 4 <= len(data):
            set_id, set_len = struct.unpack("!HH", data[offset : offset + 4])
            if set_len < 4 or offset + set_len > len(data):
                break
            set_end = offset + set_len
            pos = offset + 4

            if set_id == template_set_id:
                while pos + 4 <= set_end:
                    tid, field_count = struct.unpack("!HH", data[pos : pos + 4])
                    pos += 4
                    fields = []
                    for _ in range(field_count):
                        if pos + 4 > set_end:
                            break
                        ftype, flen = struct.unpack("!HH", data[pos : pos + 4])
                        pos += 4
                        if is_ipfix and (ftype & 0x8000):
                            pos += 4
                            ftype &= 0x7FFF
                        fields.append((ftype, flen))
                    self._templates[(exporter_ip, domain_id, tid)] = fields
            elif set_id >= 256:
                tmpl = self._templates.get((exporter_ip, domain_id, set_id))
                if tmpl:
                    rec_len = sum(fl for _, fl in tmpl)
                    while rec_len > 0 and pos + rec_len <= set_end:
                        fmap = {}
                        for ftype, flen in tmpl:
                            fmap[ftype] = data[pos : pos + flen]
                            pos += flen
                        # IPv4 (8/12) or IPv6 (27/28)
                        if len(fmap.get(8, b"")) == 4:
                            src_ip = socket.inet_ntoa(fmap[8])
                        elif len(fmap.get(27, b"")) == 16:
                            src_ip = socket.inet_ntop(socket.AF_INET6, fmap[27])
                        else:
                            src_ip = "0.0.0.0"

                        if len(fmap.get(12, b"")) == 4:
                            dst_ip = socket.inet_ntoa(fmap[12])
                        elif len(fmap.get(28, b"")) == 16:
                            dst_ip = socket.inet_ntop(socket.AF_INET6, fmap[28])
                        else:
                            dst_ip = "0.0.0.0"

                        octets = int.from_bytes(fmap.get(1, b"\x00"), "big")
                        pkts = int.from_bytes(fmap.get(2, b"\x01"), "big")
                        proto_num = int.from_bytes(fmap.get(4, b"\x06"), "big")
                        tos = int.from_bytes(fmap.get(5, b"\x00"), "big")
                        flags_b = int.from_bytes(fmap.get(6, b"\x00"), "big")
                        src_port = int.from_bytes(fmap.get(7, b"\x00\x00"), "big")
                        dst_port = int.from_bytes(fmap.get(11, b"\x00\x00"), "big")
                        in_if = int.from_bytes(fmap.get(10, b"\x00"), "big")
                        out_if = int.from_bytes(fmap.get(14, b"\x00"), "big")
                        dst_as = int.from_bytes(fmap.get(17, b"\x00"), "big")
                        first_sw = int.from_bytes(fmap.get(22, b"\x00"), "big")
                        last_sw = int.from_bytes(fmap.get(21, b"\x00"), "big")
                        dur_ms = max(0, last_sw - first_sw) if last_sw >= first_sw else 0

                        # Extract L7 NBAR2 / IPFIX Application metadata if exported (IE 95=AppID, IE 96=AppName)
                        dpi = None
                        if 96 in fmap:
                            app_str = fmap[96].rstrip(b"\x00").decode("utf-8", errors="ignore").strip()
                            if app_str:
                                dpi = {
                                    "app_name": app_str,
                                    "app_category": "NBAR2 / IPFIX-L7",
                                    "l7_detail": f"Exporter NBAR2/IPFIX IE96={app_str}",
                                    "dpi_confidence": "NBAR2-L7",
                                }
                        elif 95 in fmap:
                            app_id = int.from_bytes(fmap[95], "big")
                            if app_id in NBAR2_APP_MAP:
                                an, ac = NBAR2_APP_MAP[app_id]
                                dpi = {
                                    "app_name": an,
                                    "app_category": ac,
                                    "l7_detail": f"Exporter NBAR2 IE95 AppID={app_id}",
                                    "dpi_confidence": "NBAR2-L7",
                                }

                        rows.append(self._build_flow_tuple(
                            ts, dev_id, src_ip, dst_ip, src_port, dst_port,
                            PROTO_MAP.get(proto_num, f"IP-{proto_num}"),
                            octets, pkts, dur_ms, decode_tcp_flags(flags_b), tos, in_if, out_if, dst_as, proto_label,
                            dpi=dpi,
                        ))
            offset = set_end
        return rows

    def _parse_sflow_v5(self, data: bytes, exporter_ip: str) -> List[tuple]:
        """sFlow v5 datagram parser with real 802.1Q VLAN + IPv4/IPv6 + L7 DPI payload inspection."""
        if len(data) < 28:
            return []
        version, addr_type = struct.unpack("!II", data[:8])
        if version != 5 or addr_type not in (1, 2):
            return []
        addr_len = 4 if addr_type == 1 else 16
        hdr_end = 8 + addr_len + 16
        if len(data) < hdr_end:
            return []
        _, _, _, num_samples = struct.unpack("!IIII", data[8 + addr_len : hdr_end])
        dev_id = self._ensure_exporter(exporter_ip, "sFlow v5")
        offset = hdr_end
        rows = []
        now = int(time.time())

        for _ in range(min(num_samples, 32)):
            if offset + 8 > len(data):
                break
            sample_fmt, sample_len = struct.unpack("!II", data[offset : offset + 8])
            offset += 8
            sample_end = offset + sample_len
            if sample_end > len(data):
                break
            if sample_fmt == 1 and offset + 32 <= sample_end:
                _seq, _src_id, sampling_rate, _pool, _drops, in_if, out_if, num_recs = struct.unpack("!IIIIIIII", data[offset : offset + 32])
                pos = offset + 32
                for _ in range(min(num_recs, 16)):
                    if pos + 8 > sample_end:
                        break
                    rec_fmt, rec_len = struct.unpack("!II", data[pos : pos + 8])
                    pos += 8
                    if rec_fmt == 1 and pos + 16 <= sample_end:
                        _hdr_proto, frame_len, _stripped, hdr_len = struct.unpack("!IIII", data[pos : pos + 16])
                        pkt = data[pos + 16 : pos + 16 + hdr_len]
                        dec = decode_raw_packet(pkt, linktype=1)
                        if dec:
                            mult = max(1, sampling_rate)
                            rows.append(self._build_flow_tuple(
                                now, dev_id, dec["src_ip"], dec["dst_ip"], dec["src_port"], dec["dst_port"],
                                dec["protocol"], frame_len * mult, mult, 0,
                                decode_tcp_flags(dec["tcp_flags_byte"]), dec["tos"], in_if, out_if, 0, "sFlow v5",
                                dpi=dec["dpi"],
                            ))
                    pos += rec_len
            offset = sample_end
        return rows
