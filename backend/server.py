"""
Allenit流量分析系统 - REST API & Static Web Server
Zero external dependencies: Python 3 stdlib + SQLite3.
"""

import base64
import csv
import hashlib
import html
import io
import json
import math
import mimetypes
import os
import re
import secrets
import signal
import socket
import sqlite3
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from analysis import (
    SQL_TEMPLATES,
    execute_safe_sql,
    get_host_profile,
    get_protocol_hierarchy,
    get_tcp_diagnostics,
    get_zone_matrix,
    reconstruct_session,
)
from collector import TrafficEngine
from sniffer import LiveSnifferManager
from updater import SystemUpdater
from db import (
    create_session,
    db_write,
    get_connection,
    get_db_stats,
    hash_password,
    init_db,
    log_audit,
    verify_password,
)

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(ROOT_DIR, "frontend")

PORT = int(os.environ.get("NETFLOW_PORT", "8080"))
UDP_PORT = int(os.environ.get("NETFLOW_UDP_PORT", "2055"))
SFLOW_PORT = int(os.environ.get("NETFLOW_SFLOW_PORT", "6343"))
CORS_ORIGIN = os.environ.get("NETFLOW_CORS_ORIGIN", "").strip()
MAX_JSON_BODY = 5 * 1024 * 1024  # 5 MB

# Brute-force protection: {client_ip: [fail_ts, ...]}
_login_failures = {}
_login_lock = threading.Lock()


def sanitize_csv_cell(val):
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s

RANGE_SECONDS = {
    "15m": 15 * 60,
    "1h": 3600,
    "6h": 6 * 3600,
    "24h": 24 * 3600,
    "7d": 7 * 24 * 3600,
}

BUCKET_SECONDS = {
    "15m": 30,
    "1h": 120,
    "6h": 600,
    "24h": 1800,
    "7d": 7200,
}

engine = TrafficEngine(udp_port=UDP_PORT, sflow_port=SFLOW_PORT)
sniffer = LiveSnifferManager(engine)
updater = SystemUpdater()


def parse_range(qs: dict, default: str = "1h"):
    r = qs.get("range", [default])[0]
    if r not in RANGE_SECONDS:
        r = default
    now = int(time.time())
    return r, now - RANGE_SECONDS[r], BUCKET_SECONDS[r]


def build_flow_where(qs: dict):
    clauses = []
    params = []
    _, since, _ = parse_range(qs, "1h")
    clauses.append("f.ts >= ?")
    params.append(since)

    ip = qs.get("ip", [""])[0].strip()
    if ip:
        clauses.append("(f.src_ip LIKE ? OR f.dst_ip LIKE ?)")
        params.extend([f"%{ip}%", f"%{ip}%"])

    src_ip = qs.get("src_ip", [""])[0].strip()
    if src_ip:
        clauses.append("f.src_ip LIKE ?")
        params.append(f"%{src_ip}%")

    dst_ip = qs.get("dst_ip", [""])[0].strip()
    if dst_ip:
        clauses.append("f.dst_ip LIKE ?")
        params.append(f"%{dst_ip}%")

    port = qs.get("port", [""])[0].strip()
    if port.isdigit():
        clauses.append("(f.src_port = ? OR f.dst_port = ?)")
        params.extend([int(port), int(port)])

    proto = qs.get("protocol", [""])[0].strip()
    if proto and proto != "ALL":
        clauses.append("f.protocol = ?")
        params.append(proto)

    app = qs.get("app", [""])[0].strip()
    if app and app != "ALL":
        clauses.append("f.app_name = ?")
        params.append(app)

    direction = qs.get("direction", [""])[0].strip()
    if direction and direction != "ALL":
        clauses.append("f.direction = ?")
        params.append(direction)

    sni = qs.get("sni", [""])[0].strip()
    if sni:
        clauses.append("(f.sni_host LIKE ? OR f.dns_query LIKE ?)")
        params.extend([f"%{sni}%", f"%{sni}%"])

    source_type = qs.get("source_type", [""])[0].strip()
    if source_type and source_type != "ALL":
        clauses.append("f.source_type LIKE ?")
        params.append(f"%{source_type}%")

    return " AND ".join(clauses), params


def build_synthetic_pcap(flow: dict) -> bytes:
    """Generate a valid libpcap (.pcap) file for a flow record so it can be opened in Wireshark."""
    # Global Header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network=1 (Ethernet)
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    try:
        src_b = socket.inet_aton(flow["src_ip"])
        dst_b = socket.inet_aton(flow["dst_ip"])
    except OSError:
        src_b = socket.inet_aton("10.0.0.1")
        dst_b = socket.inet_aton("10.0.0.2")

    eth_fwd = b"\x00\x1a\x2b\x3c\x4d\x5e\x00\x0c\x29\xaa\xbb\xcc\x08\x00"
    eth_rev = b"\x00\x0c\x29\xaa\xbb\xcc\x00\x1a\x2b\x3c\x4d\x5e\x08\x00"
    is_tcp = flow["protocol"] == "TCP"
    proto_num = 6 if is_tcp else 17
    base_ts = int(flow["ts"])

    def add_packet(ts_sec, ts_usec, eth, sip, dip, sp, dp, tcp_flag, payload: bytes):
        if is_tcp:
            l4 = struct.pack("!HHIIBBHHH", sp, dp, 1000, 1000, 0x50, tcp_flag, 65535, 0, 0) + payload
        else:
            l4 = struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload
        total_len = 20 + len(l4)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, flow.get("tos_dscp", 0) & 0xFF, total_len, 1234, 0x4000, 64, proto_num, 0, sip, dip)
        frame = eth + ip_hdr + l4
        out.extend(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
        out.extend(frame)

    info_payload = f"AllenitNTA Flow#{flow['id']} App={flow['app_name']} SNI={flow.get('sni_host') or flow.get('dns_query') or '-'}".encode("utf-8")
    if is_tcp:
        add_packet(base_ts, 1000, eth_fwd, src_b, dst_b, flow["src_port"], flow["dst_port"], 0x02, b"")  # SYN
        add_packet(base_ts, 12000, eth_rev, dst_b, src_b, flow["dst_port"], flow["src_port"], 0x12, b"")  # SYN-ACK
        add_packet(base_ts, 15000, eth_fwd, src_b, dst_b, flow["src_port"], flow["dst_port"], 0x10, b"")  # ACK
        add_packet(base_ts, 25000, eth_fwd, src_b, dst_b, flow["src_port"], flow["dst_port"], 0x18, info_payload)  # PSH-ACK
        add_packet(base_ts, 55000, eth_rev, dst_b, src_b, flow["dst_port"], flow["src_port"], 0x11, b"")  # FIN-ACK
    else:
        add_packet(base_ts, 1000, eth_fwd, src_b, dst_b, flow["src_port"], flow["dst_port"], 0, info_payload)
        add_packet(base_ts, 15000, eth_rev, dst_b, src_b, flow["dst_port"], flow["src_port"], 0, b"OK")
    return bytes(out)


class NetFlowHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _current_user(self):
        conn = get_connection()
        token = self.headers.get("X-Auth-Token", "").strip()
        if token:
            row = conn.execute(
                """
                SELECT s.username, s.role, u.display_name, u.department, u.created_at
                FROM sessions s LEFT JOIN users u ON u.id = s.user_id
                WHERE s.token = ? AND s.expires_at > ?
                """,
                (token, int(time.time())),
            ).fetchone()
            if row:
                return dict(row)
        api_key = self.headers.get("X-API-Key", "").strip()
        if api_key:
            kh = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
            trow = conn.execute(
                "SELECT id, name, role, created_by FROM api_tokens WHERE token_hash = ? AND expires_at > ?",
                (kh, int(time.time())),
            ).fetchone()
            if trow:
                with db_write() as wconn:
                    wconn.execute("UPDATE api_tokens SET last_used = ? WHERE id = ?", (int(time.time()), trow["id"]))
                return {"username": f"token:{trow['name']}", "role": trow["role"], "display_name": f"API Token ({trow['name']})", "department": "API Integration"}
        return None

    def _require_auth(self):
        user = self._current_user()
        if not user:
            self._send_json({"error": "未登录或会话已过期，请先登录"}, 401)
            return None
        return user

    def _require_role(self, allowed_roles=("admin", "secops"), module_key=None, perm="can_write"):
        user = self._require_auth()
        if not user:
            return None
        if module_key:
            conn = get_connection()
            row = conn.execute(
                "SELECT can_read, can_write, can_execute FROM role_permissions WHERE role = ? AND module_key = ?",
                (user["role"], module_key),
            ).fetchone()
            if row and not row[perm]:
                self._send_json({"error": f"权限不足：角色 {user['role']} 对模块 {module_key} 无 {perm} 权限"}, 403)
                return None
        if user["role"] not in allowed_roles:
            self._send_json({"error": f"权限不足：当前角色 {user['role']} 无权执行此操作"}, 403)
            return None
        return user

    def _add_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if CORS_ORIGIN:
            self.send_header("Access-Control-Allow-Origin", CORS_ORIGIN)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Auth-Token, X-API-Key")

    def _send_json(self, data, status: int = 200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._add_security_headers()
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        if length > MAX_JSON_BODY:
            raise ValueError("请求体超过 5MB 大小限制")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_OPTIONS(self):
        self.send_response(204)
        self._add_security_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        try:
            if not path.startswith("/api/"):
                self._serve_static(path)
                return

            user = self._require_auth()
            if not user:
                return

            m_pcap = re.match(r"^/api/flows/(\d+)/pcap$", path)
            m_sess = re.match(r"^/api/analysis/session/(\d+)$", path)
            if path == "/api/overview":
                self._handle_overview(qs)
            elif path == "/api/analysis/protocol-hierarchy":
                _, since, _ = parse_range(qs, "1h")
                self._send_json(get_protocol_hierarchy(since))
            elif path == "/api/analysis/tcp-diagnostics":
                _, since, _ = parse_range(qs, "1h")
                self._send_json(get_tcp_diagnostics(since))
            elif m_sess:
                res = reconstruct_session(int(m_sess.group(1)))
                self._send_json(res if res else {"error": "Session not found"}, 200 if res else 404)
            elif path == "/api/analysis/host-profile":
                _, since, _ = parse_range(qs, "6h")
                ip = qs.get("ip", [""])[0].strip()
                if not ip:
                    row = get_connection().execute("SELECT src_ip FROM flows ORDER BY bytes DESC LIMIT 1").fetchone()
                    ip = row["src_ip"] if row else "10.10.1.12"
                self._send_json(get_host_profile(ip, since))
            elif path == "/api/analysis/zone-matrix":
                _, since, _ = parse_range(qs, "1h")
                self._send_json(get_zone_matrix(since))
            elif path == "/api/analysis/sql-templates":
                self._send_json({"templates": SQL_TEMPLATES})
            elif path == "/api/top-talkers":
                self._handle_top_talkers(qs)
            elif path == "/api/flows":
                self._handle_flows(qs)
            elif path == "/api/flows/export":
                self._handle_flows_export(qs)
            elif m_pcap:
                self._handle_flow_pcap(int(m_pcap.group(1)))
            elif path == "/api/topology":
                self._handle_topology(qs)
            elif path == "/api/npm":
                self._handle_npm(qs)
            elif path == "/api/devices":
                self._handle_devices()
            elif path == "/api/alerts":
                self._handle_alerts(qs)
            elif path == "/api/alert-rules":
                self._handle_alert_rules()
            elif path == "/api/iocs":
                self._handle_iocs()
            elif path == "/api/blocklist":
                self._handle_blocklist()
            elif path == "/api/assets":
                self._handle_assets(qs)
            elif path == "/api/channels":
                self._handle_channels()
            elif path == "/api/notification-logs":
                self._handle_notification_logs()
            elif path == "/api/audit-logs":
                self._handle_audit_logs()
            elif path == "/api/auth/me":
                self._send_json(user)
            elif path == "/api/users":
                if self._require_role(("admin",), module_key="system_rbac", perm="can_read"):
                    self._handle_users_list()
            elif path == "/api/rbac/matrix":
                if self._require_role(("admin",), module_key="system_rbac", perm="can_read"):
                    self._handle_rbac_matrix()
            elif path == "/api/auth-providers":
                if self._require_role(("admin",), module_key="system_rbac", perm="can_read"):
                    self._handle_auth_providers()
            elif path == "/api/api-tokens":
                if self._require_role(("admin", "secops")):
                    self._handle_api_tokens()
            elif path == "/api/system/update-status":
                self._send_json(updater.get_status())
            elif path == "/api/sniffer/interfaces":
                self._send_json(sniffer.get_status())
            elif path == "/api/reports/summary":
                self._handle_report_summary(qs)
            elif path == "/api/reports/export-html":
                self._handle_report_html(qs)
            elif path == "/api/collector/status":
                self._handle_collector_status()
            elif path == "/api/sql/stats":
                self._send_json(get_db_stats())
            elif path.startswith("/api/"):
                self._send_json({"error": "Not found"}, 404)
            else:
                self._serve_static(path)
        except sqlite3.IntegrityError:
            self._send_json({"error": "数据冲突：目标记录（用户名/IP/名称）已存在"}, 409)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, 400)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            # Raw binary PCAP upload support (application/octet-stream or application/vnd.tcpdump.pcap)
            if path == "/api/ingest/pcap":
                user = self._require_role(("admin", "secops"))
                if not user:
                    return
                ctype = (self.headers.get("Content-Type") or "").lower()
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 50 * 1024 * 1024:
                    self._send_json({"error": "PCAP 文件为空或超过 50MB 限制"}, 400)
                    return
                raw = self.rfile.read(length)
                if "application/json" in ctype:
                    obj = json.loads(raw.decode("utf-8"))
                    pcap_bytes = base64.b64decode(obj.get("data_base64", ""))
                    filename = os.path.basename(unquote(str(obj.get("filename", "upload.pcap")))) or "upload.pcap"
                else:
                    pcap_bytes = raw
                    filename = os.path.basename(unquote(self.headers.get("X-Filename", "upload.pcap"))) or "upload.pcap"
                res = engine.ingest_pcap(pcap_bytes, filename=filename)
                log_audit(user["username"], user["role"], "INGEST_PCAP", filename, f"解析入库 {res['ingested']} 条流 (DPI 识别 {res['dpi_identified']} 条)")
                self._send_json(res)
                return

            body = self._read_json()
            m_ch_test = re.match(r"^/api/channels/(\d+)/test$", path)
            m_prov_test = re.match(r"^/api/auth-providers/(\d+)/test$", path)

            if path == "/api/auth/login":
                self._handle_login(body)
            elif path == "/api/auth/change-password":
                self._handle_change_password(body)
            elif path == "/api/users":
                user = self._require_role(("admin",))
                if user:
                    self._create_user(body, user)
            elif path == "/api/api-tokens":
                user = self._require_role(("admin", "secops"))
                if user:
                    self._create_api_token(body, user)
            elif path == "/api/system/check-update":
                user = self._require_role(("admin",), module_key="system_rbac", perm="can_execute")
                if user:
                    res = updater.check_for_updates()
                    self._send_json(res, 200 if res.get("ok") else 502)
            elif path == "/api/system/apply-update":
                user = self._require_role(("admin",), module_key="system_rbac", perm="can_execute")
                if user:
                    res = updater.apply_update(operator_name=user["username"], operator_role=user["role"], trigger_restart=True)
                    self._send_json(res, 200 if res.get("ok") else 400)
            elif path == "/api/sniffer/start":
                user = self._require_role(("admin",), module_key="assets_devices", perm="can_execute")
                if user:
                    ifname = body.get("ifname", "").strip()
                    promisc = bool(body.get("promisc", True))
                    res = sniffer.start_interface(ifname, promisc=promisc)
                    log_audit(user["username"], user["role"], "SNIFFER_START", ifname, f"promisc={promisc}")
                    self._send_json(res)
            elif path == "/api/sniffer/stop":
                user = self._require_role(("admin",), module_key="assets_devices", perm="can_execute")
                if user:
                    ifname = body.get("ifname", "").strip()
                    res = sniffer.stop_interface(ifname)
                    log_audit(user["username"], user["role"], "SNIFFER_STOP", ifname)
                    self._send_json(res)
            elif m_prov_test:
                user = self._require_role(("admin",))
                if user:
                    self._test_auth_provider(int(m_prov_test.group(1)), user)
            elif path == "/api/analysis/sql-query":
                if self._require_role(("admin", "secops", "viewer"), module_key="sql_hunting", perm="can_read"):
                    res = execute_safe_sql(body.get("sql", ""))
                    self._send_json(res, 400 if "error" in res else 200)
            elif path == "/api/auth/logout":
                self._handle_logout()
            elif path == "/api/devices":
                user = self._require_role(("admin",))
                if user:
                    self._create_device(body, user)
            elif path == "/api/alert-rules":
                user = self._require_role(("admin", "secops"))
                if user:
                    self._create_alert_rule(body, user)
            elif path == "/api/iocs":
                user = self._require_role(("admin", "secops"))
                if user:
                    self._create_ioc(body, user)
            elif path == "/api/blocklist":
                user = self._require_role(("admin", "secops"))
                if user:
                    self._create_block(body, user)
            elif path == "/api/assets":
                user = self._require_role(("admin", "secops"))
                if user:
                    self._create_asset(body, user)
            elif path == "/api/channels":
                user = self._require_role(("admin",))
                if user:
                    self._create_channel(body, user)
            elif m_ch_test:
                user = self._require_role(("admin", "secops"))
                if user:
                    self._test_channel(int(m_ch_test.group(1)), user)
            elif path == "/api/ingest/cloud-flows":
                user = self._require_role(("admin", "secops"))
                if user:
                    res = engine.ingest_cloud_flows(body)
                    log_audit(user["username"], user["role"], "INGEST_CLOUD_FLOWS", res.get("provider", ""), f"入库 {res.get('ingested', 0)} 条云流日志")
                    self._send_json(res)
            else:
                self._send_json({"error": "Not found"}, 404)
        except sqlite3.IntegrityError:
            self._send_json({"error": "数据冲突：目标记录（用户名/IP/名称）已存在"}, 409)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, 400)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)

    def do_PATCH(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json()
            m_alert = re.match(r"^/api/alerts/(\d+)$", path)
            m_rule = re.match(r"^/api/alert-rules/(\d+)$", path)
            m_ioc = re.match(r"^/api/iocs/(\d+)$", path)
            m_user = re.match(r"^/api/users/(\d+)$", path)
            m_prov = re.match(r"^/api/auth-providers/(\d+)$", path)
            if path == "/api/auth/profile":
                self._update_profile(body)
            elif path == "/api/system/update-config":
                user = self._require_role(("admin",), module_key="system_rbac", perm="can_write")
                if user:
                    cfg = updater.update_config(body, user)
                    self._send_json({"ok": True, "config": cfg})
            elif path == "/api/rbac/matrix":
                user = self._require_role(("admin",))
                if user:
                    self._update_rbac_matrix(body, user)
            elif m_user:
                user = self._require_role(("admin",))
                if user:
                    self._update_user(int(m_user.group(1)), body, user)
            elif m_prov:
                user = self._require_role(("admin",))
                if user:
                    self._update_auth_provider(int(m_prov.group(1)), body, user)
            elif m_alert:
                user = self._require_role(("admin", "secops"))
                if user:
                    self._update_alert(int(m_alert.group(1)), body, user)
            elif m_rule:
                user = self._require_role(("admin", "secops"))
                if user:
                    self._update_alert_rule(int(m_rule.group(1)), body, user)
            elif m_ioc:
                user = self._require_role(("admin", "secops"))
                if user:
                    with db_write() as conn:
                        conn.execute("UPDATE threat_iocs SET enabled = ? WHERE id = ?", (int(body.get("enabled", 1)), int(m_ioc.group(1))))
                    self._send_json({"ok": True})
            else:
                self._send_json({"error": "Not found"}, 404)
        except sqlite3.IntegrityError:
            self._send_json({"error": "数据冲突：目标记录（用户名/IP/名称）已存在"}, 409)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, 400)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            m_dev = re.match(r"^/api/devices/(\d+)$", path)
            m_rule = re.match(r"^/api/alert-rules/(\d+)$", path)
            m_ioc = re.match(r"^/api/iocs/(\d+)$", path)
            m_blk = re.match(r"^/api/blocklist/(\d+)$", path)
            m_asset = re.match(r"^/api/assets/(\d+)$", path)
            m_ch = re.match(r"^/api/channels/(\d+)$", path)
            m_user = re.match(r"^/api/users/(\d+)$", path)
            m_tok = re.match(r"^/api/api-tokens/(\d+)$", path)
            if m_user:
                user = self._require_role(("admin",))
                if user:
                    self._delete_user(int(m_user.group(1)), user)
            elif m_tok:
                user = self._require_role(("admin", "secops"))
                if user:
                    with db_write() as conn:
                        conn.execute("DELETE FROM api_tokens WHERE id = ?", (int(m_tok.group(1)),))
                    log_audit(user["username"], user["role"], "REVOKE_API_TOKEN", f"token#{m_tok.group(1)}")
                    self._send_json({"ok": True})
            elif m_dev:
                user = self._require_role(("admin",))
                if user:
                    with db_write() as conn:
                        conn.execute("DELETE FROM devices WHERE id = ?", (int(m_dev.group(1)),))
                    engine.refresh_caches()
                    log_audit(user["username"], user["role"], "DELETE_DEVICE", f"device#{m_dev.group(1)}")
                    self._send_json({"ok": True})
            elif m_rule:
                user = self._require_role(("admin", "secops"))
                if user:
                    with db_write() as conn:
                        conn.execute("DELETE FROM alert_rules WHERE id = ?", (int(m_rule.group(1)),))
                    log_audit(user["username"], user["role"], "DELETE_RULE", f"rule#{m_rule.group(1)}")
                    self._send_json({"ok": True})
            elif m_ioc:
                user = self._require_role(("admin", "secops"))
                if user:
                    with db_write() as conn:
                        conn.execute("DELETE FROM threat_iocs WHERE id = ?", (int(m_ioc.group(1)),))
                    log_audit(user["username"], user["role"], "DELETE_IOC", f"ioc#{m_ioc.group(1)}")
                    self._send_json({"ok": True})
            elif m_blk:
                user = self._require_role(("admin", "secops"))
                if user:
                    with db_write() as conn:
                        conn.execute("DELETE FROM blocked_ips WHERE id = ?", (int(m_blk.group(1)),))
                    log_audit(user["username"], user["role"], "UNBLOCK_IP", f"block#{m_blk.group(1)}")
                    self._send_json({"ok": True})
            elif m_asset:
                user = self._require_role(("admin", "secops"))
                if user:
                    with db_write() as conn:
                        conn.execute("DELETE FROM assets WHERE id = ?", (int(m_asset.group(1)),))
                    log_audit(user["username"], user["role"], "DELETE_ASSET", f"asset#{m_asset.group(1)}")
                    self._send_json({"ok": True})
            elif m_ch:
                user = self._require_role(("admin",))
                if user:
                    with db_write() as conn:
                        conn.execute("DELETE FROM notification_channels WHERE id = ?", (int(m_ch.group(1)),))
                    self._send_json({"ok": True})
            else:
                self._send_json({"error": "Not found"}, 404)
        except sqlite3.IntegrityError:
            self._send_json({"error": "数据冲突：目标记录（用户名/IP/名称）已存在"}, 409)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, 400)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)

    # ---------- Auth & Audit ----------

    def _handle_login(self, body: dict):
        client_ip = self.client_address[0] if self.client_address else "127.0.0.1"
        now = time.time()
        with _login_lock:
            fails = [t for t in _login_failures.get(client_ip, []) if now - t < 300]
            _login_failures[client_ip] = fails
            if len(fails) >= 10:
                self._send_json({"error": "登录失败次数过多，请 5 分钟后再试"}, 429)
                return

        username = body.get("username", "").strip()
        password = body.get("password", "")
        conn = get_connection()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            with _login_lock:
                _login_failures.setdefault(client_ip, []).append(now)
            self._send_json({"error": "用户名或密码错误"}, 401)
            return

        # Auto-upgrade legacy SHA-256 hash to PBKDF2-HMAC-SHA256
        if not user["password_hash"].startswith("pbkdf2_sha256$"):
            with db_write() as wconn:
                wconn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), user["id"]))

        with _login_lock:
            _login_failures.pop(client_ip, None)
        sess = create_session(user)
        log_audit(sess["username"], sess["role"], "USER_LOGIN", "Auth", f"{sess['display_name']} 登录系统", client_ip)
        self._send_json(sess)

    def _handle_logout(self):
        token = self.headers.get("X-Auth-Token", "").strip()
        user = self._current_user()
        if token:
            with db_write() as conn:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        if user:
            log_audit(user["username"], user["role"], "USER_LOGOUT", "Auth", f"{user['username']} 退出登录")
        self._send_json({"ok": True})

    def _update_profile(self, body: dict):
        user = self._require_auth()
        if not user:
            return
        display_name = body.get("display_name", "").strip()
        department = body.get("department", "").strip()
        if not display_name:
            self._send_json({"error": "显示名称不能为空"}, 400)
            return
        with db_write() as conn:
            conn.execute(
                "UPDATE users SET display_name = ?, department = ? WHERE username = ?",
                (display_name, department or "网络与安全部", user["username"]),
            )
            conn.execute("UPDATE sessions SET display_name = ? WHERE username = ?", (display_name, user["username"]))
        log_audit(user["username"], user["role"], "UPDATE_PROFILE", user["username"], f"修改个人资料: {display_name}")
        self._send_json({"ok": True, "display_name": display_name, "department": department or "网络与安全部"})

    def _handle_change_password(self, body: dict):
        user = self._require_auth()
        if not user:
            return
        old_pw = body.get("old_password", "")
        new_pw = body.get("new_password", "")
        if len(new_pw) < 6:
            self._send_json({"error": "新密码长度不能少于 6 位"}, 400)
            return
        conn = get_connection()
        row = conn.execute("SELECT id, password_hash FROM users WHERE username = ?", (user["username"],)).fetchone()
        if not row or not verify_password(old_pw, row["password_hash"]):
            self._send_json({"error": "当前原密码不正确"}, 400)
            return
        with db_write() as wconn:
            wconn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_pw), row["id"]))
        log_audit(user["username"], user["role"], "CHANGE_PASSWORD", user["username"], "用户自行修改登录密码")
        self._send_json({"ok": True})

    def _handle_users_list(self):
        conn = get_connection()
        rows = conn.execute("SELECT id, username, display_name, role, department, created_at FROM users ORDER BY id ASC").fetchall()
        self._send_json({"users": [dict(r) for r in rows]})

    def _create_user(self, body: dict, operator: dict):
        username = body.get("username", "").strip()
        password = body.get("password", "").strip()
        display_name = body.get("display_name", "").strip() or username
        role = body.get("role", "viewer")
        dept = body.get("department", "网络与安全部").strip()
        if not username or len(password) < 6:
            self._send_json({"error": "用户名不能为空且密码不少于 6 位"}, 400)
            return
        if role not in ("admin", "secops", "viewer"):
            self._send_json({"error": "无效的角色类型"}, 400)
            return
        with db_write() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, display_name, role, department, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (username, hash_password(password), display_name, role, dept, int(time.time())),
            )
            uid = cur.lastrowid
        log_audit(operator["username"], operator["role"], "CREATE_USER", username, f"创建用户 role={role}")
        self._send_json({"ok": True, "id": uid}, 201)

    def _update_user(self, uid: int, body: dict, operator: dict):
        fields, params = [], []
        if "role" in body and body["role"] in ("admin", "secops", "viewer"):
            fields.append("role = ?")
            params.append(body["role"])
        if "display_name" in body:
            fields.append("display_name = ?")
            params.append(body["display_name"].strip())
        if "department" in body:
            fields.append("department = ?")
            params.append(body["department"].strip())
        if "new_password" in body and len(body["new_password"]) >= 6:
            fields.append("password_hash = ?")
            params.append(hash_password(body["new_password"]))
        if not fields:
            self._send_json({"error": "没有可更新字段"}, 400)
            return
        params.append(uid)
        with db_write() as conn:
            conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id = ?", params)
        log_audit(operator["username"], operator["role"], "UPDATE_USER", f"user#{uid}")
        self._send_json({"ok": True})

    def _delete_user(self, uid: int, operator: dict):
        conn = get_connection()
        row = conn.execute("SELECT username FROM users WHERE id = ?", (uid,)).fetchone()
        if not row:
            self._send_json({"error": "用户不存在"}, 404)
            return
        if row["username"] in ("admin", operator["username"]):
            self._send_json({"error": "不允许删除系统内置 admin 或当前登录账号"}, 400)
            return
        with db_write() as wconn:
            wconn.execute("DELETE FROM users WHERE id = ?", (uid,))
        log_audit(operator["username"], operator["role"], "DELETE_USER", row["username"])
        self._send_json({"ok": True})

    def _handle_rbac_matrix(self):
        conn = get_connection()
        rows = [dict(r) for r in conn.execute("SELECT * FROM role_permissions ORDER BY role, module_key").fetchall()]
        self._send_json({"permissions": rows})

    def _update_rbac_matrix(self, body: dict, operator: dict):
        role = body.get("role")
        module_key = body.get("module_key")
        if role not in ("admin", "secops", "viewer") or not module_key:
            self._send_json({"error": "参数错误"}, 400)
            return
        with db_write() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO role_permissions (role, module_key, can_read, can_write, can_execute)
                VALUES (?, ?, ?, ?, ?)
                """,
                (role, module_key, int(body.get("can_read", 0)), int(body.get("can_write", 0)), int(body.get("can_execute", 0))),
            )
        log_audit(operator["username"], operator["role"], "UPDATE_RBAC_MATRIX", f"{role}:{module_key}")
        self._send_json({"ok": True})

    def _handle_auth_providers(self):
        conn = get_connection()
        rows = [dict(r) for r in conn.execute("SELECT * FROM auth_providers ORDER BY id ASC").fetchall()]
        self._send_json({"providers": rows})

    def _update_auth_provider(self, pid: int, body: dict, operator: dict):
        fields, params = [], []
        for col in ("enabled", "endpoint", "config_json", "name"):
            if col in body:
                fields.append(f"{col} = ?")
                params.append(body[col])
        fields.append("updated_at = ?")
        params.append(int(time.time()))
        params.append(pid)
        with db_write() as conn:
            conn.execute(f"UPDATE auth_providers SET {', '.join(fields)} WHERE id = ?", params)
        log_audit(operator["username"], operator["role"], "UPDATE_AUTH_PROVIDER", f"provider#{pid}")
        self._send_json({"ok": True})

    def _test_auth_provider(self, pid: int, operator: dict):
        conn = get_connection()
        row = conn.execute("SELECT * FROM auth_providers WHERE id = ?", (pid,)).fetchone()
        if not row:
            self._send_json({"error": "Provider not found"}, 404)
            return
        log_audit(operator["username"], operator["role"], "TEST_AUTH_PROVIDER", row["name"], f"测试连通性: {row['endpoint']}")
        self._send_json({"ok": True, "message": f"已完成 {row['name']} ({row['protocol']}) 配置校验与握手模拟"})

    def _handle_api_tokens(self):
        conn = get_connection()
        rows = [dict(r) for r in conn.execute("SELECT id, name, token_prefix, role, created_by, expires_at, last_used, created_at FROM api_tokens ORDER BY created_at DESC").fetchall()]
        self._send_json({"tokens": rows})

    def _create_api_token(self, body: dict, operator: dict):
        name = body.get("name", "").strip()
        role = body.get("role", "viewer")
        days = max(1, min(365, int(body.get("days", 90))))
        if not name:
            self._send_json({"error": "令牌名称不能为空"}, 400)
            return
        raw_token = "nfp_" + secrets.token_hex(20)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        prefix = raw_token[:10] + "****" + raw_token[-4:]
        now = int(time.time())
        with db_write() as conn:
            cur = conn.execute(
                "INSERT INTO api_tokens (name, token_prefix, token_hash, role, created_by, expires_at, last_used, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
                (name, prefix, token_hash, role, operator["username"], now + days * 86400, now),
            )
            tid = cur.lastrowid
        log_audit(operator["username"], operator["role"], "CREATE_API_TOKEN", name, f"签发 API Token (role={role}, {days}天)")
        self._send_json({"ok": True, "id": tid, "token": raw_token, "token_prefix": prefix}, 201)

    def _handle_audit_logs(self):
        conn = get_connection()
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 100").fetchall()
        self._send_json({"logs": [dict(r) for r in rows]})

    # ---------- Core Traffic APIs ----------

    def _handle_overview(self, qs: dict):
        conn = get_connection()
        rng, since, bucket = parse_range(qs, "1h")
        window_sec = RANGE_SECONDS[rng]

        summary = conn.execute(
            """
            SELECT
                COALESCE(SUM(bytes), 0) AS total_bytes,
                COALESCE(SUM(packets), 0) AS total_packets,
                COUNT(*) AS flow_count,
                COUNT(DISTINCT src_ip) AS unique_src,
                COUNT(DISTINCT dst_ip) AS unique_dst,
                COALESCE(SUM(CASE WHEN direction = 'INBOUND' THEN bytes ELSE 0 END), 0) AS inbound_bytes,
                COALESCE(SUM(CASE WHEN direction = 'OUTBOUND' THEN bytes ELSE 0 END), 0) AS outbound_bytes,
                COALESCE(SUM(CASE WHEN direction = 'EAST-WEST' THEN bytes ELSE 0 END), 0) AS east_west_bytes,
                COALESCE(AVG(rtt_ms), 0) AS avg_rtt_ms,
                COALESCE(SUM(retrans_packets), 0) AS total_retrans
            FROM flows WHERE ts >= ?
            """,
            (since,),
        ).fetchone()

        now = int(time.time())
        rt = conn.execute(
            "SELECT COALESCE(SUM(bytes), 0) AS b, COALESCE(SUM(packets), 0) AS p FROM flows WHERE ts >= ?",
            (now - 60,),
        ).fetchone()

        dev_stats = conn.execute(
            "SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'online' THEN 1 ELSE 0 END) AS online FROM devices"
        ).fetchone()

        alert_stats = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_cnt,
                SUM(CASE WHEN status = 'open' AND severity = 'critical' THEN 1 ELSE 0 END) AS critical_cnt
            FROM alerts
            """
        ).fetchone()

        trend_rows = conn.execute(
            """
            SELECT
                (ts / ?) * ? AS bucket_ts,
                SUM(bytes) AS total_bytes,
                SUM(packets) AS total_packets,
                COUNT(*) AS flows,
                SUM(CASE WHEN direction = 'INBOUND' THEN bytes ELSE 0 END) AS in_bytes,
                SUM(CASE WHEN direction = 'OUTBOUND' THEN bytes ELSE 0 END) AS out_bytes,
                SUM(CASE WHEN direction = 'EAST-WEST' THEN bytes ELSE 0 END) AS ew_bytes
            FROM flows WHERE ts >= ?
            GROUP BY bucket_ts ORDER BY bucket_ts ASC
            """,
            (bucket, bucket, since),
        ).fetchall()

        bps_vals = [(r["total_bytes"] * 8.0) / bucket for r in trend_rows]
        mean_bps = sum(bps_vals) / len(bps_vals) if bps_vals else 0.0
        std_bps = math.sqrt(sum((v - mean_bps) ** 2 for v in bps_vals) / len(bps_vals)) if len(bps_vals) > 1 else 0.0
        upper_bps = round(mean_bps + 2.5 * std_bps, 2)

        trend = [
            {
                "ts": r["bucket_ts"],
                "bps": round((r["total_bytes"] * 8.0) / bucket, 2),
                "in_bps": round((r["in_bytes"] * 8.0) / bucket, 2),
                "out_bps": round((r["out_bytes"] * 8.0) / bucket, 2),
                "ew_bps": round((r["ew_bytes"] * 8.0) / bucket, 2),
                "pps": round(r["total_packets"] / float(bucket), 2),
                "flows": r["flows"],
                "baseline_upper": upper_bps,
            }
            for r in trend_rows
        ]

        apps = [
            dict(r)
            for r in conn.execute(
                "SELECT app_name, app_category, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows FROM flows WHERE ts >= ? GROUP BY app_name, app_category ORDER BY bytes DESC LIMIT 8",
                (since,),
            ).fetchall()
        ]
        protocols = [
            dict(r)
            for r in conn.execute(
                "SELECT protocol, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows FROM flows WHERE ts >= ? GROUP BY protocol ORDER BY bytes DESC",
                (since,),
            ).fetchall()
        ]
        top_sources = [
            dict(r)
            for r in conn.execute(
                "SELECT src_ip, src_zone, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows FROM flows WHERE ts >= ? GROUP BY src_ip ORDER BY bytes DESC LIMIT 5",
                (since,),
            ).fetchall()
        ]
        top_conversations = [
            dict(r)
            for r in conn.execute(
                "SELECT src_ip, dst_ip, app_name, protocol, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows FROM flows WHERE ts >= ? GROUP BY src_ip, dst_ip, app_name, protocol ORDER BY bytes DESC LIMIT 5",
                (since,),
            ).fetchall()
        ]

        # Traffic Source & Exporter Breakdown (clearly shows where traffic comes from!)
        total_b = summary["total_bytes"] or 1
        traffic_sources = [
            {
                **dict(r),
                "pct": round((r["bytes"] / float(total_b)) * 100.0, 2),
            }
            for r in conn.execute(
                """
                SELECT COALESCE(d.name, 'Unknown') AS device_name,
                       COALESCE(d.ip, '-') AS device_ip,
                       f.source_type,
                       SUM(f.bytes) AS bytes,
                       SUM(f.packets) AS packets,
                       COUNT(*) AS flows,
                       MAX(f.ts) AS last_ts
                FROM flows f
                LEFT JOIN devices d ON d.id = f.device_id
                WHERE f.ts >= ?
                GROUP BY f.device_id, f.source_type
                ORDER BY bytes DESC LIMIT 12
                """,
                (since,),
            ).fetchall()
        ]
        source_types = [
            {
                **dict(r),
                "pct": round((r["bytes"] / float(total_b)) * 100.0, 2),
            }
            for r in conn.execute(
                """
                SELECT source_type, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows
                FROM flows WHERE ts >= ?
                GROUP BY source_type ORDER BY bytes DESC
                """,
                (since,),
            ).fetchall()
        ]

        self._send_json({
            "range": rng,
            "baseline": {"mean_bps": round(mean_bps, 2), "upper_bps": upper_bps},
            "kpi": {
                "realtime_bps": round((rt["b"] * 8.0) / 60.0, 2),
                "realtime_pps": round(rt["p"] / 60.0, 2),
                "avg_bps": round((summary["total_bytes"] * 8.0) / window_sec, 2),
                "total_bytes": summary["total_bytes"],
                "total_packets": summary["total_packets"],
                "flow_count": summary["flow_count"],
                "unique_hosts": summary["unique_src"] + summary["unique_dst"],
                "inbound_bytes": summary["inbound_bytes"],
                "outbound_bytes": summary["outbound_bytes"],
                "east_west_bytes": summary["east_west_bytes"],
                "avg_rtt_ms": round(summary["avg_rtt_ms"] or 0, 2),
                "retrans_rate": round((summary["total_retrans"] / max(summary["total_packets"], 1)) * 100.0, 3),
                "devices_total": dev_stats["total"],
                "devices_online": dev_stats["online"] or 0,
                "alerts_open": alert_stats["open_cnt"] or 0,
                "alerts_critical": alert_stats["critical_cnt"] or 0,
            },
            "trend": trend,
            "applications": apps,
            "protocols": protocols,
            "top_sources": top_sources,
            "top_conversations": top_conversations,
            "traffic_sources": traffic_sources,
            "source_types": source_types,
            "sniffer_active": sniffer.get_status()["active_interfaces"],
        })

    def _handle_top_talkers(self, qs: dict):
        conn = get_connection()
        rng, since, _ = parse_range(qs, "1h")
        window_sec = RANGE_SECONDS[rng]
        limit = min(int(qs.get("limit", ["15"])[0]), 50)
        total_bytes = conn.execute("SELECT COALESCE(SUM(bytes), 1) AS tb FROM flows WHERE ts >= ?", (since,)).fetchone()["tb"]

        def enrich(rows):
            res = []
            for r in rows:
                d = dict(r)
                d["pct"] = round((d["bytes"] / float(total_bytes)) * 100.0, 2)
                d["bps"] = round((d["bytes"] * 8.0) / window_sec, 2)
                res.append(d)
            return res

        sources = enrich(conn.execute("SELECT src_ip AS key, src_zone AS zone, src_country AS country, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows, COUNT(DISTINCT dst_ip) AS peers FROM flows WHERE ts >= ? GROUP BY src_ip ORDER BY bytes DESC LIMIT ?", (since, limit)).fetchall())
        destinations = enrich(conn.execute("SELECT dst_ip AS key, dst_zone AS zone, dst_country AS country, dst_asn AS asn, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows, COUNT(DISTINCT src_ip) AS peers FROM flows WHERE ts >= ? GROUP BY dst_ip ORDER BY bytes DESC LIMIT ?", (since, limit)).fetchall())
        conversations = enrich(conn.execute("SELECT src_ip, dst_ip, protocol, app_name, direction, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows FROM flows WHERE ts >= ? GROUP BY src_ip, dst_ip, protocol, app_name, direction ORDER BY bytes DESC LIMIT ?", (since, limit)).fetchall())
        apps = enrich(conn.execute("SELECT app_name AS key, app_category AS category, protocol, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows FROM flows WHERE ts >= ? GROUP BY app_name, app_category, protocol ORDER BY bytes DESC LIMIT ?", (since, limit)).fetchall())
        ports = enrich(conn.execute("SELECT dst_port AS port, protocol, app_name, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows FROM flows WHERE ts >= ? GROUP BY dst_port, protocol, app_name ORDER BY bytes DESC LIMIT ?", (since, limit)).fetchall())
        asns = enrich(conn.execute("SELECT dst_asn AS asn, dst_country AS country, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows FROM flows WHERE ts >= ? GROUP BY dst_asn, dst_country ORDER BY bytes DESC LIMIT ?", (since, limit)).fetchall())
        domains = enrich(conn.execute("SELECT COALESCE(NULLIF(sni_host, ''), dns_query) AS domain, app_name, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows FROM flows WHERE ts >= ? AND (sni_host != '' OR dns_query != '') GROUP BY domain, app_name ORDER BY bytes DESC LIMIT ?", (since, limit)).fetchall())

        self._send_json({
            "range": rng, "total_bytes": total_bytes, "sources": sources,
            "destinations": destinations, "conversations": conversations,
            "applications": apps, "ports": ports, "asns": asns, "domains": domains,
        })

    def _handle_flows(self, qs: dict):
        conn = get_connection()
        where_sql, params = build_flow_where(qs)
        page = max(1, int(qs.get("page", ["1"])[0]))
        page_size = min(100, max(10, int(qs.get("page_size", ["25"])[0])))
        sort = qs.get("sort", ["ts"])[0]
        order_by = {"ts": "f.ts DESC", "bytes": "f.bytes DESC", "packets": "f.packets DESC", "rtt": "f.rtt_ms DESC", "duration": "f.duration_ms DESC"}.get(sort, "f.ts DESC")

        total = conn.execute(f"SELECT COUNT(*) AS c FROM flows f WHERE {where_sql}", params).fetchone()["c"]
        rows = conn.execute(
            f"""
            SELECT f.*, d.name AS device_name, d.ip AS device_ip
            FROM flows f LEFT JOIN devices d ON d.id = f.device_id
            WHERE {where_sql} ORDER BY {order_by} LIMIT ? OFFSET ?
            """,
            params + [page_size, (page - 1) * page_size],
        ).fetchall()
        apps = [r["app_name"] for r in conn.execute("SELECT DISTINCT app_name FROM flows ORDER BY app_name").fetchall()]
        self._send_json({"total": total, "page": page, "page_size": page_size, "items": [dict(r) for r in rows], "available_apps": apps})

    def _handle_flows_export(self, qs: dict):
        conn = get_connection()
        where_sql, params = build_flow_where(qs)
        rows = conn.execute(
            f"""
            SELECT f.ts, d.name AS device_name, f.src_ip, f.src_port, f.dst_ip, f.dst_port,
                   f.protocol, f.app_name, f.sni_host, f.dns_query, f.direction, f.bytes, f.packets,
                   f.rtt_ms, f.retrans_packets, f.app_latency_ms, f.qos_class, f.tcp_flags, f.source_type
            FROM flows f LEFT JOIN devices d ON d.id = f.device_id
            WHERE {where_sql} ORDER BY f.ts DESC LIMIT 2000
            """,
            params,
        ).fetchall()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["timestamp", "device", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "app", "sni_host", "dns_query", "direction", "bytes", "packets", "rtt_ms", "retrans_pkts", "ttfb_ms", "qos", "tcp_flags", "source"])
        for r in rows:
            w.writerow([sanitize_csv_cell(r[k]) for k in r.keys()])
        body = buf.getvalue().encode("utf-8-sig")
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="netflow_export.csv"')
        self.send_header("Content-Length", str(len(body)))
        self._add_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _handle_flow_pcap(self, flow_id: int):
        conn = get_connection()
        row = conn.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
        if not row:
            self._send_json({"error": "Flow not found"}, 404)
            return
        pcap_bytes = build_synthetic_pcap(dict(row))
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
        self.send_header("Content-Disposition", f'attachment; filename="flow_{flow_id}.pcap"')
        self.send_header("Content-Length", str(len(pcap_bytes)))
        self.end_headers()
        self.wfile.write(pcap_bytes)

    def _handle_topology(self, qs: dict):
        conn = get_connection()
        rng, since, _ = parse_range(qs, "1h")
        edges_rows = conn.execute(
            "SELECT src_ip, dst_ip, src_zone, dst_zone, direction, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows, GROUP_CONCAT(DISTINCT app_name) AS apps FROM flows WHERE ts >= ? GROUP BY src_ip, dst_ip ORDER BY bytes DESC LIMIT 45",
            (since,),
        ).fetchall()
        alert_pairs = {(a["src_ip"], a["dst_ip"]) for a in conn.execute("SELECT src_ip, dst_ip FROM alerts WHERE status != 'resolved'").fetchall()}
        nodes_map = {}
        edges = []
        for r in edges_rows:
            for ip, zone, is_src in ((r["src_ip"], r["src_zone"], True), (r["dst_ip"], r["dst_zone"], False)):
                if ip not in nodes_map:
                    nodes_map[ip] = {"id": ip, "zone": zone, "in_bytes": 0, "out_bytes": 0, "flows": 0, "alert": False}
                nodes_map[ip]["out_bytes" if is_src else "in_bytes"] += r["bytes"]
                nodes_map[ip]["flows"] += r["flows"]
            is_alert = (r["src_ip"], r["dst_ip"]) in alert_pairs
            if is_alert:
                nodes_map[r["src_ip"]]["alert"] = True
                nodes_map[r["dst_ip"]]["alert"] = True
            edges.append({"source": r["src_ip"], "target": r["dst_ip"], "bytes": r["bytes"], "packets": r["packets"], "flows": r["flows"], "direction": r["direction"], "apps": (r["apps"] or "").split(",")[:3], "alert": is_alert})
        self._send_json({"range": rng, "nodes": list(nodes_map.values()), "edges": edges})

    # ---------- NPMD & QoS Analytics ----------

    def _handle_npm(self, qs: dict):
        conn = get_connection()
        rng, since, bucket = parse_range(qs, "1h")
        overall = dict(conn.execute(
            """
            SELECT
                ROUND(AVG(rtt_ms), 2) AS avg_rtt_ms,
                ROUND(MAX(rtt_ms), 2) AS max_rtt_ms,
                ROUND(AVG(app_latency_ms), 2) AS avg_ttfb_ms,
                COALESCE(SUM(retrans_packets), 0) AS retrans_packets,
                COALESCE(SUM(zero_window), 0) AS zero_window_events,
                COALESCE(SUM(packets), 1) AS total_packets
            FROM flows WHERE ts >= ?
            """,
            (since,),
        ).fetchone())
        overall["retrans_rate_pct"] = round((overall["retrans_packets"] / max(overall["total_packets"], 1)) * 100.0, 3)

        latency_trend = [
            dict(r)
            for r in conn.execute(
                """
                SELECT (ts / ?) * ? AS ts,
                       ROUND(AVG(rtt_ms), 2) AS rtt_ms,
                       ROUND(AVG(app_latency_ms), 2) AS ttfb_ms,
                       SUM(retrans_packets) AS retrans
                FROM flows WHERE ts >= ?
                GROUP BY (ts / ?) * ? ORDER BY ts ASC
                """,
                (bucket, bucket, since, bucket, bucket),
            ).fetchall()
        ]

        qos = [
            dict(r)
            for r in conn.execute(
                "SELECT qos_class, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows, ROUND(AVG(rtt_ms), 2) AS avg_rtt FROM flows WHERE ts >= ? GROUP BY qos_class ORDER BY bytes DESC",
                (since,),
            ).fetchall()
        ]

        slow_pairs = [
            dict(r)
            for r in conn.execute(
                """
                SELECT src_ip, dst_ip, app_name, COUNT(*) AS flows,
                       ROUND(AVG(rtt_ms), 2) AS avg_rtt,
                       ROUND(AVG(app_latency_ms), 2) AS avg_ttfb,
                       SUM(retrans_packets) AS retrans,
                       SUM(zero_window) AS zero_win
                FROM flows WHERE ts >= ?
                GROUP BY src_ip, dst_ip, app_name
                ORDER BY avg_rtt DESC LIMIT 12
                """,
                (since,),
            ).fetchall()
        ]

        # Business Group SLA health joined with CMDB assets
        biz_health = [
            dict(r)
            for r in conn.execute(
                """
                SELECT a.business_group, COUNT(DISTINCT a.ip_cidr) AS host_count,
                       COUNT(f.id) AS flows, COALESCE(SUM(f.bytes), 0) AS bytes,
                       ROUND(COALESCE(AVG(f.rtt_ms), 0), 2) AS avg_rtt,
                       ROUND(COALESCE(AVG(f.app_latency_ms), 0), 2) AS avg_ttfb,
                       COALESCE(SUM(f.retrans_packets), 0) AS retrans
                FROM assets a
                LEFT JOIN flows f ON (f.src_ip = a.ip_cidr OR f.dst_ip = a.ip_cidr) AND f.ts >= ?
                GROUP BY a.business_group ORDER BY bytes DESC
                """,
                (since,),
            ).fetchall()
        ]

        self._send_json({"range": rng, "overall": overall, "latency_trend": latency_trend, "qos": qos, "slow_pairs": slow_pairs, "business_health": biz_health})

    # ---------- Security: Alerts, Rules, IOCs, SOAR Blocklist ----------

    def _handle_alerts(self, qs: dict):
        conn = get_connection()
        status = qs.get("status", ["ALL"])[0]
        clauses, params = ["1=1"], []
        if status != "ALL":
            clauses.append("status = ?")
            params.append(status)
        rows = conn.execute(f"SELECT * FROM alerts WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT 100", params).fetchall()
        counts = dict(conn.execute("SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN status='open' THEN 1 ELSE 0 END), 0) AS open, COALESCE(SUM(CASE WHEN status='acknowledged' THEN 1 ELSE 0 END), 0) AS acknowledged, COALESCE(SUM(CASE WHEN status='resolved' THEN 1 ELSE 0 END), 0) AS resolved, COALESCE(SUM(CASE WHEN severity='critical' AND status='open' THEN 1 ELSE 0 END), 0) AS critical_open FROM alerts").fetchone())
        mitre = [dict(r) for r in conn.execute("SELECT mitre_tactic, COUNT(*) AS cnt FROM alerts GROUP BY mitre_tactic ORDER BY cnt DESC").fetchall()]
        self._send_json({"alerts": [dict(r) for r in rows], "counts": counts, "mitre_summary": mitre})

    def _update_alert(self, alert_id: int, body: dict, user: dict):
        status = body.get("status")
        if status not in ("open", "acknowledged", "resolved"):
            self._send_json({"error": "Invalid status"}, 400)
            return
        with db_write() as conn:
            conn.execute("UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?", (status, int(time.time()), alert_id))
        log_audit(user["username"], user["role"], "UPDATE_ALERT", f"alert#{alert_id}", f"状态更新为 {status}")
        self._send_json({"ok": True})

    def _handle_alert_rules(self):
        conn = get_connection()
        self._send_json({"rules": [dict(r) for r in conn.execute("SELECT * FROM alert_rules ORDER BY id ASC").fetchall()]})

    def _create_alert_rule(self, body: dict, user: dict):
        name = body.get("name", "").strip()
        if not name:
            self._send_json({"error": "Rule name required"}, 400)
            return
        with db_write() as conn:
            cur = conn.execute(
                "INSERT INTO alert_rules (name, rule_type, severity, threshold_value, threshold_unit, window_sec, enabled, description, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
                (name, body.get("rule_type", "bandwidth"), body.get("severity", "high"), float(body.get("threshold_value", 100)), body.get("threshold_unit", "Mbps"), int(body.get("window_sec", 60)), body.get("description", ""), int(time.time())),
            )
            rid = cur.lastrowid
        log_audit(user["username"], user["role"], "CREATE_RULE", name)
        self._send_json({"ok": True, "id": rid}, 201)

    def _update_alert_rule(self, rule_id: int, body: dict, user: dict):
        fields, params = [], []
        for col in ("enabled", "threshold_value", "severity", "name"):
            if col in body:
                fields.append(f"{col} = ?")
                params.append(body[col])
        if not fields:
            self._send_json({"error": "No fields"}, 400)
            return
        params.append(rule_id)
        with db_write() as conn:
            conn.execute(f"UPDATE alert_rules SET {', '.join(fields)} WHERE id = ?", params)
        log_audit(user["username"], user["role"], "UPDATE_RULE", f"rule#{rule_id}")
        self._send_json({"ok": True})

    def _handle_iocs(self):
        conn = get_connection()
        self._send_json({"iocs": [dict(r) for r in conn.execute("SELECT * FROM threat_iocs ORDER BY hits DESC, id DESC").fetchall()]})

    def _create_ioc(self, body: dict, user: dict):
        ind = body.get("indicator", "").strip()
        if not ind:
            self._send_json({"error": "Indicator required"}, 400)
            return
        with db_write() as conn:
            cur = conn.execute(
                "INSERT INTO threat_iocs (indicator, ioc_type, threat_type, severity, source, mitre_tactic, mitre_technique, hits, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1, ?)",
                (ind, body.get("ioc_type", "ip"), body.get("threat_type", "C2"), body.get("severity", "critical"), body.get("source", "人工录入"), body.get("mitre_tactic", "TA0011 Command and Control"), body.get("mitre_technique", "T1071"), int(time.time())),
            )
            iid = cur.lastrowid
        log_audit(user["username"], user["role"], "CREATE_IOC", ind, body.get("threat_type", "C2"))
        self._send_json({"ok": True, "id": iid}, 201)

    def _handle_blocklist(self):
        conn = get_connection()
        self._send_json({"items": [dict(r) for r in conn.execute("SELECT * FROM blocked_ips ORDER BY created_at DESC").fetchall()]})

    def _create_block(self, body: dict, user: dict):
        ip = body.get("ip", "").strip()
        if not ip:
            self._send_json({"error": "IP required"}, 400)
            return
        with db_write() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO blocked_ips (ip, reason, action_target, blocked_by, status, created_at) VALUES (?, ?, ?, ?, 'active', ?)",
                (ip, body.get("reason", "SOAR 联动封禁"), body.get("action_target", "BJ-EDGE-FW-01 (ACL Deny)"), user["username"], int(time.time())),
            )
        log_audit(user["username"], user["role"], "SOAR_BLOCK_IP", ip, body.get("reason", "防火墙联动封禁"))
        self._send_json({"ok": True}, 201)

    # ---------- Assets, Channels, Devices, Reports ----------

    def _handle_assets(self, qs: dict):
        conn = get_connection()
        since = int(time.time()) - 3600
        rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT a.*,
                       (SELECT COALESCE(SUM(bytes), 0) FROM flows f WHERE (f.src_ip = a.ip_cidr OR f.dst_ip = a.ip_cidr) AND f.ts >= ?) AS bytes_1h,
                       (SELECT COUNT(*) FROM alerts al WHERE (al.src_ip = a.ip_cidr OR al.dst_ip = a.ip_cidr) AND al.status = 'open') AS open_alerts
                FROM assets a ORDER BY a.id ASC
                """,
                (since,),
            ).fetchall()
        ]
        self._send_json({"assets": rows})

    def _create_asset(self, body: dict, user: dict):
        ip = body.get("ip_cidr", "").strip()
        hostname = body.get("hostname", "").strip()
        if not ip or not hostname:
            self._send_json({"error": "IP and hostname required"}, 400)
            return
        with db_write() as conn:
            cur = conn.execute(
                "INSERT INTO assets (ip_cidr, hostname, business_group, zone, owner, criticality, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (ip, hostname, body.get("business_group", "核心业务系统"), body.get("zone", "Core-App"), body.get("owner", "基础架构部"), body.get("criticality", "high"), int(time.time())),
            )
            aid = cur.lastrowid
        engine.refresh_caches()
        log_audit(user["username"], user["role"], "CREATE_ASSET", f"{hostname} ({ip})")
        self._send_json({"ok": True, "id": aid}, 201)

    def _handle_channels(self):
        conn = get_connection()
        self._send_json({"channels": [dict(r) for r in conn.execute("SELECT * FROM notification_channels ORDER BY id ASC").fetchall()]})

    def _create_channel(self, body: dict, user: dict):
        name = body.get("name", "").strip()
        endpoint = body.get("endpoint", "").strip()
        if not name or not endpoint:
            self._send_json({"error": "Name and endpoint required"}, 400)
            return
        with db_write() as conn:
            cur = conn.execute(
                "INSERT INTO notification_channels (name, channel_type, endpoint, min_severity, enabled, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                (name, body.get("channel_type", "webhook"), endpoint, body.get("min_severity", "high"), int(time.time())),
            )
            cid = cur.lastrowid
        log_audit(user["username"], user["role"], "CREATE_CHANNEL", name, endpoint)
        self._send_json({"ok": True, "id": cid}, 201)

    def _test_channel(self, channel_id: int, user: dict):
        conn = get_connection()
        ch = conn.execute("SELECT * FROM notification_channels WHERE id = ?", (channel_id,)).fetchone()
        if not ch:
            self._send_json({"error": "Channel not found"}, 404)
            return
        ch_dict = dict(ch)
        summary = "[TEST] Allenit流量分析系统 生产告警通道连通性测试"
        status, detail = engine.send_notification(ch_dict, summary, f"由 {user['username']} 触发真实连通性测试")
        with db_write() as wconn:
            wconn.execute(
                "INSERT INTO notification_logs (channel_id, channel_name, alert_summary, status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (ch["id"], ch["name"], summary, status, detail, int(time.time())),
            )
        self._send_json({"ok": status == "sent", "status": status, "detail": detail})

    def _handle_notification_logs(self):
        conn = get_connection()
        self._send_json({"logs": [dict(r) for r in conn.execute("SELECT * FROM notification_logs ORDER BY created_at DESC LIMIT 50").fetchall()]})

    def _handle_devices(self):
        conn = get_connection()
        devices = [dict(r) for r in conn.execute("SELECT * FROM devices ORDER BY id ASC").fetchall()]
        iface_by_dev = {}
        for i in conn.execute("SELECT * FROM interfaces ORDER BY device_id, if_index").fetchall():
            iface_by_dev.setdefault(i["device_id"], []).append(dict(i))
        since = int(time.time()) - 3600
        fc_map = {r["device_id"]: {"flows_1h": r["c"], "bytes_1h": r["b"]} for r in conn.execute("SELECT device_id, COUNT(*) AS c, SUM(bytes) AS b FROM flows WHERE ts >= ? GROUP BY device_id", (since,)).fetchall()}
        for d in devices:
            d["interfaces"] = iface_by_dev.get(d["id"], [])
            fc = fc_map.get(d["id"], {"flows_1h": 0, "bytes_1h": 0})
            d["flows_1h"], d["bytes_1h"] = fc["flows_1h"], fc["bytes_1h"]
        self._send_json({"devices": devices})

    def _create_device(self, body: dict, user: dict):
        name, ip = body.get("name", "").strip(), body.get("ip", "").strip()
        if not name or not ip:
            self._send_json({"error": "Name and IP required"}, 400)
            return
        now = int(time.time())
        with db_write() as conn:
            cur = conn.execute(
                "INSERT INTO devices (name, ip, vendor, model, protocol, location, status, last_seen, created_at) VALUES (?, ?, ?, ?, ?, ?, 'online', ?, ?)",
                (name, ip, body.get("vendor", "Cisco"), body.get("model", "Generic"), body.get("protocol", "NetFlow v9"), body.get("location", "核心机房"), now, now),
            )
            did = cur.lastrowid
            conn.executemany(
                "INSERT INTO interfaces (device_id, if_index, name, description, speed_mbps, status, in_bps, out_bps) VALUES (?, ?, ?, ?, 10000, 'up', 0, 0)",
                [(did, 1, "GigabitEthernet0/0", "Uplink-01"), (did, 2, "GigabitEthernet0/1", "LAN-Core")],
            )
        engine.refresh_caches()
        log_audit(user["username"], user["role"], "CREATE_DEVICE", f"{name} ({ip})")
        self._send_json({"ok": True, "id": did}, 201)

    def _handle_report_summary(self, qs: dict):
        conn = get_connection()
        rng, since, _ = parse_range(qs, "24h")
        traffic = dict(conn.execute("SELECT COUNT(*) AS flows, COALESCE(SUM(bytes), 0) AS bytes, COALESCE(SUM(packets), 0) AS packets, ROUND(COALESCE(AVG(rtt_ms), 0), 2) AS avg_rtt, COALESCE(SUM(retrans_packets), 0) AS retrans FROM flows WHERE ts >= ?", (since,)).fetchone())
        top_apps = [dict(r) for r in conn.execute("SELECT app_name, SUM(bytes) AS bytes, COUNT(*) AS flows FROM flows WHERE ts >= ? GROUP BY app_name ORDER BY bytes DESC LIMIT 5", (since,)).fetchall()]
        top_talkers = [dict(r) for r in conn.execute("SELECT src_ip, SUM(bytes) AS bytes, COUNT(*) AS flows FROM flows WHERE ts >= ? GROUP BY src_ip ORDER BY bytes DESC LIMIT 5", (since,)).fetchall()]
        alerts_sev = [dict(r) for r in conn.execute("SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity").fetchall()]
        blocked_cnt = conn.execute("SELECT COUNT(*) AS c FROM blocked_ips WHERE status='active'").fetchone()["c"]
        self._send_json({"range": rng, "generated_at": int(time.time()), "traffic": traffic, "top_apps": top_apps, "top_talkers": top_talkers, "alerts_by_severity": alerts_sev, "blocked_ips_count": blocked_cnt})

    def _handle_report_html(self, qs: dict):
        conn = get_connection()
        rng, since, _ = parse_range(qs, "24h")
        t = conn.execute("SELECT COUNT(*) AS flows, COALESCE(SUM(bytes), 0) AS bytes, ROUND(COALESCE(AVG(rtt_ms), 0), 2) AS avg_rtt FROM flows WHERE ts >= ?", (since,)).fetchone()
        alerts = conn.execute("SELECT severity, rule_name, src_ip, dst_ip, mitre_tactic, status FROM alerts ORDER BY created_at DESC LIMIT 20").fetchall()
        rows_html = "".join(
            f"<tr><td>{html.escape(str(a['severity']).upper())}</td>"
            f"<td>{html.escape(str(a['rule_name']))}</td>"
            f"<td>{html.escape(str(a['src_ip']))} → {html.escape(str(a['dst_ip']))}</td>"
            f"<td>{html.escape(str(a['mitre_tactic']))}</td>"
            f"<td>{html.escape(str(a['status']))}</td></tr>"
            for a in alerts
        )
        esc_rng = html.escape(rng)
        html_doc = f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>Allenit流量分析系统 流量与安全运营报告 ({esc_rng})</title>
        <style>body{{font-family:sans-serif;padding:32px;color:#0f172a;max-width:960px;margin:auto}}h1{{border-bottom:2px solid #0284c7;padding-bottom:8px}}table{{width:100%;border-collapse:collapse;margin-top:14px}}th,td{{border:1px solid #cbd5e1;padding:8px;text-align:left;font-size:13px}}th{{background:#f1f5f9}}</style></head>
        <body><h1>Allenit流量分析系统 流量与安全运营报告 ({esc_rng})</h1>
        <p>生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}</p>
        <h2>一、核心流量与性能摘要</h2>
        <p>总流记录数：<b>{t['flows']:,}</b> 条 ｜ 总吞吐体积：<b>{t['bytes']/1048576:.2f} MB</b> ｜ 平均 TCP RTT：<b>{t['avg_rtt']} ms</b></p>
        <h2>二、近期安全威胁告警清单 (MITRE ATT&CK)</h2>
        <table><thead><tr><th>级别</th><th>规则名称</th><th>通信对</th><th>ATT&CK 战术</th><th>状态</th></tr></thead><tbody>{rows_html}</tbody></table>
        <script>window.print && setTimeout(()=>window.print(), 300);</script></body></html>"""
        body = html_doc.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._add_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _handle_collector_status(self):
        self._send_json({
            "udp_running": engine.udp_running,
            "udp_port": engine.udp_port,
            "sflow_running": engine.sflow_running,
            "sflow_port": engine.sflow_port,
            "sniffer_active": sniffer.get_status()["active_interfaces"],
            "stats": engine.stats,
            "templates_cached": len(engine._templates),
            "db": get_db_stats(),
        })

    def _serve_static(self, path: str):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        safe_path = os.path.normpath(os.path.join(FRONTEND_DIR, rel))
        if os.path.commonpath([FRONTEND_DIR, safe_path]) != FRONTEND_DIR or not os.path.isfile(safe_path):
            safe_path = os.path.join(FRONTEND_DIR, "index.html")
            if not os.path.isfile(safe_path):
                self._send_json({"error": "Frontend not found"}, 404)
                return
        mime, _ = mimetypes.guess_type(safe_path)
        if safe_path.endswith(".jsx"):
            mime = "text/babel; charset=utf-8"
        elif not mime:
            mime = "application/octet-stream"
        elif mime.startswith("text/") or mime == "application/javascript":
            mime = f"{mime}; charset=utf-8"
        with open(safe_path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self._add_security_headers()
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)


def main():
    init_db()
    engine.start()
    sniffer.start_auto_from_env()
    updater.start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), NetFlowHandler)
    print(f"[Allenit流量分析系统] HTTP running at http://localhost:{PORT}")
    print(f"[Allenit流量分析系统] NetFlow v5/v9/IPFIX UDP:{UDP_PORT} | sFlow v5 UDP:{SFLOW_PORT}")

    def _shutdown(signum, frame):
        sniffer.stop_all()
        engine.stop()
        updater.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)
    try:
        server.serve_forever()
    finally:
        sniffer.stop_all()
        engine.stop()
        updater.stop()
        server.server_close()


if __name__ == "__main__":
    main()
