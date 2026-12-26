"""
Allenit流量分析系统 - SQLite3 Database Layer
Zero demo/simulated seed data. Only bootstrap administrator account,
standard detection rule templates, and RBAC permission matrix are initialized.
"""

import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager

DB_PATH = os.environ.get(
    "NETFLOW_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "netflow.db"),
)

_local = threading.local()
_write_lock = threading.Lock()


def hash_password(pw: str) -> str:
    """PBKDF2-HMAC-SHA256 with per-user 16-byte random salt (200,000 iterations)."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("ascii"), 200_000).hex()
    return f"pbkdf2_sha256$200000${salt}${dk}"


def verify_password(pw: str, stored_hash: str) -> bool:
    """Constant-time password verification supporting PBKDF2 and legacy SHA-256 migration."""
    if not stored_hash:
        return False
    if stored_hash.startswith("pbkdf2_sha256$"):
        parts = stored_hash.split("$")
        if len(parts) != 4:
            return False
        iters = int(parts[1])
        salt = parts[2]
        expected = parts[3]
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("ascii"), iters).hex()
        return hmac.compare_digest(dk, expected)
    legacy = hashlib.sha256(("netflow_pulse_salt:" + pw).encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy, stored_hash)


def get_connection() -> sqlite3.Connection:
    conn = getattr(_local, "conn", None)
    if conn is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        conn = sqlite3.connect(DB_PATH, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA cache_size=-24000;")
        _local.conn = conn
    return conn


@contextmanager
def db_write():
    with _write_lock:
        conn = get_connection()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, col_def: str):
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")


def init_db():
    with db_write() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                ip TEXT NOT NULL UNIQUE,
                vendor TEXT NOT NULL DEFAULT 'Generic',
                model TEXT NOT NULL DEFAULT 'Flow Exporter',
                protocol TEXT NOT NULL DEFAULT 'NetFlow v9',
                location TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'online',
                last_seen INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS interfaces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                if_index INTEGER NOT NULL,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                speed_mbps INTEGER NOT NULL DEFAULT 1000,
                status TEXT NOT NULL DEFAULT 'up',
                in_bps REAL NOT NULL DEFAULT 0,
                out_bps REAL NOT NULL DEFAULT 0,
                FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
                UNIQUE(device_id, if_index)
            );

            CREATE TABLE IF NOT EXISTS flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                device_id INTEGER NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                app_name TEXT NOT NULL DEFAULT 'Unknown',
                app_category TEXT NOT NULL DEFAULT 'Other',
                bytes INTEGER NOT NULL,
                packets INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                tcp_flags TEXT NOT NULL DEFAULT '',
                tos_dscp INTEGER NOT NULL DEFAULT 0,
                in_if INTEGER NOT NULL DEFAULT 0,
                out_if INTEGER NOT NULL DEFAULT 0,
                src_zone TEXT NOT NULL DEFAULT 'Internal',
                dst_zone TEXT NOT NULL DEFAULT 'External',
                src_country TEXT NOT NULL DEFAULT '-',
                dst_country TEXT NOT NULL DEFAULT '-',
                dst_asn TEXT NOT NULL DEFAULT '-',
                direction TEXT NOT NULL DEFAULT 'OUTBOUND',
                sni_host TEXT NOT NULL DEFAULT '',
                dns_query TEXT NOT NULL DEFAULT '',
                ja3_hash TEXT NOT NULL DEFAULT '',
                ja3s_hash TEXT NOT NULL DEFAULT '',
                tls_alpn TEXT NOT NULL DEFAULT '',
                tls_cert_cn TEXT NOT NULL DEFAULT '',
                tls_cert_issuer TEXT NOT NULL DEFAULT '',
                tls_cert_flags TEXT NOT NULL DEFAULT '',
                http_host TEXT NOT NULL DEFAULT '',
                http_uri TEXT NOT NULL DEFAULT '',
                l7_detail TEXT NOT NULL DEFAULT '',
                dpi_confidence TEXT NOT NULL DEFAULT 'PORT',
                rtt_ms REAL NOT NULL DEFAULT 0.0,
                retrans_packets INTEGER NOT NULL DEFAULT 0,
                zero_window INTEGER NOT NULL DEFAULT 0,
                app_latency_ms REAL NOT NULL DEFAULT 0.0,
                qos_class TEXT NOT NULL DEFAULT 'CS0 (Best Effort)',
                source_type TEXT NOT NULL DEFAULT 'NetFlow',
                FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_flows_src_ip ON flows(src_ip, ts);
            CREATE INDEX IF NOT EXISTS idx_flows_dst_ip ON flows(dst_ip, ts);
            CREATE INDEX IF NOT EXISTS idx_flows_app ON flows(app_name, ts);
            CREATE INDEX IF NOT EXISTS idx_flows_proto ON flows(protocol, ts);
            CREATE INDEX IF NOT EXISTS idx_flows_device ON flows(device_id, ts);

            CREATE TABLE IF NOT EXISTS flow_rollup_1m (
                bucket_ts INTEGER PRIMARY KEY,
                total_bytes INTEGER NOT NULL DEFAULT 0,
                total_packets INTEGER NOT NULL DEFAULT 0,
                flow_count INTEGER NOT NULL DEFAULT 0,
                in_bytes INTEGER NOT NULL DEFAULT 0,
                out_bytes INTEGER NOT NULL DEFAULT 0,
                ew_bytes INTEGER NOT NULL DEFAULT 0,
                avg_rtt_ms REAL NOT NULL DEFAULT 0,
                retrans_packets INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS flow_rollup_1h (
                bucket_ts INTEGER PRIMARY KEY,
                total_bytes INTEGER NOT NULL DEFAULT 0,
                total_packets INTEGER NOT NULL DEFAULT 0,
                flow_count INTEGER NOT NULL DEFAULT 0,
                in_bytes INTEGER NOT NULL DEFAULT 0,
                out_bytes INTEGER NOT NULL DEFAULT 0,
                ew_bytes INTEGER NOT NULL DEFAULT 0,
                avg_rtt_ms REAL NOT NULL DEFAULT 0,
                retrans_packets INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS alert_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                rule_type TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'high',
                threshold_value REAL NOT NULL,
                threshold_unit TEXT NOT NULL DEFAULT 'Mbps',
                window_sec INTEGER NOT NULL DEFAULT 60,
                enabled INTEGER NOT NULL DEFAULT 1,
                description TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id INTEGER,
                rule_name TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                device_name TEXT NOT NULL DEFAULT '',
                metric_value TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                mitre_tactic TEXT NOT NULL DEFAULT 'TA0007 Discovery',
                mitre_technique TEXT NOT NULL DEFAULT 'T1046',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                FOREIGN KEY (rule_id) REFERENCES alert_rules(id) ON DELETE SET NULL
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_status_ts ON alerts(status, created_at DESC);

            CREATE TABLE IF NOT EXISTS threat_iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator TEXT NOT NULL UNIQUE,
                ioc_type TEXT NOT NULL DEFAULT 'ip',
                threat_type TEXT NOT NULL DEFAULT 'C2',
                severity TEXT NOT NULL DEFAULT 'critical',
                source TEXT NOT NULL DEFAULT 'Custom',
                mitre_tactic TEXT NOT NULL DEFAULT 'TA0011 Command and Control',
                mitre_technique TEXT NOT NULL DEFAULT 'T1071',
                hits INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL UNIQUE,
                reason TEXT NOT NULL,
                action_target TEXT NOT NULL DEFAULT 'Firewall ACL',
                blocked_by TEXT NOT NULL DEFAULT 'admin',
                status TEXT NOT NULL DEFAULT 'active',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_cidr TEXT NOT NULL UNIQUE,
                hostname TEXT NOT NULL,
                business_group TEXT NOT NULL,
                zone TEXT NOT NULL DEFAULT 'Core-App',
                owner TEXT NOT NULL DEFAULT '',
                criticality TEXT NOT NULL DEFAULT 'high',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS notification_channels (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                channel_type TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                min_severity TEXT NOT NULL DEFAULT 'high',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS notification_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                channel_id INTEGER,
                channel_name TEXT NOT NULL,
                alert_summary TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'viewer',
                department TEXT NOT NULL DEFAULT '网络与安全部',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                display_name TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT '',
                client_ip TEXT NOT NULL DEFAULT '127.0.0.1',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_providers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                provider_key TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                endpoint TEXT NOT NULL DEFAULT '',
                config_json TEXT NOT NULL DEFAULT '{}',
                enabled INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS api_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                token_prefix TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL DEFAULT 'viewer',
                created_by TEXT NOT NULL DEFAULT 'admin',
                expires_at INTEGER NOT NULL,
                last_used INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS role_permissions (
                role TEXT NOT NULL,
                module_key TEXT NOT NULL,
                can_read INTEGER NOT NULL DEFAULT 1,
                can_write INTEGER NOT NULL DEFAULT 0,
                can_execute INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (role, module_key)
            );

            CREATE TABLE IF NOT EXISTS system_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            """
        )

        # Safe column migrations
        _ensure_column(conn, "flows", "http_host", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "flows", "http_uri", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "flows", "l7_detail", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "flows", "dpi_confidence", "TEXT NOT NULL DEFAULT 'PORT'")
        _ensure_column(conn, "flows", "ja3s_hash", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "flows", "tls_alpn", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "flows", "tls_cert_cn", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "flows", "tls_cert_issuer", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "flows", "tls_cert_flags", "TEXT NOT NULL DEFAULT ''")

        now = int(time.time())

        # Standard built-in detection rules (real policy templates, zero fake alerts)
        if conn.execute("SELECT COUNT(*) AS c FROM alert_rules").fetchone()["c"] == 0:
            conn.executemany(
                """
                INSERT INTO alert_rules (name, rule_type, severity, threshold_value, threshold_unit, window_sec, enabled, description, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                [
                    ("DDoS SYN Flood 泛洪检测", "syn_flood", "critical", 500, "SYN pkts", 60, "单一目标在窗口内收到大量仅含 SYN 标志的半连接包", now),
                    ("内网横向端口扫描检测", "port_scan", "high", 25, "ports/batch", 60, "单一源 IP 短时间内探测大量不同目标端口", now),
                    ("敏感数据异常外泄检测", "exfiltration", "critical", 80, "MB/batch", 60, "内网主机向外部地址持续发送超大体积上行流量", now),
                    ("单流带宽突增阈值告警", "bandwidth", "medium", 500, "Mbps", 60, "单条会话流速率超过设定带宽阈值", now),
                    ("高危远程管理端口暴露", "suspicious_port", "high", 1, "flows", 60, "检测到外部 IP 直接访问内网 RDP(3389)/SMB(445)/Telnet(23)", now),
                    ("动态基线 3-Sigma 异常偏离", "baseline", "high", 3.0, "sigma", 300, "当前窗口吞吐量超过历史滚动均值 + 3 倍标准差", now),
                ],
            )

        # Bootstrap Admin account only (production appliance standard)
        if conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"] == 0:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, display_name, role, department, created_at)
                VALUES ('admin', ?, '系统管理员', 'admin', '网络与安全部', ?)
                """,
                (hash_password("admin123"), now),
            )

        # Disabled external auth provider placeholders (ready for production configuration)
        if conn.execute("SELECT COUNT(*) AS c FROM auth_providers").fetchone()["c"] == 0:
            conn.executemany(
                """
                INSERT INTO auth_providers (provider_key, name, protocol, endpoint, config_json, enabled, updated_at)
                VALUES (?, ?, ?, '', '{}', 0, ?)
                """,
                [
                    ("ldap_ad", "Active Directory / LDAP", "LDAP", now),
                    ("oidc_sso", "OIDC / OAuth2 单点登录", "OIDC", now),
                    ("saml2_idp", "SAML 2.0 企业身份源", "SAML2", now),
                    ("radius_tacacs", "RADIUS / TACACS+", "RADIUS", now),
                ],
            )

        # Multi-Dimensional RBAC Matrix
        if conn.execute("SELECT COUNT(*) AS c FROM role_permissions").fetchone()["c"] == 0:
            modules = [
                "traffic_overview",
                "deep_analysis",
                "sql_hunting",
                "alerts_soar",
                "threat_intel",
                "assets_devices",
                "system_rbac",
            ]
            rows = []
            for m in modules:
                rows.append(("admin", m, 1, 1, 1))
                rows.append(("secops", m, 1, 1 if m in ("alerts_soar", "threat_intel", "assets_devices") else 0, 1 if m != "system_rbac" else 0))
                rows.append(("viewer", m, 1 if m != "system_rbac" else 0, 0, 0))
            conn.executemany(
                "INSERT INTO role_permissions (role, module_key, can_read, can_write, can_execute) VALUES (?, ?, ?, ?, ?)",
                rows,
            )


def create_session(user_row) -> dict:
    token = secrets.token_hex(24)
    expires = int(time.time()) + 86400 * 7
    with db_write() as conn:
        conn.execute(
            "INSERT INTO sessions (token, user_id, username, role, display_name, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            (token, user_row["id"], user_row["username"], user_row["role"], user_row["display_name"], expires),
        )
    return {
        "token": token,
        "username": user_row["username"],
        "role": user_row["role"],
        "display_name": user_row["display_name"],
        "department": user_row["department"] if "department" in user_row.keys() else "",
    }


def log_audit(username: str, role: str, action: str, target: str = "", detail: str = "", client_ip: str = "127.0.0.1"):
    with db_write() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (username, role, action, target, detail, client_ip, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (username, role, action, target, detail, client_ip, int(time.time())),
        )


def get_db_stats() -> dict:
    conn = get_connection()
    size_bytes = os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0
    wal_path = DB_PATH + "-wal"
    wal_bytes = os.path.getsize(wal_path) if os.path.exists(wal_path) else 0
    counts = {}
    for tbl in (
        "devices",
        "interfaces",
        "flows",
        "flow_rollup_1m",
        "flow_rollup_1h",
        "alert_rules",
        "alerts",
        "threat_iocs",
        "blocked_ips",
        "assets",
        "notification_channels",
        "audit_logs",
    ):
        counts[tbl] = conn.execute(f"SELECT COUNT(*) AS c FROM {tbl}").fetchone()["c"]
    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    return {
        "db_path": DB_PATH,
        "sqlite_version": sqlite3.sqlite_version,
        "journal_mode": mode,
        "size_bytes": size_bytes,
        "wal_bytes": wal_bytes,
        "tables": counts,
    }
