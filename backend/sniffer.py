"""
Allenit流量分析系统 - Pure-Python Linux AF_PACKET Live NIC / SPAN Mirror Sniffer
Zero external dependencies (uses Python stdlib socket.AF_PACKET + dpi.decode_raw_packet).

Features:
- Auto-discovers server network interfaces (Linux /sys/class/net + IPv4 + MAC + carrier state;
  graceful read-only listing fallback on macOS/non-Linux)
- Supports capturing on one or multiple NICs simultaneously (e.g., eth0, ens192, mirror/SPAN port)
- Supports Promiscuous Mode (PACKET_ADD_MEMBERSHIP / PACKET_MR_PROMISC) for switch SPAN mirror ports
- Aggregates bidirectional 5-tuple sessions every 5 seconds with real TCP RTT, retransmissions,
  Zero-Window, TTFB, and real L7 DPI (TLS SNI/JA3, HTTP Host/URI, DNS, MySQL/PG/Redis, SSH, SMB, QUIC)
- Flushes directly into TrafficEngine -> SQLite3 + real-time IOC/Rule detection
"""

import fcntl
import os
import platform
import socket
import struct
import subprocess
import threading
import time
from typing import Dict, List, Optional

from dpi import decode_raw_packet

SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1
SIOCGIFADDR = 0x8915


def _get_linux_ipv4(ifname: str) -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        res = fcntl.ioctl(s.fileno(), SIOCGIFADDR, struct.pack("256s", ifname[:15].encode("utf-8")))
        s.close()
        return socket.inet_ntoa(res[20:24])
    except Exception:
        return "-"


def list_network_interfaces() -> List[dict]:
    """List local network interfaces across Linux (production) and macOS (dev preview)."""
    sys_name = platform.system()
    ifaces = []

    if sys_name == "Linux" and os.path.isdir("/sys/class/net"):
        for name in sorted(os.listdir("/sys/class/net")):
            if name == "lo":
                continue
            base = os.path.join("/sys/class/net", name)
            try:
                oper = open(os.path.join(base, "operstate")).read().strip()
            except OSError:
                oper = "unknown"
            try:
                mac = open(os.path.join(base, "address")).read().strip()
            except OSError:
                mac = "-"
            try:
                speed = open(os.path.join(base, "speed")).read().strip()
                speed_str = f"{speed} Mbps" if speed.isdigit() and int(speed) > 0 else "-"
            except OSError:
                speed_str = "-"
            ifaces.append({
                "name": name,
                "ip": _get_linux_ipv4(name),
                "mac": mac,
                "state": oper,
                "speed": speed_str,
            })
        return ifaces

    # Fallback for macOS / BSD development environments (read-only interface listing)
    try:
        out = subprocess.check_output(["ifconfig", "-l"], text=True, timeout=2).strip().split()
        for name in out:
            if name.startswith(("lo", "utun", "awdl", "llw", "anpi", "bridge", "gif", "stf", "ap")):
                continue
            ifaces.append({"name": name, "ip": "-", "mac": "-", "state": "detected", "speed": "-"})
    except Exception:
        pass
    return ifaces


class _NicWorker:
    def __init__(self, ifname: str, promisc: bool, engine):
        self.ifname = ifname
        self.promisc = promisc
        self.engine = engine
        self.stop_event = threading.Event()
        self.started_at = int(time.time())
        self.packets_captured = 0
        self.flows_flushed = 0
        self.last_error = ""
        self._sessions: Dict[tuple, dict] = {}
        self._sess_lock = threading.Lock()
        self._sock: Optional[socket.socket] = None
        self._dev_id: Optional[int] = None

    def start(self):
        if not hasattr(socket, "AF_PACKET"):
            raise RuntimeError("当前操作系统不是 Linux（无 AF_PACKET 原始套接字），本机网卡实时抓包仅支持 Linux 生产服务器")
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((self.ifname, 0))
        sock.settimeout(1.0)
        if self.promisc:
            try:
                ifindex = socket.if_nametoindex(self.ifname)
                mreq = struct.pack("IHH8s", ifindex, PACKET_MR_PROMISC, 0, b"\x00" * 8)
                sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
            except Exception as exc:
                self.last_error = f"混杂模式开启提示: {exc}"
        self._sock = sock
        ip = _get_linux_ipv4(self.ifname)
        exporter_ip = ip if ip != "-" else f"nic:{self.ifname}"
        self._dev_id = self.engine._ensure_exporter(exporter_ip, "NIC Live Capture", name_prefix=f"NIC-{self.ifname}")
        threading.Thread(target=self._capture_loop, daemon=True, name=f"sniffer-{self.ifname}").start()
        threading.Thread(target=self._flush_loop, daemon=True, name=f"flusher-{self.ifname}").start()

    def stop(self):
        self.stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        self._flush_sessions()

    def _capture_loop(self):
        while not self.stop_event.is_set():
            try:
                raw_pkt, _addr = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.packets_captured += 1
            now_f = time.time()
            dec = decode_raw_packet(raw_pkt, linktype=1)
            if not dec:
                continue
            self._ingest_decoded_packet(dec, len(raw_pkt), now_f)

    def _ingest_decoded_packet(self, dec: dict, pkt_len: int, ts_float: float):
        fwd_key = (dec["src_ip"], dec["src_port"], dec["dst_ip"], dec["dst_port"], dec["protocol"])
        rev_key = (dec["dst_ip"], dec["dst_port"], dec["src_ip"], dec["src_port"], dec["protocol"])
        with self._sess_lock:
            if rev_key in self._sessions:
                s = self._sessions[rev_key]
                is_fwd = False
            else:
                if fwd_key not in self._sessions:
                    if len(self._sessions) >= 5000:
                        return
                    self._sessions[fwd_key] = {
                        "ts": int(ts_float),
                        "first_ts": ts_float,
                        "last_ts": ts_float,
                        "src_ip": dec["src_ip"],
                        "dst_ip": dec["dst_ip"],
                        "src_port": dec["src_port"],
                        "dst_port": dec["dst_port"],
                        "protocol": dec["protocol"],
                        "bytes": 0,
                        "packets": 0,
                        "tos": dec["tos"],
                        "flags_mask": 0,
                        "syn_ts": None,
                        "rtt_ms": 0.0,
                        "first_req_ts": None,
                        "ttfb_ms": 0.0,
                        "seen_seqs": set(),
                        "retrans": 0,
                        "zero_win": 0,
                        "dpi": dec["dpi"],
                    }
                s = self._sessions[fwd_key]
                is_fwd = True

            s["bytes"] += pkt_len
            s["packets"] += 1
            s["last_ts"] = ts_float
            s["flags_mask"] |= dec["tcp_flags_byte"]

            if dec["dpi"]["dpi_confidence"] == "DPI-SIGNATURE" and (
                s["dpi"]["dpi_confidence"] != "DPI-SIGNATURE" or not s["dpi"]["l7_detail"]
            ):
                s["dpi"] = dec["dpi"]

            if dec["protocol"] == "TCP":
                fl = dec["tcp_flags_byte"]
                if is_fwd and (fl & 0x02) and not (fl & 0x10) and s["syn_ts"] is None:
                    s["syn_ts"] = ts_float
                elif (not is_fwd) and (fl & 0x12) == 0x12 and s["syn_ts"] is not None and s["rtt_ms"] == 0.0:
                    s["rtt_ms"] = round(max(0.1, (ts_float - s["syn_ts"]) * 1000.0), 2)
                if dec["payload_len"] > 0:
                    seq_key = (is_fwd, dec["tcp_seq"], dec["payload_len"])
                    if seq_key in s["seen_seqs"]:
                        s["retrans"] += 1
                    elif len(s["seen_seqs"]) < 256:
                        s["seen_seqs"].add(seq_key)
                    if is_fwd and s["first_req_ts"] is None:
                        s["first_req_ts"] = ts_float
                    elif (not is_fwd) and s["first_req_ts"] is not None and s["ttfb_ms"] == 0.0:
                        s["ttfb_ms"] = round(max(0.1, (ts_float - s["first_req_ts"]) * 1000.0), 2)
                if dec["tcp_win"] == 0 and not (fl & 0x04):
                    s["zero_win"] += 1

    def _flush_sessions(self):
        with self._sess_lock:
            if not self._sessions:
                return
            batch_sess = list(self._sessions.values())
            self._sessions.clear()

        from collector import decode_tcp_flags
        rows = []
        source_label = f"NIC实时抓包 ({self.ifname})"
        for s in batch_sess:
            dur_ms = int(max(1, (s["last_ts"] - s["first_ts"]) * 1000.0))
            rows.append(self.engine._build_flow_tuple(
                int(s["ts"]), self._dev_id, s["src_ip"], s["dst_ip"], s["src_port"], s["dst_port"],
                s["protocol"], s["bytes"], s["packets"], dur_ms, decode_tcp_flags(s["flags_mask"]),
                s["tos"], 1, 2, 0, source_label,
                dpi=s["dpi"], rtt_ms=s["rtt_ms"], retrans=s["retrans"], zero_win=s["zero_win"], ttfb_ms=s["ttfb_ms"],
            ))
        if rows:
            self.flows_flushed += len(rows)
            self.engine.stats["nic_flows_ingested"] = self.engine.stats.get("nic_flows_ingested", 0) + len(rows)
            self.engine._insert_flows(rows)

    def _flush_loop(self):
        while not self.stop_event.is_set():
            self.stop_event.wait(5.0)
            try:
                self._flush_sessions()
            except Exception as exc:
                self.last_error = str(exc)


class LiveSnifferManager:
    def __init__(self, engine):
        self.engine = engine
        self._lock = threading.Lock()
        self._workers: Dict[str, _NicWorker] = {}

    def is_supported(self) -> bool:
        return hasattr(socket, "AF_PACKET")

    def start_auto_from_env(self):
        raw = os.environ.get("NETFLOW_CAPTURE_IFACES", "").strip()
        if not raw or not self.is_supported():
            return
        for name in [x.strip() for x in raw.split(",") if x.strip()]:
            try:
                self.start_interface(name, promisc=True)
                print(f"[Live Sniffer] Auto-started capture on {name} (promisc=True)")
            except Exception as exc:
                print(f"[Live Sniffer] Could not start {name}: {exc}")

    def start_interface(self, ifname: str, promisc: bool = True) -> dict:
        ifname = ifname.strip()
        if not ifname:
            raise ValueError("网卡名称不能为空")
        with self._lock:
            if ifname in self._workers:
                return {"ok": True, "ifname": ifname, "status": "already_running"}
            w = _NicWorker(ifname, promisc=promisc, engine=self.engine)
            w.start()
            self._workers[ifname] = w
            return {"ok": True, "ifname": ifname, "promisc": promisc, "status": "running"}

    def stop_interface(self, ifname: str) -> dict:
        with self._lock:
            w = self._workers.pop(ifname, None)
            if w:
                w.stop()
                return {"ok": True, "ifname": ifname, "status": "stopped"}
            return {"ok": True, "ifname": ifname, "status": "not_running"}

    def stop_all(self):
        with self._lock:
            for w in list(self._workers.values()):
                w.stop()
            self._workers.clear()

    def get_status(self) -> dict:
        ifaces = list_network_interfaces()
        with self._lock:
            active_names = list(self._workers.keys())
            for item in ifaces:
                w = self._workers.get(item["name"])
                item["capturing"] = w is not None
                item["promisc"] = w.promisc if w else True
                item["packets_captured"] = w.packets_captured if w else 0
                item["flows_flushed"] = w.flows_flushed if w else 0
                item["last_error"] = w.last_error if w else ""
        return {
            "platform": platform.system(),
            "af_packet_supported": self.is_supported(),
            "active_count": len(active_names),
            "active_interfaces": active_names,
            "interfaces": ifaces,
        }
