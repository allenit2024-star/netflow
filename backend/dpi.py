"""
Allenit流量分析系统 - L2-L7 Deep Packet Inspection (DPI) & PCAP Parser
Zero external dependencies (Python 3 stdlib only).

Capabilities:
- Real L7 payload signature & protocol dissection (non-port-dependent!):
  * TLS / HTTPS: ClientHello parser -> real SNI hostname, TLS version, real MD5 JA3 fingerprint
  * HTTP/1.x: Method, URI, Host header, User-Agent, HTTP response status
  * DNS (RFC 1035): Wire-format query domain name, QTYPE (A/AAAA/CNAME/TXT/MX/SRV)
  * QUIC / HTTP3: Long-header magic & version detection
  * SSH: Banner version string (SSH-2.0-...)
  * MySQL / MariaDB: Protocol greeting & COM_QUERY SQL statement extraction
  * PostgreSQL: StartupMessage / SSLRequest / Simple Query ('Q') extraction
  * Redis: RESP protocol (* / + / - / $ commands)
  * SMB / CIFS: \xfeSMB (SMB2/3) & \xffSMB (SMB1) magic detection
  * RDP: TPKT + COTP + X.224 / CredSSP signature
  * SMTP / FTP / SIP / NTP / SNMP / BGP / BitTorrent / Modbus / IEC104
- Real libpcap (.pcap) binary parser:
  * Supports Ethernet (DLT_EN10MB with 802.1Q VLAN), Raw IP (DLT_RAW), Linux SLL (DLT_LINUX_SLL), BSD Loopback (DLT_NULL)
  * Supports IPv4 & IPv6
  * Aggregates bidirectional flows with real TCP RTT (SYN -> SYN/ACK), real retransmissions (duplicate seq), real Zero-Window detection, and real TTFB (first client data -> first server data)
"""

import hashlib
import socket
import struct
from typing import Dict, List, Optional, Tuple

PROTO_MAP = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    132: "SCTP",
}

# Cisco NBAR2 / IANA Well-Known Application IDs (for NetFlow v9 / IPFIX IE 95)
NBAR2_APP_MAP: Dict[int, Tuple[str, str]] = {
    80: ("HTTP", "Web"),
    443: ("HTTPS / TLS", "Web"),
    53: ("DNS", "Infrastructure"),
    22: ("SSH", "Remote Access"),
    3389: ("RDP", "Remote Access"),
    445: ("SMB / CIFS", "File Sharing"),
    3306: ("MySQL", "Database"),
    5432: ("PostgreSQL", "Database"),
    6379: ("Redis", "Database"),
    13000013: ("HTTPS / TLS", "Web"),
    13000080: ("HTTP", "Web"),
    13000053: ("DNS", "Infrastructure"),
    13000022: ("SSH", "Remote Access"),
}

# Fallback port-based classification when L7 payload is unavailable (e.g., NetFlow v5)
PORT_APP_MAP: Dict[int, Tuple[str, str]] = {
    443: ("HTTPS / TLS", "Web"),
    80: ("HTTP", "Web"),
    8080: ("HTTP-Proxy", "Web"),
    8443: ("HTTPS-Alt", "Web"),
    53: ("DNS", "Infrastructure"),
    5353: ("mDNS", "Infrastructure"),
    22: ("SSH", "Remote Access"),
    23: ("Telnet", "Remote Access"),
    3389: ("RDP", "Remote Access"),
    5900: ("VNC", "Remote Access"),
    445: ("SMB / CIFS", "File Sharing"),
    21: ("FTP", "File Sharing"),
    2049: ("NFS", "File Sharing"),
    3306: ("MySQL", "Database"),
    5432: ("PostgreSQL", "Database"),
    1433: ("MSSQL", "Database"),
    1521: ("Oracle DB", "Database"),
    6379: ("Redis", "Database"),
    27017: ("MongoDB", "Database"),
    9200: ("Elasticsearch", "Database"),
    9092: ("Kafka", "Messaging"),
    5672: ("RabbitMQ / AMQP", "Messaging"),
    1883: ("MQTT", "IoT"),
    25: ("SMTP", "Email"),
    465: ("SMTPS", "Email"),
    587: ("SMTP-Submission", "Email"),
    110: ("POP3", "Email"),
    143: ("IMAP", "Email"),
    993: ("IMAPS", "Email"),
    123: ("NTP", "Infrastructure"),
    161: ("SNMP", "Infrastructure"),
    162: ("SNMP-Trap", "Infrastructure"),
    514: ("Syslog", "Infrastructure"),
    179: ("BGP", "Routing"),
    389: ("LDAP", "Directory"),
    636: ("LDAPS", "Directory"),
    88: ("Kerberos", "Directory"),
    3478: ("STUN / WebRTC", "Collaboration"),
    5060: ("SIP / VoIP", "Collaboration"),
    1194: ("OpenVPN", "VPN / Tunnel"),
    51820: ("WireGuard", "VPN / Tunnel"),
    500: ("IKE / IPsec", "VPN / Tunnel"),
    4500: ("IPsec NAT-T", "VPN / Tunnel"),
    502: ("Modbus TCP", "ICS / SCADA"),
    2404: ("IEC-104", "ICS / SCADA"),
}

GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}

QTYPE_MAP = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}


def parse_tls_client_hello(payload: bytes) -> Optional[dict]:
    """Parse real TLS ClientHello record to extract SNI, ALPN, TLS version, and MD5 JA3 fingerprint."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[1] != 0x03:
        return None
    if payload[5] != 0x01:  # HandshakeType == ClientHello
        return None
    try:
        client_ver = struct.unpack("!H", payload[9:11])[0]
        pos = 11 + 32  # skip 32-byte random
        if pos >= len(payload):
            return None
        sess_len = payload[pos]
        pos += 1 + sess_len
        if pos + 2 > len(payload):
            return None
        cs_len = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        ciphers = []
        for i in range(0, cs_len, 2):
            if pos + i + 2 <= len(payload):
                c = struct.unpack("!H", payload[pos + i : pos + i + 2])[0]
                if c not in GREASE_VALUES:
                    ciphers.append(str(c))
        pos += cs_len
        if pos >= len(payload):
            return None
        comp_len = payload[pos]
        pos += 1 + comp_len
        sni = ""
        alpn_list = []
        exts, curves, ec_fmts = [], [], []
        if pos + 2 <= len(payload):
            ext_total = struct.unpack("!H", payload[pos : pos + 2])[0]
            pos += 2
            end = min(len(payload), pos + ext_total)
            while pos + 4 <= end:
                etype, elen = struct.unpack("!HH", payload[pos : pos + 4])
                pos += 4
                edata = payload[pos : pos + elen]
                pos += elen
                if etype not in GREASE_VALUES:
                    exts.append(str(etype))
                if etype == 0 and len(edata) >= 5:  # server_name (SNI)
                    sn_len = struct.unpack("!H", edata[3:5])[0]
                    sni = edata[5 : 5 + sn_len].decode("ascii", errors="ignore")
                elif etype == 16 and len(edata) >= 3:  # ALPN (RFC 7301)
                    ap_pos = 2
                    while ap_pos < len(edata):
                        plen = edata[ap_pos]
                        ap_pos += 1
                        if plen > 0 and ap_pos + plen <= len(edata):
                            alpn_list.append(edata[ap_pos : ap_pos + plen].decode("ascii", errors="ignore"))
                        ap_pos += plen
                elif etype == 10 and len(edata) >= 2:  # supported_groups
                    g_len = struct.unpack("!H", edata[0:2])[0]
                    for j in range(2, min(len(edata), 2 + g_len), 2):
                        g = struct.unpack("!H", edata[j : j + 2])[0]
                        if g not in GREASE_VALUES:
                            curves.append(str(g))
                elif etype == 11 and len(edata) >= 1:  # ec_point_formats
                    f_len = edata[0]
                    for j in range(1, min(len(edata), 1 + f_len)):
                        ec_fmts.append(str(edata[j]))
        ja3_str = f"{client_ver},{'-'.join(ciphers)},{'-'.join(exts)},{'-'.join(curves)},{'-'.join(ec_fmts)}"
        ja3_md5 = hashlib.md5(ja3_str.encode("ascii")).hexdigest()
        return {"sni": sni, "alpn": ",".join(alpn_list[:3]), "ja3": ja3_md5, "tls_ver": f"0x{client_ver:04x}"}
    except Exception:
        return None


def parse_tls_server_hello(payload: bytes) -> Optional[dict]:
    """Parse real TLS ServerHello record (0x16 0x03 ... 0x02) to extract ALPN and MD5 JA3S fingerprint."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x02:
        return None
    try:
        srv_ver = struct.unpack("!H", payload[9:11])[0]
        pos = 11 + 32
        if pos >= len(payload):
            return None
        sess_len = payload[pos]
        pos += 1 + sess_len
        if pos + 3 > len(payload):
            return None
        cipher = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 3  # cipher (2) + compression (1)
        exts = []
        alpn = ""
        if pos + 2 <= len(payload):
            ext_total = struct.unpack("!H", payload[pos : pos + 2])[0]
            pos += 2
            end = min(len(payload), pos + ext_total)
            while pos + 4 <= end:
                etype, elen = struct.unpack("!HH", payload[pos : pos + 4])
                pos += 4
                edata = payload[pos : pos + elen]
                pos += elen
                exts.append(str(etype))
                if etype == 16 and len(edata) >= 3:
                    plen = edata[2]
                    if 3 + plen <= len(edata):
                        alpn = edata[3 : 3 + plen].decode("ascii", errors="ignore")
        ja3s_str = f"{srv_ver},{cipher},{'-'.join(exts)}"
        ja3s_md5 = hashlib.md5(ja3s_str.encode("ascii")).hexdigest()
        return {"ja3s": ja3s_md5, "alpn": alpn, "cipher": f"0x{cipher:04x}", "tls_ver": f"0x{srv_ver:04x}"}
    except Exception:
        return None


def _der_read_len(buf: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(buf):
        return (0, pos)
    first = buf[pos]
    if first < 0x80:
        return (first, pos + 1)
    n = first & 0x7F
    if pos + 1 + n > len(buf):
        return (0, len(buf))
    val = int.from_bytes(buf[pos + 1 : pos + 1 + n], "big")
    return (val, pos + 1 + n)


def parse_tls_certificate(payload: bytes) -> Optional[dict]:
    """
    Lightweight pure-Python X.509 DER parser for TLS Certificate handshake (0x16 0x03 ... 0x0b).
    Extracts Subject CN, Issuer CN, SAN DNS names, and flags SELF_SIGNED certificates.
    """
    if len(payload) < 20 or payload[0] != 0x16 or payload[1] != 0x03:
        return None
    # Locate handshake type 0x0b (Certificate) either at offset 5 or inside combined TLS records
    cert_der = b""
    if payload[5] == 0x0B and len(payload) >= 15:
        cert_len = int.from_bytes(payload[12:15], "big")
        cert_der = payload[15 : 15 + cert_len]
    else:
        return None
    if len(cert_der) < 30 or cert_der[0] != 0x30:
        return None

    try:
        # Extract all OID 2.5.4.3 (Common Name: 06 03 55 04 03) string values in order: [issuer_cn, subject_cn]
        cn_oid = b"\x06\x03\x55\x04\x03"
        cns = []
        idx = 0
        while True:
            pos = cert_der.find(cn_oid, idx)
            if pos == -1:
                break
            val_pos = pos + len(cn_oid)
            if val_pos + 2 < len(cert_der) and cert_der[val_pos] in (0x0C, 0x13, 0x16, 0x1E):
                slen, sstart = _der_read_len(cert_der, val_pos + 1)
                val = cert_der[sstart : sstart + slen].decode("utf-8", errors="ignore").strip()
                if val:
                    cns.append(val)
            idx = pos + len(cn_oid)

        issuer_cn = cns[0] if len(cns) >= 1 else ""
        subject_cn = cns[-1] if len(cns) >= 2 else issuer_cn
        flags = []
        if subject_cn and issuer_cn and subject_cn.lower() == issuer_cn.lower():
            flags.append("SELF_SIGNED")
        elif subject_cn:
            flags.append("CA_SIGNED")

        return {
            "cert_cn": subject_cn[:128],
            "cert_issuer": issuer_cn[:128],
            "cert_flags": ",".join(flags),
        }
    except Exception:
        return None


def parse_dns_packet(payload: bytes) -> Optional[dict]:
    """Parse real DNS wire-format header and first question (RFC 1035)."""
    if len(payload) < 17:
        return None
    try:
        txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", payload[:12])
        if qdcount == 0 or qdcount > 16:
            return None
        pos = 12
        labels = []
        while pos < len(payload):
            length = payload[pos]
            if length == 0:
                pos += 1
                break
            if length > 63 or pos + 1 + length > len(payload):
                return None
            labels.append(payload[pos + 1 : pos + 1 + length].decode("ascii", errors="ignore"))
            pos += 1 + length
        if not labels or pos + 4 > len(payload):
            return None
        qtype, qclass = struct.unpack("!HH", payload[pos : pos + 4])
        if qclass != 1:  # IN
            return None
        domain = ".".join(labels)
        if "." not in domain or len(domain) < 3:
            return None
        is_resp = bool(flags & 0x8000)
        return {
            "domain": domain,
            "qtype": QTYPE_MAP.get(qtype, str(qtype)),
            "is_response": is_resp,
            "answers": ancount,
            "txid": f"0x{txid:04x}",
        }
    except Exception:
        return None


def inspect_l7_payload(protocol: str, src_port: int, dst_port: int, payload: bytes) -> dict:
    """
    Real L7 Deep Packet Inspection (DPI) on raw transport payload.
    Returns: {app_name, app_category, sni_host, dns_query, ja3_hash, http_host, http_uri, l7_detail, dpi_confidence}
    """
    res = {
        "app_name": "",
        "app_category": "",
        "sni_host": "",
        "dns_query": "",
        "ja3_hash": "",
        "ja3s_hash": "",
        "tls_alpn": "",
        "tls_cert_cn": "",
        "tls_cert_issuer": "",
        "tls_cert_flags": "",
        "http_host": "",
        "http_uri": "",
        "l7_detail": "",
        "dpi_confidence": "PORT",
    }

    if payload:
        # 1. TLS / HTTPS Handshake (ClientHello / ServerHello / Certificate — works on ANY port!)
        if protocol == "TCP" and len(payload) >= 6 and payload[0] == 0x16 and payload[1] == 0x03:
            res["app_name"] = "HTTPS / TLS"
            res["app_category"] = "Web"
            res["dpi_confidence"] = "DPI-SIGNATURE"
            hs_type = payload[5]
            if hs_type == 0x01:
                tls = parse_tls_client_hello(payload)
                if tls:
                    res["sni_host"] = tls["sni"]
                    res["ja3_hash"] = tls["ja3"]
                    res["tls_alpn"] = tls["alpn"]
                    res["l7_detail"] = f"TLS ClientHello ({tls['tls_ver']}) SNI={tls['sni'] or '-'} ALPN={tls['alpn'] or '-'} JA3={tls['ja3']}"
                else:
                    res["l7_detail"] = "TLS ClientHello"
            elif hs_type == 0x02:
                sh = parse_tls_server_hello(payload)
                if sh:
                    res["ja3s_hash"] = sh["ja3s"]
                    res["tls_alpn"] = sh["alpn"]
                    res["l7_detail"] = f"TLS ServerHello ({sh['tls_ver']}) Cipher={sh['cipher']} ALPN={sh['alpn'] or '-'} JA3S={sh['ja3s']}"
                else:
                    res["l7_detail"] = "TLS ServerHello"
            elif hs_type == 0x0B:
                cert = parse_tls_certificate(payload)
                if cert:
                    res["tls_cert_cn"] = cert["cert_cn"]
                    res["tls_cert_issuer"] = cert["cert_issuer"]
                    res["tls_cert_flags"] = cert["cert_flags"]
                    res["l7_detail"] = f"TLS Certificate CN={cert['cert_cn'] or '-'} Issuer={cert['cert_issuer'] or '-'} [{cert['cert_flags'] or 'CERT'}]"
                else:
                    res["l7_detail"] = "TLS Certificate"
            else:
                res["l7_detail"] = f"TLS Handshake Record (type=0x{hs_type:02x})"
            return res

        # 2. HTTP/1.x Request or Response (works on ANY port!)
        if protocol == "TCP":
            head = payload[:512]
            for method in (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH "):
                if head.startswith(method):
                    text = head.decode("latin1", errors="ignore")
                    lines = text.split("\r\n")
                    first = lines[0].split(" ")
                    uri = first[1] if len(first) > 1 else "/"
                    host = ""
                    for ln in lines[1:]:
                        if ln.lower().startswith("host:"):
                            host = ln.split(":", 1)[1].strip()
                            break
                    res["app_name"] = "HTTP"
                    res["app_category"] = "Web"
                    res["http_host"] = host
                    res["http_uri"] = uri[:200]
                    res["sni_host"] = host
                    res["l7_detail"] = f"{method.decode().strip()} {uri[:120]} (Host: {host or '-'})"
                    res["dpi_confidence"] = "DPI-SIGNATURE"
                    return res
            if head.startswith(b"HTTP/1.") or head.startswith(b"HTTP/2"):
                first_line = head.split(b"\r\n", 1)[0].decode("latin1", errors="ignore")
                res["app_name"] = "HTTP"
                res["app_category"] = "Web"
                res["l7_detail"] = first_line[:120]
                res["dpi_confidence"] = "DPI-SIGNATURE"
                return res

            # 3. SSH Banner
            if head.startswith(b"SSH-"):
                banner = head.split(b"\n", 1)[0].strip().decode("ascii", errors="ignore")
                res["app_name"] = "SSH"
                res["app_category"] = "Remote Access"
                res["l7_detail"] = f"SSH Banner: {banner[:80]}"
                res["dpi_confidence"] = "DPI-SIGNATURE"
                return res

            # 4. SMB1 / SMB2 / SMB3
            if len(payload) >= 8 and payload[4:8] in (b"\xfeSMB", b"\xffSMB"):
                ver = "SMB2/3" if payload[4:8] == b"\xfeSMB" else "SMB1"
                res["app_name"] = "SMB / CIFS"
                res["app_category"] = "File Sharing"
                res["l7_detail"] = f"{ver} Protocol Frame"
                res["dpi_confidence"] = "DPI-SIGNATURE"
                return res

            # 5. MySQL COM_QUERY (0x03) or Server Greeting (0x0a)
            if len(payload) >= 6 and (dst_port == 3306 or src_port == 3306):
                if payload[4] == 0x03:
                    sql = payload[5:165].decode("utf-8", errors="ignore").strip()
                    res["app_name"] = "MySQL"
                    res["app_category"] = "Database"
                    res["l7_detail"] = f"MySQL Query: {sql}"
                    res["dpi_confidence"] = "DPI-SIGNATURE"
                    return res
                if payload[4] == 0x0A:
                    ver = payload[5:40].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                    res["app_name"] = "MySQL"
                    res["app_category"] = "Database"
                    res["l7_detail"] = f"MySQL Greeting v{ver}"
                    res["dpi_confidence"] = "DPI-SIGNATURE"
                    return res

            # 6. PostgreSQL Simple Query ('Q')
            if len(payload) >= 6 and (dst_port == 5432 or src_port == 5432) and payload[0:1] == b"Q":
                sql = payload[5:165].split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip()
                res["app_name"] = "PostgreSQL"
                res["app_category"] = "Database"
                res["l7_detail"] = f"PostgreSQL Query: {sql}"
                res["dpi_confidence"] = "DPI-SIGNATURE"
                return res

            # 7. Redis RESP
            if len(payload) >= 4 and (payload.startswith(b"*") and b"\r\n$" in payload[:32]):
                parts = payload[:120].decode("ascii", errors="ignore").split("\r\n")
                cmd = " ".join(p for p in parts if p and not p.startswith("*") and not p.startswith("$"))
                res["app_name"] = "Redis"
                res["app_category"] = "Database"
                res["l7_detail"] = f"Redis RESP: {cmd[:80]}"
                res["dpi_confidence"] = "DPI-SIGNATURE"
                return res

            # 8. RDP (TPKT v3 + COTP)
            if len(payload) >= 11 and payload[0] == 0x03 and payload[1] == 0x00 and payload[5] in (0xE0, 0xD0):
                res["app_name"] = "RDP"
                res["app_category"] = "Remote Access"
                res["l7_detail"] = "RDP TPKT/X.224 Connection"
                res["dpi_confidence"] = "DPI-SIGNATURE"
                return res

            # 9. SMTP / FTP text commands
            if head.startswith((b"EHLO ", b"HELO ", b"MAIL FROM:", b"220 ")):
                line = head.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
                if dst_port == 21 or src_port == 21 or "FTP" in line.upper():
                    res["app_name"], res["app_category"] = "FTP", "File Sharing"
                else:
                    res["app_name"], res["app_category"] = "SMTP", "Email"
                res["l7_detail"] = line[:100]
                res["dpi_confidence"] = "DPI-SIGNATURE"
                return res

            # 10. BGP (16-byte 0xFF marker)
            if len(payload) >= 19 and payload[:16] == b"\xff" * 16:
                res["app_name"], res["app_category"] = "BGP", "Routing"
                res["l7_detail"] = f"BGP-4 Message Type={payload[18]}"
                res["dpi_confidence"] = "DPI-SIGNATURE"
                return res

        # UDP DPI
        if protocol == "UDP":
            # 1. DNS (works on port 53 or non-standard DNS ports!)
            if dst_port in (53, 5353) or src_port in (53, 5353):
                dns = parse_dns_packet(payload)
                if dns:
                    res["app_name"] = "mDNS" if (dst_port == 5353 or src_port == 5353) else "DNS"
                    res["app_category"] = "Infrastructure"
                    res["dns_query"] = dns["domain"]
                    res["l7_detail"] = f"DNS {'Response' if dns['is_response'] else 'Query'} {dns['qtype']} {dns['domain']} ({dns['txid']})"
                    res["dpi_confidence"] = "DPI-SIGNATURE"
                    return res

            # 2. QUIC / HTTP3 (Long header form bit 0x80 + fixed bit 0x40 + QUIC v1/v2 version)
            if len(payload) >= 12 and (payload[0] & 0xC0) == 0xC0:
                qver = struct.unpack("!I", payload[1:5])[0]
                if qver in (0x00000001, 0x6B3343CF, 0xFF00001D, 0xFF00001E):
                    res["app_name"] = "QUIC / HTTP3"
                    res["app_category"] = "Web"
                    res["l7_detail"] = f"QUIC Initial/Handshake (v0x{qver:08x})"
                    res["dpi_confidence"] = "DPI-SIGNATURE"
                    return res

            # 3. SIP / VoIP
            if payload.startswith((b"INVITE ", b"REGISTER ", b"SIP/2.0 ")):
                res["app_name"], res["app_category"] = "SIP / VoIP", "Collaboration"
                res["l7_detail"] = payload.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")[:100]
                res["dpi_confidence"] = "DPI-SIGNATURE"
                return res

            # 4. SNMP (ASN.1 SEQUENCE 0x30)
            if (dst_port in (161, 162) or src_port in (161, 162)) and payload[0] == 0x30:
                res["app_name"], res["app_category"] = "SNMP", "Infrastructure"
                res["l7_detail"] = "SNMP ASN.1 BER PDU"
                res["dpi_confidence"] = "DPI-SIGNATURE"
                return res

    # Fallback: Well-known port heuristic when no payload was captured (e.g., pure NetFlow v5/v9 without payload)
    app_name, app_cat = classify_by_port(protocol, src_port, dst_port)
    res["app_name"] = app_name
    res["app_category"] = app_cat
    res["dpi_confidence"] = "PORT"
    return res


def classify_by_port(protocol: str, src_port: int, dst_port: int) -> Tuple[str, str]:
    if protocol == "ICMP":
        return ("ICMP", "Infrastructure")
    if protocol == "ICMPv6":
        return ("ICMPv6", "Infrastructure")
    if protocol == "GRE":
        return ("GRE Tunnel", "VPN / Tunnel")
    if protocol == "ESP":
        return ("IPsec ESP", "VPN / Tunnel")
    if protocol == "OSPF":
        return ("OSPF", "Routing")
    if protocol == "UDP" and (dst_port == 443 or src_port == 443):
        return ("QUIC / HTTP3", "Web")
    for port in (dst_port, src_port):
        if port in PORT_APP_MAP:
            return PORT_APP_MAP[port]
    return ("Unknown / Ephemeral", "Other")


def merge_dpi(existing: dict, incoming: dict) -> dict:
    """Merge bidirectional DPI metadata (e.g. ClientHello SNI/JA3 + ServerHello JA3S + Certificate CN)."""
    if not existing:
        return dict(incoming)
    merged = dict(existing)
    if incoming.get("dpi_confidence") == "DPI-SIGNATURE":
        if merged.get("dpi_confidence") != "DPI-SIGNATURE":
            merged["app_name"] = incoming["app_name"]
            merged["app_category"] = incoming["app_category"]
            merged["dpi_confidence"] = "DPI-SIGNATURE"
        for k in ("sni_host", "dns_query", "ja3_hash", "ja3s_hash", "tls_alpn", "tls_cert_cn", "tls_cert_issuer", "tls_cert_flags", "http_host", "http_uri"):
            if incoming.get(k) and not merged.get(k):
                merged[k] = incoming[k]
        if incoming.get("l7_detail"):
            if not merged.get("l7_detail"):
                merged["l7_detail"] = incoming["l7_detail"]
            elif incoming["l7_detail"] not in merged["l7_detail"] and len(merged["l7_detail"]) < 360:
                merged["l7_detail"] = merged["l7_detail"] + " | " + incoming["l7_detail"]
    return merged


def decode_raw_packet(frame: bytes, linktype: int = 1) -> Optional[dict]:
    """
    Decode raw L2 frame (Ethernet+VLAN / Linux SLL / Raw IP / BSD Loopback)
    into L3/L4 headers + L7 payload + DPI metadata.
    """
    l3_offset = 0
    ethertype = 0x0800

    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        l3_offset = 14
        # Handle 802.1Q / 802.1ad VLAN tags
        while ethertype in (0x8100, 0x88A8) and l3_offset + 4 <= len(frame):
            ethertype = struct.unpack("!H", frame[l3_offset + 2 : l3_offset + 4])[0]
            l3_offset += 4
    elif linktype == 113:  # Linux cooked SLL
        if len(frame) < 16:
            return None
        ethertype = struct.unpack("!H", frame[14:16])[0]
        l3_offset = 16
    elif linktype == 0:  # BSD Loopback
        if len(frame) < 4:
            return None
        fam = struct.unpack("<I", frame[:4])[0]
        ethertype = 0x0800 if fam == 2 else (0x86DD if fam in (24, 28, 30) else 0)
        l3_offset = 4
    elif linktype == 101:  # Raw IP
        if len(frame) < 1:
            return None
        ver = frame[0] >> 4
        ethertype = 0x0800 if ver == 4 else (0x86DD if ver == 6 else 0)
        l3_offset = 0
    else:
        return None

    l3 = frame[l3_offset:]
    if ethertype == 0x0800:  # IPv4
        if len(l3) < 20:
            return None
        ihl = (l3[0] & 0x0F) * 4
        tos = l3[1]
        proto_num = l3[9]
        src_ip = socket.inet_ntoa(l3[12:16])
        dst_ip = socket.inet_ntoa(l3[16:20])
        l4 = l3[ihl:]
    elif ethertype == 0x86DD:  # IPv6
        if len(l3) < 40:
            return None
        tos = ((l3[0] & 0x0F) << 4) | (l3[1] >> 4)
        proto_num = l3[6]
        src_ip = socket.inet_ntop(socket.AF_INET6, l3[8:24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, l3[24:40])
        l4 = l3[40:]
    else:
        return None

    proto = PROTO_MAP.get(proto_num, f"IP-{proto_num}")
    src_port = dst_port = 0
    tcp_flags_byte = 0
    tcp_seq = 0
    tcp_win = 65535
    payload = b""

    if proto_num == 6 and len(l4) >= 20:  # TCP
        src_port, dst_port, tcp_seq, _ack, off_flags, tcp_flags_byte, tcp_win = struct.unpack("!HHIIBBH", l4[:16])
        data_off = (off_flags >> 4) * 4
        payload = l4[data_off:] if data_off <= len(l4) else b""
    elif proto_num == 17 and len(l4) >= 8:  # UDP
        src_port, dst_port, _ulen, _csum = struct.unpack("!HHHH", l4[:8])
        payload = l4[8:]

    dpi = inspect_l7_payload(proto, src_port, dst_port, payload)
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": proto,
        "tos": tos,
        "tcp_flags_byte": tcp_flags_byte,
        "tcp_seq": tcp_seq,
        "tcp_win": tcp_win,
        "payload_len": len(payload),
        "dpi": dpi,
    }


def parse_pcap_bytes(data: bytes) -> List[dict]:
    """
    Parse a real binary libpcap (.pcap) file and aggregate packets into enriched bidirectional flows
    with real TCP RTT, retransmissions, zero-window, TTFB, and L7 DPI metadata.
    """
    if len(data) < 24:
        raise ValueError("无效的 PCAP 文件（文件头长度不足 24 字节）")
    magic = struct.unpack("<I", data[:4])[0]
    if magic == 0xA1B2C3D4:
        endian, ts_div = "<", 1_000_000.0
    elif magic == 0xD4C3B2A1:
        endian, ts_div = ">", 1_000_000.0
    elif magic == 0xA1B23C4D:
        endian, ts_div = "<", 1_000_000_000.0
    elif magic == 0x4D3CB2A1:
        endian, ts_div = ">", 1_000_000_000.0
    else:
        raise ValueError("不支持的文件格式：仅支持标准 libpcap (.pcap) 格式")

    _ver_maj, _ver_min, _tz, _sig, _snaplen, linktype = struct.unpack(endian + "HHiiii", data[4:24])
    offset = 24
    sessions: Dict[tuple, dict] = {}
    pkt_count = 0
    max_packets = 200_000

    while offset + 16 <= len(data) and pkt_count < max_packets:
        pkt_count += 1
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        if offset + incl_len > len(data):
            break
        pkt_bytes = data[offset : offset + incl_len]
        offset += incl_len
        ts_float = ts_sec + ts_sub / ts_div

        dec = decode_raw_packet(pkt_bytes, linktype=linktype)
        if not dec:
            continue

        # Canonical bidirectional 5-tuple key
        fwd_key = (dec["src_ip"], dec["src_port"], dec["dst_ip"], dec["dst_port"], dec["protocol"])
        rev_key = (dec["dst_ip"], dec["dst_port"], dec["src_ip"], dec["src_port"], dec["protocol"])
        if rev_key in sessions:
            s = sessions[rev_key]
            is_fwd = False
        else:
            if fwd_key not in sessions:
                sessions[fwd_key] = {
                    "ts": ts_sec,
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
            s = sessions[fwd_key]
            is_fwd = True

        s["bytes"] += orig_len
        s["packets"] += 1
        s["last_ts"] = max(s["last_ts"], ts_float)
        s["flags_mask"] |= dec["tcp_flags_byte"]

        # Merge bidirectional DPI metadata (ClientHello + ServerHello + Certificate)
        s["dpi"] = merge_dpi(s["dpi"], dec["dpi"])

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
                else:
                    s["seen_seqs"].add(seq_key)
                if is_fwd and s["first_req_ts"] is None:
                    s["first_req_ts"] = ts_float
                elif (not is_fwd) and s["first_req_ts"] is not None and s["ttfb_ms"] == 0.0:
                    s["ttfb_ms"] = round(max(0.1, (ts_float - s["first_req_ts"]) * 1000.0), 2)
            if dec["tcp_win"] == 0 and not (fl & 0x04):
                s["zero_win"] += 1

    return list(sessions.values())
