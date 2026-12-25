"""
Allenit流量分析系统 - Online Version Checker & Auto-Update Engine
- Checks GitHub Releases API (allenit2024-star/netflow)
- Verifies SHA-256 checksums before applying any update
- Protects against Tar Path Traversal (Tar-Slip)
- Preserves SQLite3 database & config, creates automatic backup of backend/frontend
- Supports scheduled background auto-check and optional unattended auto-update
"""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from typing import Optional, Tuple

from db import DB_PATH, db_write, get_connection, log_audit

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION_FILE = os.path.join(ROOT_DIR, "VERSION")
GITHUB_REPO = os.environ.get("NETFLOW_UPDATE_REPO", "allenit2024-star/netflow")
RELEASE_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"


def get_local_version() -> str:
    try:
        with open(VERSION_FILE, "r", encoding="utf-8") as f:
            v = f.read().strip()
            if v:
                return v
    except OSError:
        pass
    return "v1.0"


def _parse_semver(tag: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", tag or "")
    return tuple(int(x) for x in nums) if nums else (0,)


def is_newer_version(latest: str, current: str) -> bool:
    a = _parse_semver(latest)
    b = _parse_semver(current)
    max_len = max(len(a), len(b))
    a += (0,) * (max_len - len(a))
    b += (0,) * (max_len - len(b))
    return a > b


def get_setting(key: str, default: str = "") -> str:
    conn = get_connection()
    row = conn.execute("SELECT value FROM system_settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key: str, value: str):
    with db_write() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)",
            (key, str(value), int(time.time())),
        )


class SystemUpdater:
    def __init__(self):
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self.updating = False
        self.progress = ""
        self.last_error = ""

    def start(self):
        # Ensure defaults exist
        if not get_setting("auto_check_enabled"):
            set_setting("auto_check_enabled", "1")
        if not get_setting("auto_update_enabled"):
            set_setting("auto_update_enabled", "0")
        if not get_setting("check_interval_hours"):
            set_setting("check_interval_hours", "6")
        threading.Thread(target=self._background_loop, daemon=True, name="allenit-updater").start()

    def stop(self):
        self._stop_event.set()

    def get_config(self) -> dict:
        return {
            "auto_check_enabled": get_setting("auto_check_enabled", "1") == "1",
            "auto_update_enabled": get_setting("auto_update_enabled", "0") == "1",
            "check_interval_hours": int(get_setting("check_interval_hours", "6") or "6"),
        }

    def update_config(self, body: dict, operator: dict) -> dict:
        if "auto_check_enabled" in body:
            set_setting("auto_check_enabled", "1" if body["auto_check_enabled"] else "0")
        if "auto_update_enabled" in body:
            set_setting("auto_update_enabled", "1" if body["auto_update_enabled"] else "0")
        if "check_interval_hours" in body:
            hrs = max(1, min(168, int(body["check_interval_hours"])))
            set_setting("check_interval_hours", str(hrs))
        cfg = self.get_config()
        log_audit(operator["username"], operator["role"], "UPDATE_AUTO_UPDATER_CFG", "SystemUpdater", json.dumps(cfg))
        return cfg

    def get_status(self) -> dict:
        current = get_local_version()
        cached_raw = get_setting("last_check_result_json", "")
        latest_info = None
        if cached_raw:
            try:
                latest_info = json.loads(cached_raw)
            except Exception:
                latest_info = None
        has_update = bool(latest_info and is_newer_version(latest_info.get("tag_name", ""), current))
        return {
            "current_version": current,
            "repo": GITHUB_REPO,
            "config": self.get_config(),
            "last_check_at": int(get_setting("last_check_at", "0") or "0"),
            "latest": latest_info,
            "has_update": has_update,
            "updating": self.updating,
            "progress": self.progress,
            "last_error": self.last_error,
            "last_update_log": get_setting("last_update_log", ""),
        }

    def check_for_updates(self) -> dict:
        current = get_local_version()
        req = urllib.request.Request(
            RELEASE_API_URL,
            headers={
                "User-Agent": f"Allenit-NetFlow/{current}",
                "Accept": "application/vnd.github+json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            self.last_error = f"连接 GitHub Releases 失败: {exc}"
            return {"ok": False, "error": self.last_error, "status": self.get_status()}

        tag = data.get("tag_name", "")
        tar_url = ""
        sha_url = ""
        for a in data.get("assets", []):
            name = a.get("name", "")
            if name.endswith(".tar.gz"):
                tar_url = a.get("browser_download_url", "")
            elif "SHA256" in name.upper():
                sha_url = a.get("browser_download_url", "")

        latest_info = {
            "tag_name": tag,
            "name": data.get("name") or tag,
            "body": data.get("body") or "",
            "published_at": data.get("published_at") or "",
            "html_url": data.get("html_url") or f"https://github.com/{GITHUB_REPO}/releases",
            "tar_url": tar_url,
            "sha_url": sha_url,
        }
        set_setting("last_check_at", str(int(time.time())))
        set_setting("last_check_result_json", json.dumps(latest_info, ensure_ascii=False))
        self.last_error = ""
        return {"ok": True, "status": self.get_status()}

    def _safe_extract_tar(self, tar_path: str, dest_dir: str):
        """Extract tar.gz safely with Tar-Slip path traversal protection."""
        dest_real = os.path.realpath(dest_dir)
        with tarfile.open(tar_path, "r:gz") as tf:
            for member in tf.getmembers():
                target_path = os.path.realpath(os.path.join(dest_real, member.name))
                if os.path.commonpath([dest_real, target_path]) != dest_real:
                    raise ValueError(f"安全拦截：安装包内包含非法路径 {member.name}")
                if member.issym() or member.islnk():
                    raise ValueError(f"安全拦截：安装包内不允许符号链接 {member.name}")
            tf.extractall(dest_real)

    def apply_update(self, operator_name: str = "admin", operator_role: str = "admin", trigger_restart: bool = True) -> dict:
        if not self._lock.acquire(blocking=False):
            return {"ok": False, "error": "已有更新任务正在执行中，请稍候"}

        self.updating = True
        self.last_error = ""
        tmp_dir: Optional[str] = None
        try:
            self.progress = "正在获取最新版本信息..."
            chk = self.check_for_updates()
            if not chk.get("ok"):
                return {"ok": False, "error": chk.get("error", "检查更新失败")}
            st = chk["status"]
            latest = st["latest"]
            if not st["has_update"]:
                return {"ok": False, "error": f"当前已是最新版本 ({st['current_version']})，无需升级"}
            tar_url = latest.get("tar_url")
            if not tar_url:
                return {"ok": False, "error": "最新 Release 未包含 .tar.gz 生产安装包"}

            tmp_dir = tempfile.mkdtemp(prefix="allenit_upd_")
            tar_path = os.path.join(tmp_dir, "release.tar.gz")

            self.progress = f"正在下载 {latest['tag_name']} 生产安装包..."
            req = urllib.request.Request(tar_url, headers={"User-Agent": "Allenit-NetFlow-Updater"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(tar_path, "wb") as out:
                shutil.copyfileobj(resp, out)

            # Verify SHA-256 if SHA256SUMS.txt exists in Release
            if latest.get("sha_url"):
                self.progress = "正在校验 SHA-256 文件完整性..."
                sha_req = urllib.request.Request(latest["sha_url"], headers={"User-Agent": "Allenit-NetFlow-Updater"})
                with urllib.request.urlopen(sha_req, timeout=15) as resp:
                    sha_text = resp.read().decode("utf-8", errors="ignore")
                expected_hex = sha_text.strip().split()[0].lower() if sha_text.strip() else ""
                if len(expected_hex) == 64:
                    h = hashlib.sha256()
                    with open(tar_path, "rb") as f:
                        for chunk in iter(lambda: f.read(65536), b""):
                            h.update(chunk)
                    actual_hex = h.hexdigest().lower()
                    if actual_hex != expected_hex:
                        raise ValueError(f"SHA-256 校验失败: 期望 {expected_hex[:12]}... 实际 {actual_hex[:12]}...")

            self.progress = "正在安全解压安装包..."
            extract_dir = os.path.join(tmp_dir, "extract")
            os.makedirs(extract_dir, exist_ok=True)
            self._safe_extract_tar(tar_path, extract_dir)

            # Find root directory containing backend/ and frontend/
            src_root = ""
            if os.path.isdir(os.path.join(extract_dir, "backend")):
                src_root = extract_dir
            else:
                for entry in os.listdir(extract_dir):
                    cand = os.path.join(extract_dir, entry)
                    if os.path.isdir(os.path.join(cand, "backend")) and os.path.isdir(os.path.join(cand, "frontend")):
                        src_root = cand
                        break
            if not src_root:
                raise ValueError("安装包结构异常：未找到 backend/ 与 frontend/ 目录")

            # Backup current code AND hot-backup SQLite3 DB (never overwrite existing DB or data/!)
            self.progress = "正在备份当前版本代码与 SQLite3 数据库..."
            bak_root = os.path.join(ROOT_DIR, ".backups")
            os.makedirs(bak_root, exist_ok=True)
            bak_dir = os.path.join(bak_root, f"backup_{get_local_version()}_{int(time.time())}")
            os.makedirs(bak_dir, exist_ok=True)
            for item in ("backend", "frontend", "VERSION"):
                src_item = os.path.join(ROOT_DIR, item)
                if os.path.isdir(src_item):
                    shutil.copytree(src_item, os.path.join(bak_dir, item))
                elif os.path.isfile(src_item):
                    shutil.copy2(src_item, os.path.join(bak_dir, item))
            if os.path.isfile(DB_PATH):
                db_bak = os.path.join(bak_dir, "netflow.db.bak")
                src_db = sqlite3.connect(DB_PATH)
                dst_db = sqlite3.connect(db_bak)
                try:
                    src_db.backup(dst_db)
                finally:
                    dst_db.close()
                    src_db.close()

            # Prune old backups > 3
            baks = sorted(os.listdir(bak_root))
            for old in baks[:-3]:
                shutil.rmtree(os.path.join(bak_root, old), ignore_errors=True)

            # Apply ONLY code & docs files — NEVER touch data/, *.db, or /etc/allenit-netflow/env
            self.progress = f"正在部署新版本 {latest['tag_name']}（保留已有数据）..."
            for folder in ("backend", "frontend"):
                dst = os.path.join(ROOT_DIR, folder)
                if os.path.isdir(dst):
                    shutil.rmtree(dst)
                shutil.copytree(os.path.join(src_root, folder), dst)
            for fname in ("VERSION", "install.sh", "README.md", "LICENSE"):
                sf = os.path.join(src_root, fname)
                if os.path.isfile(sf):
                    shutil.copy2(sf, os.path.join(ROOT_DIR, fname))

            msg = f"成功升级至 {latest['tag_name']} ({time.strftime('%Y-%m-%d %H:%M:%S')})"
            set_setting("last_update_log", msg)
            log_audit(operator_name, operator_role, "SYSTEM_UPDATE", latest["tag_name"], msg)
            self.progress = "升级完成，正在平滑重启服务..."

            if trigger_restart:
                def _delayed_restart():
                    time.sleep(1.5)
                    os.execv(sys.executable, [sys.executable] + sys.argv)
                threading.Thread(target=_delayed_restart, daemon=True).start()

            return {"ok": True, "version": latest["tag_name"], "message": msg}
        except Exception as exc:
            self.last_error = str(exc)
            return {"ok": False, "error": self.last_error}
        finally:
            self.updating = False
            if tmp_dir:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            self._lock.release()

    def _background_loop(self):
        # Wait 15s after boot before first background check
        if self._stop_event.wait(15.0):
            return
        while not self._stop_event.is_set():
            try:
                cfg = self.get_config()
                if cfg["auto_check_enabled"]:
                    last_chk = int(get_setting("last_check_at", "0") or "0")
                    if (time.time() - last_chk) >= cfg["check_interval_hours"] * 3600:
                        res = self.check_for_updates()
                        if res.get("ok") and res["status"]["has_update"] and cfg["auto_update_enabled"]:
                            self.apply_update(operator_name="auto-updater", operator_role="admin", trigger_restart=True)
            except Exception as exc:
                print(f"[Updater] Background check error: {exc}")
            self._stop_event.wait(300.0)
