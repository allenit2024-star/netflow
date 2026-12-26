#!/usr/bin/env bash
# ==============================================================================
# Allenit流量分析系统 - 生产环境一键安装与运维管理脚本
# 兼容: Ubuntu / Debian / CentOS / RHEL / Rocky / Alma / openEuler(欧拉) /
#       KylinOS(银河麒麟) / UOS(统信) / AnolisOS(龙蜥) / OpenCloudOS / Alpine
# 架构: x86_64 (amd64) / aarch64 (arm64 / 鲲鹏 / 飞腾) / armv7l / loongarch64 / riscv64
# 版权所有: Allenit信息小站 (https://allenit.top)
# ==============================================================================

set -o pipefail

APP_NAME="allenit-netflow"
DISPLAY_NAME="Allenit流量分析系统"
VERSION="v1.2"
GITHUB_REPO="allenit2024-star/netflow"
RELEASE_TAR="allenit-netflow-${VERSION}.tar.gz"
RELEASE_URL="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}/${RELEASE_TAR}"
REPO_ARCHIVE_URL="https://github.com/${GITHUB_REPO}/archive/refs/heads/main.tar.gz"

INSTALL_DIR="/opt/allenit-netflow"
DATA_DIR="/var/lib/allenit-netflow"
CONF_DIR="/etc/allenit-netflow"
LOG_DIR="/var/log/allenit-netflow"
ENV_FILE="${CONF_DIR}/env"
SERVICE_FILE="/etc/systemd/system/${APP_NAME}.service"
PID_FILE="/var/run/${APP_NAME}.pid"
SHORTCUT_BIN="/usr/local/bin/allenit-netflow"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[INFO]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()   { echo -e "${RED}[ERROR]${NC} $*"; }

require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        log_err "请使用 root 权限运行此脚本（例如: sudo bash $0）"
        exit 1
    fi
}

detect_env() {
    ARCH="$(uname -m)"
    OS_ID="unknown"
    OS_NAME="Linux"
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_NAME="${PRETTY_NAME:-${NAME:-Linux}}"
    elif [[ -f /etc/kylin-release ]]; then
        OS_ID="kylin"
        OS_NAME="$(cat /etc/kylin-release)"
    elif [[ -f /etc/redhat-release ]]; then
        OS_ID="rhel"
        OS_NAME="$(cat /etc/redhat-release)"
    fi

    if command -v apt-get >/dev/null 2>&1; then
        PKG_MGR="apt"
    elif command -v dnf >/dev/null 2>&1; then
        PKG_MGR="dnf"
    elif command -v yum >/dev/null 2>&1; then
        PKG_MGR="yum"
    elif command -v zypper >/dev/null 2>&1; then
        PKG_MGR="zypper"
    elif command -v apk >/dev/null 2>&1; then
        PKG_MGR="apk"
    else
        PKG_MGR="unknown"
    fi

    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        INIT_SYS="systemd"
    else
        INIT_SYS="nohup"
    fi
}

ensure_dependencies() {
    log_info "检测系统运行环境: ${OS_NAME} (${ARCH}) | 包管理器: ${PKG_MGR}"
    local need_py=0
    if ! command -v python3 >/dev/null 2>&1; then
        need_py=1
    else
        if ! python3 -c "import sqlite3, json, http.server" >/dev/null 2>&1; then
            need_py=1
        fi
    fi

    if [[ "${need_py}" -eq 1 ]] || ! command -v tar >/dev/null 2>&1; then
        log_info "正在安装基础依赖 (python3 / sqlite3 / curl / tar)..."
        case "${PKG_MGR}" in
            apt)
                apt-get update -y
                apt-get install -y python3 python3-minimal libsqlite3-0 curl tar ca-certificates
                ;;
            dnf)
                dnf install -y python3 sqlite-libs curl tar ca-certificates
                ;;
            yum)
                yum install -y python3 sqlite curl tar ca-certificates
                ;;
            zypper)
                zypper --non-interactive install python3 sqlite3 curl tar ca-certificates
                ;;
            apk)
                apk add --no-cache python3 py3-sqlite3 sqlite-libs curl tar ca-certificates bash
                ;;
            *)
                log_err "未识别包管理器，请手动安装 python3 (>=3.7, 含 sqlite3 模块)、curl 和 tar"
                return 1
                ;;
        esac
    fi

    if ! python3 -c "import sys, sqlite3; assert sys.version_info >= (3, 7)" >/dev/null 2>&1; then
        log_err "需要 Python 3.7+ 且包含 sqlite3 标准库，当前版本: $(python3 --version 2>&1)"
        return 1
    fi
    log_ok "运行环境校验通过: $(python3 --version) | SQLite3 $(python3 -c 'import sqlite3; print(sqlite3.sqlite_version)')"
}

load_env_defaults() {
    NETFLOW_PORT=8080
    NETFLOW_UDP_PORT=2055
    NETFLOW_SFLOW_PORT=6343
    NETFLOW_DB_PATH="${DATA_DIR}/netflow.db"
    NETFLOW_CORS_ORIGIN=""
    if [[ -f "${ENV_FILE}" ]]; then
        # shellcheck disable=SC1090
        . "${ENV_FILE}"
    fi
}

configure_firewall() {
    local http_p="${1:-8080}"
    local nf_p="${2:-2055}"
    local sf_p="${3:-6343}"
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        log_info "配置 firewalld 放行端口: ${http_p}/tcp, ${nf_p}/udp, ${sf_p}/udp"
        firewall-cmd --permanent --add-port="${http_p}/tcp" >/dev/null 2>&1 || true
        firewall-cmd --permanent --add-port="${nf_p}/udp" >/dev/null 2>&1 || true
        firewall-cmd --permanent --add-port="${sf_p}/udp" >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
    elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "active"; then
        log_info "配置 UFW 放行端口: ${http_p}/tcp, ${nf_p}/udp, ${sf_p}/udp"
        ufw allow "${http_p}/tcp" >/dev/null 2>&1 || true
        ufw allow "${nf_p}/udp" >/dev/null 2>&1 || true
        ufw allow "${sf_p}/udp" >/dev/null 2>&1 || true
    fi
}

fetch_and_extract() {
    local target_dir="$1"
    local local_pkg="$2"
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    local pkg_path=""

    # 1. Check explicit local package or same-directory package
    if [[ -n "${local_pkg}" && -f "${local_pkg}" ]]; then
        pkg_path="${local_pkg}"
        log_info "使用指定离线安装包: ${pkg_path}"
    elif [[ -f "./${RELEASE_TAR}" ]]; then
        pkg_path="./${RELEASE_TAR}"
        log_info "检测到当前目录离线安装包: ${pkg_path}"
    elif [[ -d "./backend" && -d "./frontend" ]]; then
        log_info "检测到本地源码目录，直接部署当前目录文件..."
        mkdir -p "${target_dir}"
        cp -rf ./backend ./frontend ./README.md ./install.sh "${target_dir}/"
        [[ -f ./LICENSE ]] && cp -f ./LICENSE "${target_dir}/"
        [[ -f ./VERSION ]] && cp -f ./VERSION "${target_dir}/"
        rm -rf "${tmp_dir}"
        return 0
    else
        pkg_path="${tmp_dir}/${RELEASE_TAR}"
        log_info "正在从 GitHub Release 下载安装包 (${VERSION})..."
        if command -v curl >/dev/null 2>&1; then
            if ! curl -fSL --connect-timeout 15 --retry 2 "${RELEASE_URL}" -o "${pkg_path}"; then
                log_warn "Release 下载失败，尝试下载主分支源码归档..."
                curl -fSL --connect-timeout 15 --retry 2 "${REPO_ARCHIVE_URL}" -o "${pkg_path}" || {
                    log_err "下载失败，请检查网络连接或手动下载 ${RELEASE_TAR} 至当前目录后重试"
                    rm -rf "${tmp_dir}"
                    return 1
                }
            fi
        elif command -v wget >/dev/null 2>&1; then
            wget -O "${pkg_path}" "${RELEASE_URL}" || wget -O "${pkg_path}" "${REPO_ARCHIVE_URL}" || {
                log_err "下载失败"
                rm -rf "${tmp_dir}"
                return 1
            }
        else
            log_err "未找到 curl 或 wget，无法在线下载"
            rm -rf "${tmp_dir}"
            return 1
        fi
    fi

    log_info "正在解压安装包..."
    mkdir -p "${tmp_dir}/extract"
    if ! tar -xzf "${pkg_path}" -C "${tmp_dir}/extract"; then
        log_err "解压安装包失败: ${pkg_path}"
        rm -rf "${tmp_dir}"
        return 1
    fi

    # Locate extracted root containing backend/ and frontend/
    local src_root=""
    if [[ -d "${tmp_dir}/extract/backend" ]]; then
        src_root="${tmp_dir}/extract"
    else
        src_root="$(find "${tmp_dir}/extract" -maxdepth 2 -type d -name backend | head -n 1 | xargs -r dirname)"
    fi

    if [[ -z "${src_root}" || ! -d "${src_root}/backend" || ! -d "${src_root}/frontend" ]]; then
        log_err "安装包结构异常，未找到 backend/ 与 frontend/ 目录"
        rm -rf "${tmp_dir}"
        return 1
    fi

    mkdir -p "${target_dir}"
    rm -rf "${target_dir}/backend" "${target_dir}/frontend"
    cp -rf "${src_root}/backend" "${src_root}/frontend" "${target_dir}/"
    [[ -f "${src_root}/README.md" ]] && cp -f "${src_root}/README.md" "${target_dir}/"
    [[ -f "${src_root}/LICENSE" ]] && cp -f "${src_root}/LICENSE" "${target_dir}/"
    [[ -f "${src_root}/VERSION" ]] && cp -f "${src_root}/VERSION" "${target_dir}/"
    [[ -f "${src_root}/install.sh" ]] && cp -f "${src_root}/install.sh" "${target_dir}/install.sh"

    rm -rf "${tmp_dir}"
    return 0
}

write_systemd_service() {
    if [[ "${INIT_SYS}" != "systemd" ]]; then
        return 0
    fi
    cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Allenit Traffic Analysis System (NTA/NDR/NPMD)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=/usr/bin/env python3 ${INSTALL_DIR}/backend/server.py
Restart=always
RestartSec=3
LimitNOFILE=65535
StandardOutput=append:${LOG_DIR}/server.log
StandardError=append:${LOG_DIR}/server.log

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "${APP_NAME}" >/dev/null 2>&1 || true
}

start_service() {
    load_env_defaults
    mkdir -p "${DATA_DIR}" "${LOG_DIR}"
    if [[ "${INIT_SYS}" == "systemd" ]]; then
        systemctl start "${APP_NAME}"
        sleep 1
        if systemctl is-active --quiet "${APP_NAME}"; then
            log_ok "${DISPLAY_NAME} 已通过 systemd 启动"
        else
            log_err "服务启动失败，请查看日志: journalctl -u ${APP_NAME} -n 50"
            return 1
        fi
    else
        stop_service >/dev/null 2>&1 || true
        set -a
        # shellcheck disable=SC1090
        [[ -f "${ENV_FILE}" ]] && . "${ENV_FILE}"
        set +a
        nohup python3 "${INSTALL_DIR}/backend/server.py" >> "${LOG_DIR}/server.log" 2>&1 &
        echo $! > "${PID_FILE}"
        sleep 1
        if kill -0 "$(cat "${PID_FILE}" 2>/dev/null)" 2>/dev/null; then
            log_ok "${DISPLAY_NAME} 已在后台启动 (PID: $(cat "${PID_FILE}"))"
        else
            log_err "后台启动失败，请查看 ${LOG_DIR}/server.log"
            return 1
        fi
    fi
}

stop_service() {
    if [[ "${INIT_SYS}" == "systemd" ]]; then
        systemctl stop "${APP_NAME}" 2>/dev/null || true
    else
        if [[ -f "${PID_FILE}" ]]; then
            local pid
            pid="$(cat "${PID_FILE}")"
            kill "${pid}" 2>/dev/null || true
            rm -f "${PID_FILE}"
        fi
        pkill -f "${INSTALL_DIR}/backend/server.py" 2>/dev/null || true
    fi
    log_ok "${DISPLAY_NAME} 已停止"
}

restart_service() {
    log_info "正在重启 ${DISPLAY_NAME}..."
    if [[ "${INIT_SYS}" == "systemd" ]]; then
        systemctl restart "${APP_NAME}"
        sleep 1
        if systemctl is-active --quiet "${APP_NAME}"; then
            log_ok "服务重启成功"
        else
            log_err "服务重启失败，请查看日志"
        fi
    else
        stop_service
        start_service
    fi
}

do_install() {
    require_root
    ensure_dependencies || return 1

    if [[ -d "${INSTALL_DIR}/backend" ]]; then
        log_warn "检测到已安装 ${DISPLAY_NAME} (${INSTALL_DIR})，如需保留数据更新请使用菜单「2. 一键升级」"
        read -rp "是否继续覆盖安装？[y/N]: " ans
        [[ "${ans}" =~ ^[Yy]$ ]] || return 0
    fi

    read -rp "请输入 Web 管理端口 [默认 8080]: " in_http
    read -rp "请输入 NetFlow v5/v9/IPFIX UDP 端口 [默认 2055]: " in_nf
    read -rp "请输入 sFlow v5 UDP 端口 [默认 6343]: " in_sf
    local http_p="${in_http:-8080}"
    local nf_p="${in_nf:-2055}"
    local sf_p="${in_sf:-6343}"

    mkdir -p "${INSTALL_DIR}" "${DATA_DIR}" "${CONF_DIR}" "${LOG_DIR}"
    fetch_and_extract "${INSTALL_DIR}" "${LOCAL_PACKAGE:-}" || return 1

    cat > "${ENV_FILE}" <<EOF
NETFLOW_PORT=${http_p}
NETFLOW_UDP_PORT=${nf_p}
NETFLOW_SFLOW_PORT=${sf_p}
NETFLOW_DB_PATH=${DATA_DIR}/netflow.db
NETFLOW_CAPTURE_IFACES=
NETFLOW_CORS_ORIGIN=
EOF
    chmod 600 "${ENV_FILE}"

    # Install shortcut command
    if [[ -f "${INSTALL_DIR}/install.sh" ]]; then
        chmod +x "${INSTALL_DIR}/install.sh"
        ln -sf "${INSTALL_DIR}/install.sh" "${SHORTCUT_BIN}"
    fi

    write_systemd_service
    configure_firewall "${http_p}" "${nf_p}" "${sf_p}"
    start_service || return 1

    local host_ip
    host_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    host_ip="${host_ip:-127.0.0.1}"

    echo ""
    echo -e "${GREEN}==============================================================${NC}"
    echo -e "${BOLD}  ${DISPLAY_NAME} (${VERSION}) 安装成功！${NC}"
    echo -e "${GREEN}==============================================================${NC}"
    echo -e "  Web 控制台地址 : ${CYAN}http://${host_ip}:${http_p}${NC}"
    echo -e "  默认管理员账号 : ${YELLOW}admin${NC}  初始密码: ${YELLOW}admin123${NC} (登录后请立即修改)"
    echo -e "  NetFlow/IPFIX  : ${CYAN}UDP ${nf_p}${NC} (v5 / v9 / IPFIX / NBAR2)"
    echo -e "  sFlow v5 (DPI) : ${CYAN}UDP ${sf_p}${NC}"
    echo -e "  SQLite3 数据库 : ${DATA_DIR}/netflow.db"
    echo -e "  运维管理快捷命令: ${GREEN}allenit-netflow${NC}"
    echo -e "${GREEN}==============================================================${NC}"
}

do_upgrade() {
    require_root
    if [[ ! -d "${INSTALL_DIR}/backend" ]]; then
        log_err "未检测到已安装目录 ${INSTALL_DIR}，请先执行「1. 一键安装」"
        return 1
    fi
    ensure_dependencies || return 1
    load_env_defaults

    local ts
    ts="$(date +%Y%m%d%H%M%S)"
    local bak_dir="${INSTALL_DIR}.bak.${ts}"
    log_info "正在备份当前程序至 ${bak_dir} (绝不覆盖已有数据库 ${NETFLOW_DB_PATH} 与配置 ${ENV_FILE})..."
    cp -a "${INSTALL_DIR}" "${bak_dir}"

    # Hot-backup SQLite3 database before upgrade without modifying original data
    if [[ -f "${NETFLOW_DB_PATH}" ]]; then
        mkdir -p "${DATA_DIR}/backups"
        local db_bak="${DATA_DIR}/backups/netflow_${ts}.db"
        python3 -c "import sqlite3; src=sqlite3.connect('${NETFLOW_DB_PATH}'); dst=sqlite3.connect('${db_bak}'); src.backup(dst); dst.close(); src.close()" 2>/dev/null || cp -f "${NETFLOW_DB_PATH}" "${db_bak}"
        log_ok "已自动热备份现有数据库至: ${db_bak}"
    fi

    stop_service
    if fetch_and_extract "${INSTALL_DIR}" "${LOCAL_PACKAGE:-}"; then
        chmod +x "${INSTALL_DIR}/install.sh" 2>/dev/null || true
        write_systemd_service
        start_service
        log_ok "${DISPLAY_NAME} 升级完成！已有数据库 (${NETFLOW_DB_PATH}) 与环境配置 (${ENV_FILE}) 完整保留，未被覆盖。"
    else
        log_err "升级失败，正在回滚至备份版本..."
        rm -rf "${INSTALL_DIR}"
        mv "${bak_dir}" "${INSTALL_DIR}"
        start_service
    fi
}

do_status() {
    load_env_defaults
    echo ""
    echo -e "${BOLD}--- ${DISPLAY_NAME} 运行状态 ---${NC}"
    echo -e "操作系统 / 架构 : ${OS_NAME} (${ARCH})"
    echo -e "安装目录 / 版本 : ${INSTALL_DIR} ($(cat "${INSTALL_DIR}/VERSION" 2>/dev/null || echo '未安装'))"
    echo -e "配置文件        : ${ENV_FILE}"
    echo -e "监听端口配置    : HTTP=${NETFLOW_PORT} | NetFlow/IPFIX UDP=${NETFLOW_UDP_PORT} | sFlow UDP=${NETFLOW_SFLOW_PORT}"

    if [[ -f "${NETFLOW_DB_PATH}" ]]; then
        local db_sz
        db_sz="$(du -h "${NETFLOW_DB_PATH}" 2>/dev/null | awk '{print $1}')"
        echo -e "SQLite3 数据库  : ${NETFLOW_DB_PATH} (${db_sz})"
    else
        echo -e "SQLite3 数据库  : ${NETFLOW_DB_PATH} (尚未初始化)"
    fi

    if [[ "${INIT_SYS}" == "systemd" ]]; then
        if systemctl is-active --quiet "${APP_NAME}" 2>/dev/null; then
            echo -e "服务状态        : ${GREEN}运行中 (active)${NC}"
            systemctl status "${APP_NAME}" --no-pager -l | head -n 12
        else
            echo -e "服务状态        : ${RED}未运行 (inactive)${NC}"
        fi
    else
        if [[ -f "${PID_FILE}" ]] && kill -0 "$(cat "${PID_FILE}")" 2>/dev/null; then
            echo -e "服务状态        : ${GREEN}运行中 (PID: $(cat "${PID_FILE}"))${NC}"
        else
            echo -e "服务状态        : ${RED}未运行${NC}"
        fi
    fi
}

do_reset_password() {
    require_root
    load_env_defaults
    if [[ ! -f "${INSTALL_DIR}/backend/db.py" ]]; then
        log_err "未找到程序目录 ${INSTALL_DIR}"
        return 1
    fi
    read -rsp "请输入新的 admin 管理员密码 (至少 6 位): " new_pw1
    echo ""
    read -rsp "请再次确认新密码: " new_pw2
    echo ""
    if [[ "${new_pw1}" != "${new_pw2}" ]]; then
        log_err "两次输入的密码不一致"
        return 1
    fi
    if [[ "${#new_pw1}" -lt 6 ]]; then
        log_err "密码长度不能少于 6 位"
        return 1
    fi

    NETFLOW_DB_PATH="${NETFLOW_DB_PATH}" NEW_ADMIN_PW="${new_pw1}" python3 - <<PYEOF
import os, sys, time
sys.path.insert(0, "${INSTALL_DIR}/backend")
from db import init_db, db_write, hash_password
init_db()
pw = os.environ["NEW_ADMIN_PW"]
h = hash_password(pw)
now = int(time.time())
with db_write() as conn:
    cur = conn.execute("UPDATE users SET password_hash = ? WHERE username = 'admin'", (h,))
    if cur.rowcount == 0:
        conn.execute(
            "INSERT INTO users (username, password_hash, display_name, role, department, created_at) VALUES ('admin', ?, '系统管理员', 'admin', '网络与安全部', ?)",
            (h, now),
        )
    conn.execute("DELETE FROM sessions WHERE username = 'admin'")
print("OK")
PYEOF
    if [[ $? -eq 0 ]]; then
        log_ok "管理员 (admin) 密码已重置，旧会话已全部失效"
    else
        log_err "密码重置失败"
    fi
}

do_view_logs() {
    echo -e "${CYAN}按 Ctrl+C 退出日志查看并返回菜单...${NC}"
    sleep 1
    if [[ -f "${LOG_DIR}/server.log" ]]; then
        tail -n 100 -f "${LOG_DIR}/server.log"
    elif [[ "${INIT_SYS}" == "systemd" ]]; then
        journalctl -u "${APP_NAME}" -n 100 -f
    else
        log_warn "尚未生成日志文件: ${LOG_DIR}/server.log"
    fi
}

do_uninstall() {
    require_root
    echo -e "${RED}警告：即将卸载 ${DISPLAY_NAME}${NC}"
    read -rp "确认卸载吗？[y/N]: " confirm
    [[ "${confirm}" =~ ^[Yy]$ ]] || return 0

    stop_service
    if [[ "${INIT_SYS}" == "systemd" ]]; then
        systemctl disable "${APP_NAME}" >/dev/null 2>&1 || true
        rm -f "${SERVICE_FILE}"
        systemctl daemon-reload
    fi
    rm -rf "${INSTALL_DIR}" "${SHORTCUT_BIN}" "${PID_FILE}"

    read -rp "是否同时删除 SQLite3 数据库与配置/日志目录 (${DATA_DIR}, ${CONF_DIR}, ${LOG_DIR})？[y/N]: " del_data
    if [[ "${del_data}" =~ ^[Yy]$ ]]; then
        rm -rf "${DATA_DIR}" "${CONF_DIR}" "${LOG_DIR}"
        log_ok "已彻底卸载程序及所有数据文件"
    else
        log_ok "已卸载程序，数据文件已保留在 ${DATA_DIR}"
    fi
}

show_menu() {
    clear 2>/dev/null || true
    echo -e "${CYAN}==============================================================${NC}"
    echo -e "${BOLD}         ${DISPLAY_NAME} 运维管理控制台 (${VERSION})${NC}"
    echo -e "${CYAN}==============================================================${NC}"
    echo -e "  系统: ${OS_NAME} | 架构: ${ARCH} | 引擎: ${INIT_SYS}"
    echo -e "${CYAN}--------------------------------------------------------------${NC}"
    echo -e "  ${GREEN}1.${NC} 一键安装流量分析系统"
    echo -e "  ${GREEN}2.${NC} 一键升级流量分析系统"
    echo -e "  ${GREEN}3.${NC} 管理服务状态"
    echo -e "  ${GREEN}4.${NC} 重启服务"
    echo -e "  ${GREEN}5.${NC} 停止服务"
    echo -e "  ${GREEN}6.${NC} 重置管理员密码"
    echo -e "  ${GREEN}7.${NC} 查看日志"
    echo -e "  ${RED}8.${NC} 卸载系统"
    echo -e "  ${YELLOW}0.${NC} 退出"
    echo -e "${CYAN}--------------------------------------------------------------${NC}"
    echo -e "  版权所有: Allenit信息小站 (https://allenit.top)"
    echo -e "${CYAN}==============================================================${NC}"
}

main() {
    detect_env
    LOCAL_PACKAGE=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --package|-p)
                LOCAL_PACKAGE="$2"
                shift 2
                ;;
            install)   do_install; exit $? ;;
            upgrade)   do_upgrade; exit $? ;;
            status)    do_status; exit $? ;;
            restart)   require_root; restart_service; exit $? ;;
            stop)      require_root; stop_service; exit $? ;;
            reset-pwd) do_reset_password; exit $? ;;
            logs)      do_view_logs; exit $? ;;
            uninstall) do_uninstall; exit $? ;;
            *) shift ;;
        esac
    done

    while true; do
        show_menu
        read -rp "请输入操作编号 [0-8]: " choice
        case "${choice}" in
            1) do_install ;;
            2) do_upgrade ;;
            3) do_status ;;
            4) require_root && restart_service ;;
            5) require_root && stop_service ;;
            6) do_reset_password ;;
            7) do_view_logs ;;
            8) do_uninstall ;;
            0) echo "已退出。"; exit 0 ;;
            *) log_warn "无效选项，请输入 0-8" ;;
        esac
        echo ""
        read -rp "按回车键返回主菜单..." _
    done
}

main "$@"
