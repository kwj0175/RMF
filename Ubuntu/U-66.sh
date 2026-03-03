#!/bin/bash
# =========================================================================
# KISA Security Check Script - U-66
# SNMP Service Running Status Check (Detect + Remediate)
# =========================================================================

# -------------------------------------------------------------------------
# 0) 변수/경로 정의
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="${DIR}/logs/U-66.log"
JSON_FILE="${DIR}/results/U-66.json"
BACKUP_DIR="${DIR}/backup/U-66"

AUTO_REMEDIATE="false"   # -r/-y 옵션이면 true
NO_REMEDIATE="false"     # -n 옵션이면 true
DO_REMEDIATE="no"

ASSESSMENT_FILE="/etc/snmp/snmpd.conf"
SNMP_CONF="/etc/snmp/snmpd.conf"

# unknown 리스너(161/162) kill 여부 (안전 기본값: false)
KILL_UNKNOWN_LISTENERS="false"

# 점검/조치 상태
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

# Detect 스냅샷(탐지 단계 값 고정)
DETECT_SNMP_PROCS=""
DETECT_SNMP_PROCS_FOUND="no"
DETECT_UDP161_LISTEN="no"
DETECT_UDP162_LISTEN="no"
DETECT_UDP161_BLOCKED="n/a"
DETECT_UDP162_BLOCKED="n/a"
DETECT_SYSTEMD_SNMPD="inactive"
DETECT_SYSTEMD_SNMPTRAPD="inactive"

# Post 스냅샷(조치 이후 재탐지 값)
POST_SNMP_PROCS=""
POST_SNMP_PROCS_FOUND="no"
POST_UDP161_LISTEN="no"
POST_UDP162_LISTEN="no"
POST_UDP161_BLOCKED="n/a"
POST_UDP162_BLOCKED="n/a"
POST_SYSTEMD_SNMPD="inactive"
POST_SYSTEMD_SNMPTRAPD="inactive"

# 백업 파일 기록
BACKED_UP_FILES=()

# 방화벽 적용 방식 기록
FW_METHOD="none"  # nft / iptables / none

# -------------------------------------------------------------------------
# 1) 로그/에러/백업 함수 정의
# -------------------------------------------------------------------------
init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
  : >> "$LOG_FILE"
}

log_file() {
  local msg="$*"
  msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }

log_info()     { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
log_ok()       { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error()    { echo -e "\033[31m\033[1m[ERROR] $*\033[0m"; log_file "[ERROR] $*"; }
log_backup()   { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
log_patched()  { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
  local src="$1"
  local ts base name dst
  mkdir -p "$BACKUP_DIR"

  ts="$(date '+%Y%m%d_%H%M%S')"
  base="$(basename "$src")"
  name="${base}.${ts}.bak"
  dst="$BACKUP_DIR/$name"

  if [ -f "$src" ]; then
    cp -p -- "$src" "$dst"
    BACKED_UP_FILES+=("$dst")
    log_backup "$src -> $name"
  else
    log_backup "$src no backup"
  fi
}

json_escape_multiline() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | sed ':a;N;$!ba;s/\n/\\n/g'
}

# -------------------------------------------------------------------------
# 2) 매개변수 처리
# -------------------------------------------------------------------------
while getopts "rynh" opt; do
  case "$opt" in
    r|y) AUTO_REMEDIATE="true" ;;
    n) NO_REMEDIATE="true" ;;
    h)
      echo "Usage: sudo bash $0 [-r]"
      echo "  -r   Auto-remediation (no prompt)"
      exit 0
      ;;
    \?)
      echo "Invalid option: -$OPTARG"
      exit 1
      ;;
  esac
done

# -------------------------------------------------------------------------
# 3) 시스템/방화벽 헬퍼
# -------------------------------------------------------------------------
has_systemctl() { command -v systemctl >/dev/null 2>&1; }
has_nft() { command -v nft >/dev/null 2>&1; }
has_iptables() { command -v iptables >/dev/null 2>&1; }

systemd_unit_exists() {
  has_systemctl || return 1
  systemctl list-unit-files --type=service --no-pager 2>/dev/null | awk '{print $1}' | grep -qx "${1}.service"
}

nft_kisa_rule_present_for_port() {
  local port="$1"
  nft list chain inet kisa_u66 input 2>/dev/null | grep -qE "udp dport .*\\b${port}\\b.*drop.*KISA-U-66"
}

ensure_nft_kisa_drop_rule() {
  nft list table inet kisa_u66 >/dev/null 2>&1 || nft add table inet kisa_u66
  nft list chain inet kisa_u66 input >/dev/null 2>&1 || \
    nft 'add chain inet kisa_u66 input { type filter hook input priority -150; policy accept; }'

  if nft list chain inet kisa_u66 input 2>/dev/null | grep -q 'KISA-U-66'; then
    return 0
  fi

  nft add rule inet kisa_u66 input udp dport {161,162} counter drop comment "KISA-U-66"
}

iptables_kisa_rule_present_for_port() {
  local port="$1"
  iptables -C INPUT -p udp --dport "$port" -j DROP -m comment --comment "KISA-U-66" 2>/dev/null
}

ensure_iptables_kisa_drop_rule() {
  local port
  for port in 161 162; do
    if ! iptables_kisa_rule_present_for_port "$port"; then
      iptables -I INPUT -p udp --dport "$port" -j DROP -m comment --comment "KISA-U-66"
    fi
  done
}

is_port_blocked_by_kisa_fw() {
  local port="$1"

  if has_nft && nft list chain inet kisa_u66 input >/dev/null 2>&1; then
    if nft_kisa_rule_present_for_port "$port"; then echo "yes"; return 0; fi
  fi
  if has_iptables; then
    if iptables_kisa_rule_present_for_port "$port"; then echo "yes"; return 0; fi
  fi

  echo "no"
}

apply_kisa_firewall_block() {
  if has_nft; then
    ensure_nft_kisa_drop_rule && FW_METHOD="nft"
    log_patched "Applied firewall DROP rule by nftables (KISA-U-66) for UDP 161/162"
    return 0
  fi
  if has_iptables; then
    ensure_iptables_kisa_drop_rule && FW_METHOD="iptables"
    log_patched "Applied firewall DROP rule by iptables (KISA-U-66) for UDP 161/162"
    return 0
  fi
  FW_METHOD="none"
  log_error "No firewall tool available (nft/iptables). Cannot block UDP 161/162 automatically."
  return 1
}

# -------------------------------------------------------------------------
# 4) 스냅샷 / 판정
# -------------------------------------------------------------------------
take_snapshot() {
  local prefix="$1"

  local procs procs_found udp161 udp162 b161="n/a" b162="n/a"
  local s_snmpd="inactive" s_trapd="inactive"

  procs="$(ps -ef | egrep '(^|[[:space:]])snmpd([[:space:]]|$)|(^|[[:space:]])snmptrapd([[:space:]]|$)' | grep -v '[g]rep' || true)"
  procs_found="no"; [ -n "$procs" ] && procs_found="yes"

  udp161="no"
  if ss -lun 2>/dev/null | grep -qE '(:161[[:space:]]|:161$)'; then udp161="yes"; fi

  udp162="no"
  if ss -lun 2>/dev/null | grep -qE '(:162[[:space:]]|:162$)'; then udp162="yes"; fi

  if [ "$udp161" = "yes" ]; then b161="$(is_port_blocked_by_kisa_fw 161)"; fi
  if [ "$udp162" = "yes" ]; then b162="$(is_port_blocked_by_kisa_fw 162)"; fi

  if has_systemctl; then
    if systemd_unit_exists snmpd; then
      systemctl is-active --quiet snmpd 2>/dev/null && s_snmpd="active"
    fi
    if systemd_unit_exists snmptrapd; then
      systemctl is-active --quiet snmptrapd 2>/dev/null && s_trapd="active"
    fi
  fi

  printf -v "${prefix}_SNMP_PROCS" '%s' "$procs"
  printf -v "${prefix}_SNMP_PROCS_FOUND" '%s' "$procs_found"
  printf -v "${prefix}_UDP161_LISTEN" '%s' "$udp161"
  printf -v "${prefix}_UDP162_LISTEN" '%s' "$udp162"
  printf -v "${prefix}_UDP161_BLOCKED" '%s' "$b161"
  printf -v "${prefix}_UDP162_BLOCKED" '%s' "$b162"
  printf -v "${prefix}_SYSTEMD_SNMPD" '%s' "$s_snmpd"
  printf -v "${prefix}_SYSTEMD_SNMPTRAPD" '%s' "$s_trapd"
}

# [CHANGED] 취약 판정: (snmp 프로세스) OR (systemd active) OR (UDP 161/162 LISTENING)
is_snmp_active_from_snapshot() {
  local p="$1"
  local procs_found s1 s2 udp161 udp162

  procs_found="$(eval "echo \${${p}_SNMP_PROCS_FOUND}")"
  s1="$(eval "echo \${${p}_SYSTEMD_SNMPD}")"
  s2="$(eval "echo \${${p}_SYSTEMD_SNMPTRAPD}")"
  udp161="$(eval "echo \${${p}_UDP161_LISTEN}")"
  udp162="$(eval "echo \${${p}_UDP162_LISTEN}")"

  if [ "$procs_found" = "yes" ] || [ "$s1" = "active" ] || [ "$s2" = "active" ]; then
    return 0
  fi

  # 포트 리스닝이면 방화벽 여부와 무관하게 취약
  if [ "$udp161" = "yes" ] || [ "$udp162" = "yes" ]; then
    return 0
  fi

  return 1
}

print_detect_result() {
  log "====================== Detect Result ======================"
  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
  else
    log_detected "Detect Status: FAIL"
  fi

  if [ "$DETECT_SNMP_PROCS_FOUND" = "yes" ]; then
    log_detected "SNMP-related processes found: YES"
  else
    log_ok "SNMP-related processes found: NO"
  fi

  if [ "$DETECT_UDP161_LISTEN" = "yes" ]; then
    log_detected "UDP 161 listening: YES"
    if [ "$DETECT_UDP161_BLOCKED" = "yes" ]; then
      log_info "UDP 161 blocked by KISA firewall rule: YES (note: still LISTENING -> vulnerable by policy)"
    else
      log_detected "UDP 161 blocked by KISA firewall rule: NO"
    fi
  else
    log_ok "UDP 161 listening: NO"
  fi

  if [ "$DETECT_UDP162_LISTEN" = "yes" ]; then
    log_detected "UDP 162 listening: YES"
    if [ "$DETECT_UDP162_BLOCKED" = "yes" ]; then
      log_info "UDP 162 blocked by KISA firewall rule: YES (note: still LISTENING -> vulnerable by policy)"
    else
      log_detected "UDP 162 blocked by KISA firewall rule: NO"
    fi
  else
    log_ok "UDP 162 listening: NO"
  fi

  if [ "$DETECT_SYSTEMD_SNMPD" = "active" ]; then log_detected "systemd snmpd: active"; else log_ok "systemd snmpd: inactive"; fi
  if [ "$DETECT_SYSTEMD_SNMPTRAPD" = "active" ]; then log_detected "systemd snmptrapd: active"; else log_ok "systemd snmptrapd: inactive"; fi

  log "==========================================================="
}

detect() {
  take_snapshot "DETECT"
  if is_snmp_active_from_snapshot "DETECT"; then
    DETECT_STATUS="FAIL"
  else
    DETECT_STATUS="PASS"
  fi
  print_detect_result
}

# -------------------------------------------------------------------------
# 5) Remediate
# -------------------------------------------------------------------------
prompt_remediation() {
  if [ "$NO_REMEDIATE" = "true" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    log_info "Remediation skipped (-n flag)."
    return 1
  fi
  local answer
  read -rp "Proceed with remediation? (Y/n): " answer
  case "$answer" in
    [Yy]|"") DO_REMEDIATE="yes" ;;
    [Nn])     DO_REMEDIATE="no" ;;
    *)        DO_REMEDIATE="yes" ;;
  esac
  log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

  if [ "$DO_REMEDIATE" = "no" ]; then
    log_info "Remediation skipped by user request."
    return 1
  fi
  return 0
}

stop_disable_mask_service() {
  local svc="$1"

  if has_systemctl && systemd_unit_exists "$svc"; then
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
    systemctl mask "$svc" 2>/dev/null || true
    log_patched "Stopped/disabled/masked systemd service: $svc"
    return 0
  fi

  if command -v service >/dev/null 2>&1; then
    service "$svc" stop 2>/dev/null || true
    log_patched "Stopped service (fallback): $svc"
    return 0
  fi

  if [ -x "/etc/init.d/$svc" ]; then
    "/etc/init.d/$svc" stop 2>/dev/null || true
    log_patched "Stopped init.d service: $svc"
    return 0
  fi

  log_info "Service not found (skip): $svc"
  return 1
}

kill_snmp_procs_if_any() {
  if pgrep -x snmpd >/dev/null 2>&1; then
    pkill -TERM -x snmpd 2>/dev/null || true
    sleep 1
    pkill -KILL -x snmpd 2>/dev/null || true
    log_patched "Killed remaining process: snmpd"
  fi

  if pgrep -x snmptrapd >/dev/null 2>&1; then
    pkill -TERM -x snmptrapd 2>/dev/null || true
    sleep 1
    pkill -KILL -x snmptrapd 2>/dev/null || true
    log_patched "Killed remaining process: snmptrapd"
  fi
}

# UDP 161/162 리스너 PID 찾아서 포트 "닫기"(리스닝 자체 제거)
kill_udp_listeners_161_162() {
  local lines pids pid comm args unknown_list=""
  lines="$(ss -lunp 2>/dev/null | grep -E ':(161|162)\b' || true)"
  [ -n "$lines" ] || return 0

  pids="$(printf '%s\n' "$lines" | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u || true)"
  [ -n "$pids" ] || { log_error "UDP 161/162 listeners exist, but PID extraction failed. Manual check needed."; return 1; }

  for pid in $pids; do
    comm="$(ps -p "$pid" -o comm= 2>/dev/null | tr -d ' ' || true)"
    args="$(ps -p "$pid" -o args= 2>/dev/null || true)"

    # snmpd/snmptrapd는 자동 종료(안전)
    case "$comm" in
      snmpd|snmptrapd)
        kill -TERM "$pid" 2>/dev/null || true
        sleep 1
        kill -KILL "$pid" 2>/dev/null || true
        log_patched "Closed UDP listener by killing PID=$pid (comm=$comm)"
        ;;
      *)
        unknown_list="${unknown_list}\nPID=$pid COMM=$comm CMD=$args"
        ;;
    esac
  done

  # unknown 리스너가 있으면: -r(자동)에서는 kill 금지(안전), 수동에서는 사용자에게 묻기
  if [ -n "$unknown_list" ]; then
    log_detected "Unknown process(es) are listening on UDP 161/162:"
    log "$(printf '%b' "$unknown_list" | sed '/^$/d')"

    if [ "$AUTO_REMEDIATE" = "true" ]; then
      log_info "Auto-remediation(-r): will NOT kill unknown listeners automatically."
      return 1
    fi

    local ans
    read -rp "Kill UNKNOWN UDP 161/162 listeners above to CLOSE ports? (y/N): " ans
    if [[ "$ans" =~ ^[Yy]$ ]]; then
      for pid in $pids; do
        comm="$(ps -p "$pid" -o comm= 2>/dev/null | tr -d ' ' || true)"
        case "$comm" in
          snmpd|snmptrapd) : ;;
          *)
            kill -TERM "$pid" 2>/dev/null || true
            sleep 1
            kill -KILL "$pid" 2>/dev/null || true
            log_patched "Closed UDP listener by killing UNKNOWN PID=$pid (comm=$comm) [user-approved]"
            ;;
        esac
      done
    else
      log_info "User chose NOT to kill unknown listeners."
      return 1
    fi
  fi

  return 0
}

print_remediate_result() {
  log "==================== Remediate Result ====================="
  case "$REMEDIATE_STATUS" in
    PASS)    log_ok "Remediate Status: PASS" ;;
    FAIL)    log_detected "Remediate Status: FAIL" ;;
    SKIPPED) log_info "Remediate Status: SKIPPED" ;;
    *)       log_info "Remediate Status: $REMEDIATE_STATUS" ;;
  esac

  if [ "$POST_SNMP_PROCS_FOUND" = "yes" ]; then log_detected "SNMP-related processes found: YES"; else log_ok "SNMP-related processes found: NO"; fi

  if [ "$POST_UDP161_LISTEN" = "yes" ]; then
    log_detected "UDP 161 listening: YES"
    if [ "$POST_UDP161_BLOCKED" = "yes" ]; then log_info "UDP 161 blocked by KISA firewall rule: YES"; fi
  else
    log_ok "UDP 161 listening: NO"
  fi

  if [ "$POST_UDP162_LISTEN" = "yes" ]; then
    log_detected "UDP 162 listening: YES"
    if [ "$POST_UDP162_BLOCKED" = "yes" ]; then log_info "UDP 162 blocked by KISA firewall rule: YES"; fi
  else
    log_ok "UDP 162 listening: NO"
  fi

  if [ "$POST_SYSTEMD_SNMPD" = "active" ]; then log_detected "systemd snmpd: active"; else log_ok "systemd snmpd: inactive"; fi
  if [ "$POST_SYSTEMD_SNMPTRAPD" = "active" ]; then log_detected "systemd snmptrapd: active"; else log_ok "systemd snmptrapd: inactive"; fi

  log "==========================================================="
}

remediate() {
  if [ "$DETECT_STATUS" = "PASS" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    REMEDIATE_STATUS="PASS"

    POST_SNMP_PROCS="$DETECT_SNMP_PROCS"
    POST_SNMP_PROCS_FOUND="$DETECT_SNMP_PROCS_FOUND"
    POST_UDP161_LISTEN="$DETECT_UDP161_LISTEN"
    POST_UDP162_LISTEN="$DETECT_UDP162_LISTEN"
    POST_UDP161_BLOCKED="$DETECT_UDP161_BLOCKED"
    POST_UDP162_BLOCKED="$DETECT_UDP162_BLOCKED"
    POST_SYSTEMD_SNMPD="$DETECT_SYSTEMD_SNMPD"
    POST_SYSTEMD_SNMPTRAPD="$DETECT_SYSTEMD_SNMPTRAPD"
    return 0
  fi

  if [ "$AUTO_REMEDIATE" = "true" ]; then
    DO_REMEDIATE="yes"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    log_info "Auto-remediation enabled (-r)."
  else
    if ! prompt_remediation; then
      REMEDIATE_STATUS="SKIPPED"
      take_snapshot "POST"
      return 0
    fi
  fi

  backup "$SNMP_CONF"

  stop_disable_mask_service "snmpd" || true
  stop_disable_mask_service "snmptrapd" || true
  kill_snmp_procs_if_any

  # 1차 POST 스냅샷
  take_snapshot "POST"

  # 포트가 리스닝이면 "닫기" 시도(리스너 종료)
  if [ "$POST_UDP161_LISTEN" = "yes" ] || [ "$POST_UDP162_LISTEN" = "yes" ]; then
    kill_udp_listeners_161_162 || true
  fi

  # 2차 POST 스냅샷(리스너 종료 반영)
  take_snapshot "POST"

  # 그래도 포트가 리스닝이면: (정책상 FAIL 유지) + 보조로 방화벽 차단(완화)
  if [ "$POST_UDP161_LISTEN" = "yes" ] || [ "$POST_UDP162_LISTEN" = "yes" ]; then
    log_info "UDP 161/162 still LISTENING. Applying firewall DROP as mitigation (status still FAIL by policy)."
    apply_kisa_firewall_block || true
    take_snapshot "POST"
  fi

  if is_snmp_active_from_snapshot "POST"; then
    REMEDIATE_STATUS="FAIL"
  else
    REMEDIATE_STATUS="PASS"
  fi
}

# -------------------------------------------------------------------------
# 6) JSON 저장
# -------------------------------------------------------------------------
write_json() {
  local det_proc_escaped post_proc_escaped backed="[]"
  local i b

  det_proc_escaped="$(json_escape_multiline "$DETECT_SNMP_PROCS")"
  post_proc_escaped="$(json_escape_multiline "$POST_SNMP_PROCS")"

  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    backed="["
    for i in "${!BACKED_UP_FILES[@]}"; do
      b="$(json_escape_multiline "${BACKED_UP_FILES[$i]}")"
      if [ "$i" -gt 0 ]; then backed="${backed},"; fi
      backed="${backed}\"${b}\""
    done
    backed="${backed}]"
  fi

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-8"],
  "check_target": "SNMP service running/listening status",
  "discussion": "Good: SNMP is not running and UDP 161/162 are NOT listening.\\nVulnerable: SNMP is running OR UDP 161/162 are listening.",
  "check_content": "Check snmpd/snmptrapd processes, systemd active, and UDP 161/162 listening.",
  "fix_text": "Stop/disable/mask SNMP services and terminate listeners. If ports cannot be closed safely, apply firewall DROP as mitigation.",
  "payload": {
    "severity": "medium",
    "port": [161, 162],
    "service": ["snmp", "snmpd", "snmptrapd"],
    "protocol": ["UDP"],
    "threat": ["Information exposure", "Unauthorized monitoring", "Configuration disclosure"],
    "TTP": ["T1046", "T1082"],
    "files_checked": ["$SNMP_CONF"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "snmp_processes_found": "$DETECT_SNMP_PROCS_FOUND",
      "snmp_process_list": "$det_proc_escaped",
      "udp161_listening": "$DETECT_UDP161_LISTEN",
      "udp162_listening": "$DETECT_UDP162_LISTEN",
      "udp161_blocked_by_kisa_fw": "$DETECT_UDP161_BLOCKED",
      "udp162_blocked_by_kisa_fw": "$DETECT_UDP162_BLOCKED",
      "systemd_snmpd": "$DETECT_SYSTEMD_SNMPD",
      "systemd_snmptrapd": "$DETECT_SYSTEMD_SNMPTRAPD"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "snmp_processes_found": "$POST_SNMP_PROCS_FOUND",
      "snmp_process_list": "$post_proc_escaped",
      "udp161_listening": "$POST_UDP161_LISTEN",
      "udp162_listening": "$POST_UDP162_LISTEN",
      "udp161_blocked_by_kisa_fw": "$POST_UDP161_BLOCKED",
      "udp162_blocked_by_kisa_fw": "$POST_UDP162_BLOCKED",
      "systemd_snmpd": "$POST_SYSTEMD_SNMPD",
      "systemd_snmptrapd": "$POST_SYSTEMD_SNMPTRAPD",
      "firewall_method": "$FW_METHOD",
      "backup_files": $backed
    }
  ]
}
EOF
}

# -------------------------------------------------------------------------
# 7) Main
# -------------------------------------------------------------------------
main() {
  init_path

  if [ "$EUID" -ne 0 ]; then
    log_error "Root privileges are required. (sudo bash $0)"
    exit 1
  fi

  log "============================================================"
  log "          [U-66] SNMP Service Running Status Check"
  log "============================================================"
  log_info "$TS"
  log_info "assessment file: $ASSESSMENT_FILE"

  detect

  if [ "$DETECT_STATUS" = "PASS" ]; then
    remediate
    write_json
    log_info "SNMP is not running and UDP 161/162 are not listening. No change required."
    return 0
  fi

  remediate
  print_remediate_result
  write_json

  log_info "Log file: $LOG_FILE"
  log_info "Result JSON: $JSON_FILE"

  local backup_line="none"
  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    backup_line="$(printf '%s, ' "${BACKED_UP_FILES[@]}")"
    backup_line="${backup_line%, }"
  fi
  log_info "Backup files: $backup_line"

}

main

