#!/bin/bash
# =========================================================================
# KISA Security Check Script - U-69
# NFS Configuration File Permission Check (Detect + Remediate)
# - Detect: NFS 설정파일(/etc/exports 또는 /etc/dfs/dfstab)의 소유자/권한 점검
# - Remediate: owner=root, perm<=644가 아니면 root/644로 조치
# =========================================================================

# -------------------------------------------------------------------------
# 0) 변수/경로 정의
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="${DIR}/logs/U-69.log"
JSON_FILE="${DIR}/results/U-69.json"
BACKUP_DIR="${DIR}/backup/U-69"

AUTO_REMEDIATE="false"   # -r/-y 옵션이면 true
NO_REMEDIATE="false"     # -n 옵션이면 true
DO_REMEDIATE="no"

# 점검 대상
# - SOLARIS: /etc/dfs/dfstab
# - LINUX/AIX/HP-UX: /etc/exports
ASSESSMENT_FILE="/etc/exports, /etc/dfs/dfstab"
TARGET_FILE=""           # 실제 선택된 점검 파일

# 점검/조치 상태
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
DETECT_APPLICABLE="yes"  # 파일 없으면 "no"(N/A)

# Detect 스냅샷
DETECT_CONF_EXISTS="no"
DETECT_OWNER=""
DETECT_PERM=""

# Post 스냅샷(조치 이후 재탐지)
POST_CONF_EXISTS="no"
POST_OWNER=""
POST_PERM=""

# 백업 파일 기록
BACKED_UP_FILES=()

# 기준
REQUIRED_OWNER="root"
REQUIRED_MAX_PERM="644"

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
# 3) Detect 스냅샷/판정 함수
# -------------------------------------------------------------------------
pick_target_file() {
  # Solaris 우선(/etc/dfs/dfstab), 없으면 /etc/exports
  if [ -f "/etc/dfs/dfstab" ]; then
    echo "/etc/dfs/dfstab"
    return 0
  fi
  if [ -f "/etc/exports" ]; then
    echo "/etc/exports"
    return 0
  fi
  echo ""
  return 1
}

get_owner_perm() {
  local f="$1"
  local owner perm

  owner="$(stat -c %U "$f" 2>/dev/null || stat -f %Su "$f" 2>/dev/null || echo "")"
  perm="$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f" 2>/dev/null || echo "")"

  printf '%s;%s' "$owner" "$perm"
}

is_good_from_snapshot() {
  local p="$1"
  local exists owner perm

  exists="$(eval "echo \${${p}_CONF_EXISTS}")"
  owner="$(eval "echo \${${p}_OWNER}")"
  perm="$(eval "echo \${${p}_PERM}")"

  # 파일 없으면 N/A(PASS 취급)
  if [ "$exists" != "yes" ]; then
    return 0
  fi

  # 메타정보를 못 읽으면 보수적으로 FAIL
  if [ -z "$owner" ] || [ -z "$perm" ]; then
    return 1
  fi

  if [ "$owner" = "$REQUIRED_OWNER" ] && [ "$perm" -le "$REQUIRED_MAX_PERM" ]; then
    return 0
  fi
  return 1
}

take_snapshot() {
  local prefix="$1"
  local exists="no" owner="" perm=""

  TARGET_FILE="$(pick_target_file || true)"

  if [ -n "$TARGET_FILE" ] && [ -f "$TARGET_FILE" ]; then
    exists="yes"
    IFS=';' read -r owner perm < <(get_owner_perm "$TARGET_FILE")
  fi

  printf -v "${prefix}_CONF_EXISTS" '%s' "$exists"
  printf -v "${prefix}_OWNER" '%s' "$owner"
  printf -v "${prefix}_PERM" '%s' "$perm"
}

print_detect_result() {
  log "====================== Detect Result ======================"
  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
  else
    log_detected "Detect Status: FAIL"
  fi

  if [ "$DETECT_CONF_EXISTS" = "yes" ]; then
    log_ok "NFS config file exists: YES ($TARGET_FILE)"
    if [ "$DETECT_OWNER" = "$REQUIRED_OWNER" ]; then
      log_ok "Owner is root: YES ($DETECT_OWNER)"
    else
      log_detected "Owner is root: NO ($DETECT_OWNER)"
    fi

    if [ -n "$DETECT_PERM" ] && [ "$DETECT_PERM" -le "$REQUIRED_MAX_PERM" ]; then
      log_ok "Permission <= 644: YES ($DETECT_PERM)"
    else
      log_detected "Permission <= 644: NO ($DETECT_PERM)"
    fi
  else
    log_ok "NFS config file exists: NO (N/A)"
    log_ok "Owner check: N/A"
    log_ok "Permission check: N/A"
  fi
  log "==========================================================="
}

detect() {
  take_snapshot "DETECT"

  if [ "$DETECT_CONF_EXISTS" != "yes" ]; then
    DETECT_APPLICABLE="no"
    DETECT_STATUS="PASS"
    print_detect_result
    return 0
  fi

  if is_good_from_snapshot "DETECT"; then
    DETECT_STATUS="PASS"
  else
    DETECT_STATUS="FAIL"
  fi

  print_detect_result
}

# -------------------------------------------------------------------------
# 4) Remediate 함수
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

print_remediate_result() {
  log "==================== Remediate Result ======================"
  case "$REMEDIATE_STATUS" in
    PASS)    log_ok "Remediate Status: PASS" ;;
    FAIL)    log_detected "Remediate Status: FAIL" ;;
    SKIPPED) log_info "Remediate Status: SKIPPED" ;;
    *)       log_info "Remediate Status: $REMEDIATE_STATUS" ;;
  esac

  if [ "$POST_CONF_EXISTS" = "yes" ]; then
    log_ok "NFS config file exists: YES ($TARGET_FILE)"
    [ "$POST_OWNER" = "$REQUIRED_OWNER" ] && log_ok "Owner is root: YES ($POST_OWNER)" || log_detected "Owner is root: NO ($POST_OWNER)"
    [ -n "$POST_PERM" ] && [ "$POST_PERM" -le "$REQUIRED_MAX_PERM" ] && log_ok "Permission <= 644: YES ($POST_PERM)" || log_detected "Permission <= 644: NO ($POST_PERM)"
  else
    log_ok "NFS config file exists: NO (N/A)"
    log_ok "Owner check: N/A"
    log_ok "Permission check: N/A"
  fi
  log "==========================================================="
}

remediate() {
  # PASS 또는 N/A면 조치 불필요
  if [ "$DETECT_STATUS" = "PASS" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    REMEDIATE_STATUS="PASS"

    POST_CONF_EXISTS="$DETECT_CONF_EXISTS"
    POST_OWNER="$DETECT_OWNER"
    POST_PERM="$DETECT_PERM"
    return 0
  fi

  # FAIL이면 조치 여부 결정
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

  # 안전장치: 타겟 파일 재확인
  if [ -z "$TARGET_FILE" ] || [ ! -f "$TARGET_FILE" ]; then
    log_error "Target config file missing unexpectedly. (N/A)"
    REMEDIATE_STATUS="FAIL"
    take_snapshot "POST"
    return 1
  fi

  # 백업
  backup "$TARGET_FILE"

  # 조치
  if [ "$DETECT_OWNER" != "$REQUIRED_OWNER" ]; then
    chown root:root "$TARGET_FILE" 2>/dev/null || true
    log_patched "Changed owner to root:root ($TARGET_FILE)"
  fi

  if [ -n "$DETECT_PERM" ] && [ "$DETECT_PERM" -gt "$REQUIRED_MAX_PERM" ]; then
    chmod 644 "$TARGET_FILE" 2>/dev/null || true
    log_patched "Changed permission to 644 ($TARGET_FILE)"
  fi

  # 재탐지
  take_snapshot "POST"
  if is_good_from_snapshot "POST"; then
    REMEDIATE_STATUS="PASS"
  else
    REMEDIATE_STATUS="FAIL"
  fi
}

# -------------------------------------------------------------------------
# 5) JSON 저장
# -------------------------------------------------------------------------
write_json() {
  local backed="[]"
  local b i

  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    backed="["
    for i in "${!BACKED_UP_FILES[@]}"; do
      b="$(json_escape_multiline "${BACKED_UP_FILES[$i]}")"
      [ "$i" -gt 0 ] && backed="${backed},"
      backed="${backed}\"${b}\""
    done
    backed="${backed}]"
  fi

  # file_path는 "실제 선택된 파일" 또는 N/A
  local file_path="$TARGET_FILE"
  [ -n "$file_path" ] || file_path="n/a"

  # applicable(적용대상 여부): 파일 있으면 yes, 없으면 no
  local det_app="$DETECT_APPLICABLE"
  local rem_app
  if [ "$POST_CONF_EXISTS" = "yes" ]; then rem_app="yes"; else rem_app="no"; fi

  # detect before/after (detect는 before=after)
  local det_owner_before="$DETECT_OWNER"
  local det_perm_before="$DETECT_PERM"
  local det_owner_after="$DETECT_OWNER"
  local det_perm_after="$DETECT_PERM"

  # remediate before/after
  local rem_owner_before="$DETECT_OWNER"
  local rem_perm_before="$DETECT_PERM"
  local rem_owner_after="$POST_OWNER"
  local rem_perm_after="$POST_PERM"

  # N/A 처리(값 공백 방지)
  if [ "$DETECT_CONF_EXISTS" != "yes" ]; then
    det_owner_before="n/a"; det_perm_before="n/a"
    det_owner_after="n/a";  det_perm_after="n/a"
    rem_owner_before="n/a"; rem_perm_before="n/a"
  else
    # 메타를 못 읽은 경우도 공백 대신 n/a로
    [ -n "$det_owner_before" ] || det_owner_before="n/a"
    [ -n "$det_perm_before" ]  || det_perm_before="n/a"
    det_owner_after="$det_owner_before"
    det_perm_after="$det_perm_before"
  fi

  if [ "$POST_CONF_EXISTS" != "yes" ]; then
    rem_owner_after="n/a"; rem_perm_after="n/a"
  else
    [ -n "$rem_owner_after" ] || rem_owner_after="n/a"
    [ -n "$rem_perm_after" ]  || rem_perm_after="n/a"
  fi

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["SI-4", "SC-7"],
  "check_target": "NFS config file permission (U-69)",
  "discussion": "Good: NFS access control config file owner is root and permission is 644 or less (or config file not present: N/A).\\nVulnerable: owner is not root or permission is greater than 644.",
  "check_content": "Check NFS access control config file (/etc/exports on Linux/AIX/HP-UX or /etc/dfs/dfstab on Solaris) for owner=root and permission<=644.",
  "fix_text": "Set owner to root and permission to 644. (chown root:root <file>; chmod 644 <file>)",
  "payload": {
    "severity": "medium",
    "port": [2049],
    "service": ["nfs"],
    "protocol": ["TCP", "UDP"],
    "threat": ["Unauthorized modification of NFS exports", "Unauthorized mount and data exposure"],
    "files_checked": ["/etc/exports", "/etc/dfs/dfstab"],
    "required_owner": "$REQUIRED_OWNER",
    "required_max_perm": "$REQUIRED_MAX_PERM"
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "applicable": "$det_app",
      "file_path": "$file_path",
      "conf_exists": "$DETECT_CONF_EXISTS",
      "owner_before": "$det_owner_before",
      "perm_before": "$det_perm_before",
      "owner_after": "$det_owner_after",
      "perm_after": "$det_perm_after",
      "required_owner": "$REQUIRED_OWNER",
      "required_max_perm": "$REQUIRED_MAX_PERM",
      "backup_files": []
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "applicable": "$rem_app",
      "file_path": "$file_path",
      "conf_exists": "$POST_CONF_EXISTS",
      "owner_before": "$rem_owner_before",
      "perm_before": "$rem_perm_before",
      "owner_after": "$rem_owner_after",
      "perm_after": "$rem_perm_after",
      "required_owner": "$REQUIRED_OWNER",
      "required_max_perm": "$REQUIRED_MAX_PERM",
      "backup_files": $backed
    }
  ]
}
EOF
}

# -------------------------------------------------------------------------
# 6) Main
# -------------------------------------------------------------------------
main() {
  init_path

  if [ "$EUID" -ne 0 ]; then
    log_error "Root privileges are required. (sudo bash $0)"
    exit 1
  fi

  log "============================================================"
  log "     [U-69] NFS Config File Permission Check"
  log "============================================================"
  log_info "$TS"
  log_info "assessment file: $ASSESSMENT_FILE"

  detect

 
  if [ "$DETECT_STATUS" = "PASS" ]; then
    remediate
    write_json

    if [ "$DETECT_APPLICABLE" = "no" ]; then
      log_info "NFS config file not found. N/A. No change required."
    else
      log_info "NFS config file owner/permission is compliant. No change required."
    fi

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

