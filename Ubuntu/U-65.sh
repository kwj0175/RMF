#!/bin/bash
# =========================================================================
# KISA Security Check Script - U-65
# at File Owner and Permission Settings (Detect + Remediate)
# =========================================================================

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="${DIR}/logs/U-65.log"
JSON_FILE="${DIR}/results/U-65.json"
BACKUP_DIR="${DIR}/backup/U-65"

AUTO_REMEDIATE="false"
NO_REMEDIATE="false"     # -n 옵션이면 true
DO_REMEDIATE="no"

AT_BIN="/usr/bin/at"
AT_ALLOW="/etc/at.allow"
AT_DENY="/etc/at.deny"

AT_BIN_TARGET_OWNER="root:root"
AT_BIN_TARGET_MODE="4750"
AT_FILE_TARGET_OWNER="root:root"
AT_FILE_TARGET_MODE="640"

ASSESSMENT_FILE="${AT_BIN}, ${AT_ALLOW}, ${AT_DENY}"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

BACKED_UP_FILES=()

DETECT_AT_BIN_EXISTS="no"
DETECT_AT_BIN_OWNER_ROOT="N/A"
DETECT_AT_BIN_OTHER_DISABLED="N/A"
DETECT_AT_BIN_PERM="N/A"

DETECT_ALLOW_EXISTS="no"
DETECT_ALLOW_OWNER_ROOT="N/A"
DETECT_ALLOW_PERM_OK="N/A"
DETECT_ALLOW_PERM="N/A"

DETECT_DENY_EXISTS="no"
DETECT_DENY_OWNER_ROOT="N/A"
DETECT_DENY_PERM_OK="N/A"
DETECT_DENY_PERM="N/A"

POST_AT_BIN_EXISTS="no"
POST_AT_BIN_OWNER_ROOT="N/A"
POST_AT_BIN_OTHER_DISABLED="N/A"
POST_AT_BIN_PERM="N/A"

POST_ALLOW_EXISTS="no"
POST_ALLOW_OWNER_ROOT="N/A"
POST_ALLOW_PERM_OK="N/A"
POST_ALLOW_PERM="N/A"

POST_DENY_EXISTS="no"
POST_DENY_OWNER_ROOT="N/A"
POST_DENY_PERM_OK="N/A"
POST_DENY_PERM="N/A"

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
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error() { echo -e "\033[31m\033[1m[ERROR] $*\033[0m"; log_file "[ERROR] $*"; }
log_backup() { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
log_patched() { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
  local src="$1"
  local ts base name dst
  mkdir -p "$BACKUP_DIR"

  ts="$(date '+%Y%m%d_%H%M%S')"
  base="$(basename "$src")"
  name="${base}.${ts}.bak"
  dst="$BACKUP_DIR/$name"

  if [ -e "$src" ]; then
    cp -a -- "$src" "$dst" 2>/dev/null || cp -p -- "$src" "$dst"
    BACKED_UP_FILES+=("$dst")
    log_backup "$src -> $name"
  else
    log_backup "$src no backup"
  fi
}

json_escape_multiline() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | sed ':a;N;$!ba;s/\n/\\n/g'
}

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

perm_le_640() {
  local p="$1"
  [ "$p" = "N/A" ] && return 0
  [ -z "$p" ] && return 1
  local v=$((8#$p))
  local th=$((8#640))
  [ "$v" -le "$th" ]
}

other_disabled() {
  local p="$1"
  [ "$p" = "N/A" ] && return 0
  [ -z "$p" ] && return 1
  local v=$((8#$p))
  [ $((v & 7)) -eq 0 ]
}

take_snapshot() {
  local prefix="$1"

  local bin_exists="no" bin_owner_root="N/A" bin_other_disabled="N/A" bin_perm="N/A"
  local allow_exists="no" allow_owner_root="N/A" allow_perm_ok="N/A" allow_perm="N/A"
  local deny_exists="no" deny_owner_root="N/A" deny_perm_ok="N/A" deny_perm="N/A"

  if [ -e "$AT_BIN" ]; then
    bin_exists="yes"
    local ou og op
    ou="$(stat -c '%U' "$AT_BIN" 2>/dev/null || echo "")"
    og="$(stat -c '%G' "$AT_BIN" 2>/dev/null || echo "")"
    op="$(stat -c '%a' "$AT_BIN" 2>/dev/null || echo "")"
    bin_perm="${op:-N/A}"
    if [ "$ou" = "root" ]; then bin_owner_root="YES"; else bin_owner_root="NO"; fi
    if other_disabled "$bin_perm"; then bin_other_disabled="YES"; else bin_other_disabled="NO"; fi
  fi

  if [ -e "$AT_ALLOW" ]; then
    allow_exists="yes"
    local au ap
    au="$(stat -c '%U' "$AT_ALLOW" 2>/dev/null || echo "")"
    ap="$(stat -c '%a' "$AT_ALLOW" 2>/dev/null || echo "")"
    allow_perm="${ap:-N/A}"
    if [ "$au" = "root" ]; then allow_owner_root="YES"; else allow_owner_root="NO"; fi
    if perm_le_640 "$allow_perm"; then allow_perm_ok="YES"; else allow_perm_ok="NO"; fi
  fi

  if [ -e "$AT_DENY" ]; then
    deny_exists="yes"
    local du dp
    du="$(stat -c '%U' "$AT_DENY" 2>/dev/null || echo "")"
    dp="$(stat -c '%a' "$AT_DENY" 2>/dev/null || echo "")"
    deny_perm="${dp:-N/A}"
    if [ "$du" = "root" ]; then deny_owner_root="YES"; else deny_owner_root="NO"; fi
    if perm_le_640 "$deny_perm"; then deny_perm_ok="YES"; else deny_perm_ok="NO"; fi
  fi

  printf -v "${prefix}_AT_BIN_EXISTS" '%s' "$bin_exists"
  printf -v "${prefix}_AT_BIN_OWNER_ROOT" '%s' "$bin_owner_root"
  printf -v "${prefix}_AT_BIN_OTHER_DISABLED" '%s' "$bin_other_disabled"
  printf -v "${prefix}_AT_BIN_PERM" '%s' "$bin_perm"

  printf -v "${prefix}_ALLOW_EXISTS" '%s' "$allow_exists"
  printf -v "${prefix}_ALLOW_OWNER_ROOT" '%s' "$allow_owner_root"
  printf -v "${prefix}_ALLOW_PERM_OK" '%s' "$allow_perm_ok"
  printf -v "${prefix}_ALLOW_PERM" '%s' "$allow_perm"

  printf -v "${prefix}_DENY_EXISTS" '%s' "$deny_exists"
  printf -v "${prefix}_DENY_OWNER_ROOT" '%s' "$deny_owner_root"
  printf -v "${prefix}_DENY_PERM_OK" '%s' "$deny_perm_ok"
  printf -v "${prefix}_DENY_PERM" '%s' "$deny_perm"
}

is_secure_from_snapshot() {
  local p="$1"
  local bin_exists bin_owner_root bin_other_disabled
  local allow_exists allow_owner_root allow_perm_ok
  local deny_exists deny_owner_root deny_perm_ok

  bin_exists="$(eval "echo \${${p}_AT_BIN_EXISTS}")"
  bin_owner_root="$(eval "echo \${${p}_AT_BIN_OWNER_ROOT}")"
  bin_other_disabled="$(eval "echo \${${p}_AT_BIN_OTHER_DISABLED}")"

  allow_exists="$(eval "echo \${${p}_ALLOW_EXISTS}")"
  allow_owner_root="$(eval "echo \${${p}_ALLOW_OWNER_ROOT}")"
  allow_perm_ok="$(eval "echo \${${p}_ALLOW_PERM_OK}")"

  deny_exists="$(eval "echo \${${p}_DENY_EXISTS}")"
  deny_owner_root="$(eval "echo \${${p}_DENY_OWNER_ROOT}")"
  deny_perm_ok="$(eval "echo \${${p}_DENY_PERM_OK}")"

  if [ "$bin_exists" = "no" ]; then
    return 0
  fi

  [ "$bin_owner_root" = "YES" ] || return 1
  [ "$bin_other_disabled" = "YES" ] || return 1

  if [ "$allow_exists" = "yes" ]; then
    [ "$allow_owner_root" = "YES" ] || return 1
    [ "$allow_perm_ok" = "YES" ] || return 1
  fi

  if [ "$deny_exists" = "yes" ]; then
    [ "$deny_owner_root" = "YES" ] || return 1
    [ "$deny_perm_ok" = "YES" ] || return 1
  fi

  return 0
}

print_detect_result() {
  log "====================== Detect Result ======================"
  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
  else
    log_detected "Detect Status: FAIL"
  fi

  if [ "$DETECT_AT_BIN_EXISTS" = "yes" ]; then
    log_ok "at binary exists: YES"
    if [ "$DETECT_AT_BIN_OWNER_ROOT" = "YES" ]; then
      log_ok "$AT_BIN owner is root: YES"
    else
      log_detected "$AT_BIN owner is root: NO"
    fi
    if [ "$DETECT_AT_BIN_OTHER_DISABLED" = "YES" ]; then
      log_ok "$AT_BIN other permission disabled: YES ($DETECT_AT_BIN_PERM)"
    else
      log_detected "$AT_BIN other permission disabled: NO ($DETECT_AT_BIN_PERM)"
    fi
  else
    log_ok "at binary exists: NO"
    log_ok "$AT_BIN owner is root: N/A"
    log_ok "$AT_BIN other permission disabled: N/A"
  fi

  if [ "$DETECT_ALLOW_EXISTS" = "yes" ]; then
    log_ok "$AT_ALLOW file exists: YES"
    if [ "$DETECT_ALLOW_OWNER_ROOT" = "YES" ]; then log_ok "$AT_ALLOW owner is root: YES"; else log_detected "$AT_ALLOW owner is root: NO"; fi
    if [ "$DETECT_ALLOW_PERM_OK" = "YES" ]; then log_ok "$AT_ALLOW permission <= 640: YES ($DETECT_ALLOW_PERM)"; else log_detected "$AT_ALLOW permission <= 640: NO ($DETECT_ALLOW_PERM)"; fi
  else
    log_ok "$AT_ALLOW file exists: NO"
    log_ok "$AT_ALLOW owner is root: N/A"
    log_ok "$AT_ALLOW permission <= 640: N/A"
  fi

  if [ "$DETECT_DENY_EXISTS" = "yes" ]; then
    log_ok "$AT_DENY file exists: YES"
    if [ "$DETECT_DENY_OWNER_ROOT" = "YES" ]; then log_ok "$AT_DENY owner is root: YES"; else log_detected "$AT_DENY owner is root: NO"; fi
    if [ "$DETECT_DENY_PERM_OK" = "YES" ]; then log_ok "$AT_DENY permission <= 640: YES ($DETECT_DENY_PERM)"; else log_detected "$AT_DENY permission <= 640: NO ($DETECT_DENY_PERM)"; fi
  else
    log_ok "$AT_DENY file exists: NO"
    log_ok "$AT_DENY owner is root: N/A"
    log_ok "$AT_DENY permission <= 640: N/A"
  fi

  log "==========================================================="
}

detect() {
  take_snapshot "DETECT"
  if is_secure_from_snapshot "DETECT"; then
    DETECT_STATUS="PASS"
  else
    DETECT_STATUS="FAIL"
  fi
  print_detect_result
}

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
    *)       DO_REMEDIATE="no" ;;
  esac
  log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
  [ "$DO_REMEDIATE" = "yes" ]
}

patch_at_bin() {
  [ -e "$AT_BIN" ] || return 0

  backup "$AT_BIN"

  chown "$AT_BIN_TARGET_OWNER" "$AT_BIN" 2>/dev/null || true
  log_patched "Changed owner of $AT_BIN to $AT_BIN_TARGET_OWNER"

  chmod "$AT_BIN_TARGET_MODE" "$AT_BIN" 2>/dev/null || true
  log_patched "Set $AT_BIN permission to $AT_BIN_TARGET_MODE"
}

patch_access_file_if_exists() {
  local f="$1"
  [ -e "$f" ] || return 0

  local ou op
  ou="$(stat -c '%U' "$f" 2>/dev/null || echo "")"
  op="$(stat -c '%a' "$f" 2>/dev/null || echo "")"

  local need="no"
  [ "$ou" = "root" ] || need="yes"
  perm_le_640 "$op" || need="yes"

  if [ "$need" = "yes" ]; then
    backup "$f"
    chown "$AT_FILE_TARGET_OWNER" "$f" 2>/dev/null || true
    chmod "$AT_FILE_TARGET_MODE" "$f" 2>/dev/null || true
    log_patched "Set $f owner to $AT_FILE_TARGET_OWNER and permission to $AT_FILE_TARGET_MODE"
  fi
}

print_remediate_result() {
  log "==================== Remediate Result ======================"
  case "$REMEDIATE_STATUS" in
    PASS) log_ok "Remediate Status: PASS" ;;
    FAIL) log_detected "Remediate Status: FAIL" ;;
    SKIPPED) log_info "Remediate Status: SKIPPED" ;;
    *) log_info "Remediate Status: $REMEDIATE_STATUS" ;;
  esac

  if [ "$POST_AT_BIN_EXISTS" = "yes" ]; then
    log_ok "at binary exists: YES"
    if [ "$POST_AT_BIN_OWNER_ROOT" = "YES" ]; then log_ok "$AT_BIN owner is root: YES"; else log_detected "$AT_BIN owner is root: NO"; fi
    if [ "$POST_AT_BIN_OTHER_DISABLED" = "YES" ]; then log_ok "$AT_BIN other permission disabled: YES ($POST_AT_BIN_PERM)"; else log_detected "$AT_BIN other permission disabled: NO ($POST_AT_BIN_PERM)"; fi
  else
    log_ok "at binary exists: NO"
    log_ok "$AT_BIN owner is root: N/A"
    log_ok "$AT_BIN other permission disabled: N/A"
  fi

  if [ "$POST_ALLOW_EXISTS" = "yes" ]; then
    log_ok "$AT_ALLOW file exists: YES"
    if [ "$POST_ALLOW_OWNER_ROOT" = "YES" ]; then log_ok "$AT_ALLOW owner is root: YES"; else log_detected "$AT_ALLOW owner is root: NO"; fi
    if [ "$POST_ALLOW_PERM_OK" = "YES" ]; then log_ok "$AT_ALLOW permission <= 640: YES ($POST_ALLOW_PERM)"; else log_detected "$AT_ALLOW permission <= 640: NO ($POST_ALLOW_PERM)"; fi
  else
    log_ok "$AT_ALLOW file exists: NO"
    log_ok "$AT_ALLOW owner is root: N/A"
    log_ok "$AT_ALLOW permission <= 640: N/A"
  fi

  if [ "$POST_DENY_EXISTS" = "yes" ]; then
    log_ok "$AT_DENY file exists: YES"
    if [ "$POST_DENY_OWNER_ROOT" = "YES" ]; then log_ok "$AT_DENY owner is root: YES"; else log_detected "$AT_DENY owner is root: NO"; fi
    if [ "$POST_DENY_PERM_OK" = "YES" ]; then log_ok "$AT_DENY permission <= 640: YES ($POST_DENY_PERM)"; else log_detected "$AT_DENY permission <= 640: NO ($POST_DENY_PERM)"; fi
  else
    log_ok "$AT_DENY file exists: NO"
    log_ok "$AT_DENY owner is root: N/A"
    log_ok "$AT_DENY permission <= 640: N/A"
  fi

  log "==========================================================="
}

remediate() {
  if [ "$DETECT_STATUS" = "PASS" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    REMEDIATE_STATUS="PASS"
    log_info "at command and related access files are properly configured. No change required."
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

  patch_at_bin
  patch_access_file_if_exists "$AT_ALLOW"
  patch_access_file_if_exists "$AT_DENY"

  take_snapshot "POST"
  if is_secure_from_snapshot "POST"; then
    REMEDIATE_STATUS="PASS"
  else
    REMEDIATE_STATUS="FAIL"
  fi
}

write_json() {
  local backed="[]"
  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    local i b
    backed="["
    for i in "${!BACKED_UP_FILES[@]}"; do
      b="$(json_escape_multiline "${BACKED_UP_FILES[$i]}")"
      [ "$i" -gt 0 ] && backed+=","
      backed+="\"$b\""
    done
    backed+="]"
  fi

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["IA-5"],
  "check_target": "at file owner and permission settings",
  "discussion": "Good: at command is restricted and related access files (if present) are owned by root with permission <= 640.\\nVulnerable: at command is usable by other users or related files have improper owner/permission.",
  "check_content": "Check /usr/bin/at owner and whether 'other' permissions are disabled. Check /etc/at.allow and /etc/at.deny owner(root) and permission(<=640) if files exist.",
  "fix_text": "Set /usr/bin/at owner to root and restrict permission (chmod 4750). If /etc/at.allow or /etc/at.deny exists, set owner root and permission 640.",
  "payload": {
    "severity": "medium",
    "port": [],
    "service": ["atd"],
    "protocol": [],
    "threat": ["Abuse of scheduled job execution"],
    "TTP": ["T1053.001"],
    "files_checked": ["$AT_BIN", "$AT_ALLOW", "$AT_DENY"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "at_binary_exists": "$DETECT_AT_BIN_EXISTS",
      "at_owner_root": "$DETECT_AT_BIN_OWNER_ROOT",
      "at_other_disabled": "$DETECT_AT_BIN_OTHER_DISABLED",
      "at_permission": "$DETECT_AT_BIN_PERM",
      "at_allow_exists": "$DETECT_ALLOW_EXISTS",
      "at_allow_owner_root": "$DETECT_ALLOW_OWNER_ROOT",
      "at_allow_perm_ok": "$DETECT_ALLOW_PERM_OK",
      "at_allow_permission": "$DETECT_ALLOW_PERM",
      "at_deny_exists": "$DETECT_DENY_EXISTS",
      "at_deny_owner_root": "$DETECT_DENY_OWNER_ROOT",
      "at_deny_perm_ok": "$DETECT_DENY_PERM_OK",
      "at_deny_permission": "$DETECT_DENY_PERM",
      "backup_files": []
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "at_binary_exists": "$POST_AT_BIN_EXISTS",
      "at_owner_root": "$POST_AT_BIN_OWNER_ROOT",
      "at_other_disabled": "$POST_AT_BIN_OTHER_DISABLED",
      "at_permission": "$POST_AT_BIN_PERM",
      "at_allow_exists": "$POST_ALLOW_EXISTS",
      "at_allow_owner_root": "$POST_ALLOW_OWNER_ROOT",
      "at_allow_perm_ok": "$POST_ALLOW_PERM_OK",
      "at_allow_permission": "$POST_ALLOW_PERM",
      "at_deny_exists": "$POST_DENY_EXISTS",
      "at_deny_owner_root": "$POST_DENY_OWNER_ROOT",
      "at_deny_perm_ok": "$POST_DENY_PERM_OK",
      "at_deny_permission": "$POST_DENY_PERM",
      "backup_files": $backed
    }
  ]
}
EOF
}

main() {
  init_path

  if [ "$EUID" -ne 0 ]; then
    log_error "Root privileges are required. (sudo bash $0)"
    exit 1
  fi

  log "============================================================"
  log "          [U-65] at File Owner and Permission Settings"
  log "============================================================"
  log_info "$TS"
  log_info "assessment file: $ASSESSMENT_FILE"

  detect
  remediate

  if [ "$DETECT_STATUS" != "PASS" ]; then
    print_remediate_result
    write_json
    log_info "Log file: $LOG_FILE"
    log_info "Result JSON: $JSON_FILE"
    if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
      local joined=""
      local b
      for b in "${BACKED_UP_FILES[@]}"; do
        joined+="${joined:+ }$b"
      done
      log_info "Backup files: $joined"
    else
      log_info "Backup files: none"
    fi
  else
    write_json
  fi
}

main

