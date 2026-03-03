#!/bin/bash
# U-51 : 계정이 존재하지 않는 GID 점검 

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-51.log"
JSON_FILE="$DIR/results/U-51.json"
BACKUP_DIR="$DIR/backup/U-51"

PASSWD_FILE="/etc/passwd"
GROUP_FILE="/etc/group"
GSHADOW_FILE="/etc/gshadow"

PASSWD_GID_ISSUES=()
GROUP_MEMBER_ISSUES=()
CANDIDATE_GROUPS=()
n1=0
n2=0
n3=0

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
# [INFO] -> white
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
# [OK] -> green, BOLD
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
# [DETECTED] -> orange (yellow), BOLD
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
# [ERROR] -> red, BOLD
log_error() { echo -e "\033[31m\033[1m[ERROR] $*\033[0m"; log_file "[ERROR] $*"; }
# [BACKUP] -> white
log_backup() { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
# [PATCHED] -> green, BOLD
log_patched() { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
    local src="$1"
    local ts base name
    mkdir -p "$BACKUP_DIR"

    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    BACKUP_FILE="$BACKUP_DIR/$name"

    if [ -f "$src" ]; then
        cp -p -- "$src" "$BACKUP_FILE"
        log_backup "$src -> $name"
    else
        log_backup "$src no backup"
    fi
}

###############################################
# 1. 사용자가 참조하는 GID가 group에 없는경우
###############################################
chk_passwd_GID() {
  while IFS=: read -r user gid uid home; do
    if ! grep -q "^[^:]*:[^:]*:${gid}:" "$GROUP_FILE"; then
      PASSWD_GID_ISSUES+=("${user}:${uid}:${gid}")
    fi
  done < "$1/passwd_user_gid.txt"
}

###############################################
# 2) /etc/group 멤버에 있으나 /etc/passwd에 없는 계정 탐지
###############################################
chk_group_member() {
  while IFS=: read -r gname _ gid members; do
    [ -z "$members" ] && continue
    IFS=, read -ra arr <<< "$members"

    for u in "${arr[@]}"; do
      if ! getent passwd "$u" >/dev/null; then
        GROUP_MEMBER_ISSUES+=("${gname}:${gid}:${u}")
      fi
    done
  done < "$GROUP_FILE"
}

###############################################
# 3) GID>=1000 이면서 멤버 없고 passwd에서도 미사용인 그룹 탐지
###############################################
list_candidates() {
  while IFS=: read -r gname gid members; do
    (( gid >= 1000 )) || continue
    [ -z "$members" ] || continue

    if ! grep -q "${gid}" "$1/passwd_primary_gids.txt"; then
      CANDIDATE_GROUPS+=("${gname}:${gid}")
    fi
  done < <(awk -F: '{print $1 ":" $3 ":" $4}' "$GROUP_FILE")
}

detect() {
    log "============================================================="
    log "\t[U-51] Prohibit GIDs with no associated account"
    log "============================================================="
    log_info $TS
    log_info "assessment file: $PASSWD_FILE && $GROUP_FILE"

  TMPDIR="$(mktemp -d)"
  trap 'rm -rf "$TMPDIR"' EXIT

  ###############################################
  # 1) 전처리: 사용 중인 GID 목록 추출(중복 제거)
  ###############################################
  # awk -F: '{print $3 ":" $1}' "$GROUP_FILE" | sort -n > "$TMPDIR/group_gid_name.txt"
  awk -F: '{print $4}' "$PASSWD_FILE" | sort -u > "$TMPDIR/passwd_primary_gids.txt"
  awk -F: '{print $1 ":" $4 ":" $3 ":" $6}' "$PASSWD_FILE" | sort > "$TMPDIR/passwd_user_gid.txt"

  chk_passwd_GID "$TMPDIR"
  chk_group_member 
  list_candidates "$TMPDIR"

  if [[ ${#PASSWD_GID_ISSUES[@]} -gt 0 || 
        ${#GROUP_MEMBER_ISSUES[@]} -gt 0 || 
        ${#CANDIDATE_GROUPS[@]} -gt 0 ]]; then
    DETECT_STATUS="FAIL"
  fi
  
  n1=${#PASSWD_GID_ISSUES[@]}
  n2=${#GROUP_MEMBER_ISSUES[@]}
  n3=${#CANDIDATE_GROUPS[@]}

  log "\n======================= Detect Result ======================="
  if [[ "$DETECT_STATUS" == "FAIL" ]]; then
    log_detected "U-51 status: $DETECT_STATUS"
  else
    log_ok "U-51 status: $DETECT_STATUS"
  fi

  if (( n1 > 0 )); then
    log_detected "Missing primary GID referenced in passwd: $n1"
  else
    log_ok "Missing primary GID referenced in passwd: $n1"
  fi

  if (( n2 > 0 )); then
    log_detected "Stale group members not in passwd: $n2"
  else
    log_ok "Stale group members not in passwd: $n2"
  fi

  if (( n3 > 0 )); then
    log_detected "Unused group candidates: $n3"
  else
    log_ok "Unused group candidates: $n3"
  fi
  log "=============================================================\n"
}

# =========================================================
# [조치 1] PASSWD_GID_ISSUES 처리
# 내용: /etc/group에 없는 GID를 가진 계정 -> $QUARANTINE_GROUP으로 이동
# =========================================================
fix_passwd_gid_issues() {
  local QUARANTINE_GROUP="isa_quarantine"
  [ ${#PASSWD_GID_ISSUES[@]} -eq 0 ] && return 0
  
  if ! getent group "$QUARANTINE_GROUP" > /dev/null; then
    if groupadd "$QUARANTINE_GROUP"; then
      log_info "Created quarantine group: $QUARANTINE_GROUP"
    else
      log_error "Failed to create quarantine group: $QUARANTINE_GROUP"
        return 1
    fi
  fi
    
  for item in "${PASSWD_GID_ISSUES[@]}"; do
    local target_user="${item%%:*}"
    if usermod -g "$QUARANTINE_GROUP" "$target_user" >/dev/null 2>&1; then
      log_patched "Moved user: $target_user to group '$QUARANTINE_GROUP'"
      ((n1--))
    else
      log_error "Failed to move user: $target_user"
      return 1
    fi
  done
  return 0
}

# =========================================================
# [조치 2] GROUP_MEMBER_ISSUES 처리
# 내용: 그룹 멤버에 있지만 실제 계정은 없음 -> "그룹 멤버에서 제거(gpasswd -d)"
# =========================================================
fix_group_member_issues() {
  [ ${#GROUP_MEMBER_ISSUES[@]} -eq 0 ] && return 0

  for item in "${GROUP_MEMBER_ISSUES[@]}"; do
    local gname=$(echo "$item" | cut -d: -f1)
    local gid=$(echo "$item" | cut -d: -f2)
    local target_member=$(echo "$item" | cut -d: -f3)

    if gpasswd -d "$target_member" "$gname" >/dev/null 2>&1; then
      log_patched "Removed ghost member '$target_member' from group '$gname'"
      ((n2--))
      CANDIDATE_GROUPS+=("${gname}:${gid}")
    else
      log_error "Failed to remove member '$target_member' from '$gname'"
      return 1
    fi
  done
  return 0
}

# =========================================================
# [조치 3] CANDIDATE_GROUPS 처리
# 내용: 멤버도 없고 passwd에서도 안 쓰는 그룹 -> "그룹 삭제(groupdel)"
# =========================================================
fix_unused_groups() {
  [ ${#CANDIDATE_GROUPS[@]} -eq 0 ] && return 0
  for item in "${CANDIDATE_GROUPS[@]}"; do
    local gname="${item%%:*}"

    if groupdel "$gname" >/dev/null 2>&1; then
      log_patched "Deleted unused group: $gname"
      ((n3--))
    else
      log_error "Failed to delete group: $gname"
      return 1
    fi
  done
  return 0
}

remediate() {
  local total_fail=0
  DO_REMEDIATE="no"

  if [ "$DETECT_STATUS" != "FAIL" ]; then
    log_info "Not vulnerable. Remediation skipped."
    REMEDIATE_STATUS="PASS"
    return
  fi

  ## 조치 여부 묻기
  if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
      DO_REMEDIATE="yes"
  elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
      DO_REMEDIATE="no"
  else
      read -rp "Proceed with remediation? (Y/n): " answer
      case "$answer" in
          [Yy]|"") DO_REMEDIATE="yes" ;;
          [Nn])    DO_REMEDIATE="no"  ;;
          *)       DO_REMEDIATE="yes" ;;
      esac
  fi

  log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

  if [ "$DO_REMEDIATE" == "no" ]; then
      log_info "Remediation skipped by user request."
      return
  fi

  backup "$PASSWD_FILE"
  backup "$GROUP_FILE"
  backup "$GSHADOW_FILE"

  fix_group_member_issues || ((total_fail++))
  fix_passwd_gid_issues || ((total_fail++))
  n3=${#CANDIDATE_GROUPS[@]}
  fix_unused_groups || ((total_fail++))
  
  if [ $total_fail -eq 0 ]; then
    REMEDIATE_STATUS="PASS"
    log_info "All remediation actions completed successfully."
  else
    REMEDIATE_STATUS="FAIL"
    log_error "Some remediation actions failed. Check logs."
  fi

  log "\n===================== Remediate Result ======================"
  if [[ "$REMEDIATE_STATUS" == "FAIL" ]]; then
    log_detected "U-51 status: $REMEDIATE_STATUS"
  else
    log_ok "U-51 status: $REMEDIATE_STATUS"
  fi

  if (( n1 > 0 )); then
    log_detected "Missing primary GID referenced in passwd: $n1"
  else
    log_ok "Missing primary GID referenced in passwd: $n1"
  fi

  if (( n2 > 0 )); then
    log_detected "Stale group members not in passwd: $n2"
  else
    log_ok "Stale group members not in passwd: $n2"
  fi

  if (( n3 > 0 )); then
    log_detected "Unused group candidates: $n3"
  else
    log_ok "Unused group candidates: $n3"
  fi
  log "=============================================================\n"

  log_info $LOG_FILE
  log_info $JSON_FILE
  log_info $BACKUP_FILE
}

write_json() {
  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["SC-7"],
  "check_target": "Prohibit GIDs without corresponding accounts",
  "discussion": "Compliant (Good): Unnecessary groups that are not required for system administration or operation have been removed.\nVulnerable: Unnecessary groups that are not required for system administration or operation exist on the system.",
  "check_content": "#cat /etc/group\n #cat /etc/passwd",
  "fix_text": "Groups that have no associated user accounts and are not used for system administration or operation, as well as groups that do have associated user accounts but are not used for system administration or operation, shall be removed in accordance with the security configuration procedures below.",
  "payload": {
    "severity": "low",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": [],
    "TTP": [],
    "files_checked": ["$PASSWD_FILE", "$GROUP_FILE"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "Missing primary GID referenced in passwd": "${#PASSWD_GID_ISSUES[@]}",
      "Stale group members not in passwd": "${#GROUP_MEMBER_ISSUES[@]}",
      "Unused group candidates": "${#CANDIDATE_GROUPS[@]}"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "Missing primary GID referenced in passwd": "$n1",
      "Stale group members not in passwd": "$n2",
      "Unused group candidates": "$n3"
    }
  ]
}
EOF
}

main() {
  init_path
  detect
  remediate
  write_json
}

main
