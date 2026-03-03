#!/bin/bash
# U-05: root PATH '.' 포함 여부 점검

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"

LOG_FILE="$DIR/logs/U-05.log"
JSON_FILE="$DIR/results/U-05.json"
BACKUP_DIR="$DIR/backup/U-05"

# PATH 설정 파일 점검 대상
TARGET_FILES=(
  /etc/profile
  /root/.profile
  /root/.bash_profile
  /root/.bashrc
  /root/.cshrc
  /root/.login
  /root/.kshrc
)

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="SKIPPED"
DO_REMEDIATE="no"

# BF/AF
BF_ROOT_PATH=""
BF_ROOT_PATH_DOT="no"
BF_PATH_CONFIG_EVIDENCE=()   # file:line:content (dot 포함)
AF_ROOT_PATH=""
AF_ROOT_PATH_DOT="no"
AF_PATH_CONFIG_EVIDENCE=()

BACKUP_FILES=()

# -----------------------------
# 경로/로그/백업
# -----------------------------
init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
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
  local ts base name backup_file
  mkdir -p "$BACKUP_DIR"

  ts="$(date '+%Y%m%d_%H%M%S')"
  base="$(basename "$src")"
  name="${base}.${ts}.bak"
  backup_file="$BACKUP_DIR/$name"

  if [ -f "$src" ]; then
    cp -p -- "$src" "$backup_file"
    BACKUP_FILES+=("$backup_file")
    log_backup "$src -> $backup_file"
  else
    log_backup "$src no backup (file not found)"
  fi
}

# -----------------------------
# 핵심: PATH에 '.'(dot) 세그먼트 포함 여부만 점검
# - 세그먼트가 "." 이거나 "./" 로 시작하면 취약으로 판단
# -----------------------------
has_dot_segment() {
  local p="$1"
  p="$(printf '%s' "$p" | sed -E 's/[[:space:]]+//g')"

  # ':'로 split해서 세그먼트 단위로 검사
  local seg
  IFS=':' read -r -a _parts <<< "$p"
  local n="${#_parts[@]}"
  local i=0
  for seg in "${_parts[@]}"; do
    i=$((i+1))
    [ -n "$seg" ] || continue
    # KISA 가이드: 끝의 "." (정확히)는 허용
    if [ "$i" -eq "$n" ] && [ "$seg" = "." ]; then
      continue
    fi
    if [ "$seg" = "." ] || echo "$seg" | grep -Eq '^\./' ; then
      return 0
    fi
  done
  return 1
}

# 파일 내 PATH 라인에서 값 뽑기 (간단 파싱)
extract_path_value_from_line() {
  local line="$1"
  local v
  v="$(printf '%s' "$line" \
    | sed -E 's/^[[:space:]]*export[[:space:]]+//; s/^[[:space:]]*PATH[[:space:]]*=[[:space:]]*//; s/[[:space:]]*$//')"
  v="$(printf '%s' "$v" | sed -E 's/^["'\''"]|["'\''"]$//g')"
  printf '%s' "$v"
}

# "." 세그먼트를 끝으로 이동 (KISA 가이드: 끝 위치 허용), "./"로 시작하는 상대경로 세그먼트는 제거
sanitize_path_dot_to_end() {
  local p="$1"
  p="$(printf '%s' "$p" | sed -E 's/[[:space:]]+//g')"

  local out=() has_dot=0
  local seg
  IFS=':' read -r -a _parts <<< "$p"
  for seg in "${_parts[@]}"; do
    [ -n "$seg" ] || continue
    if [ "$seg" = "." ]; then
      has_dot=1
    elif echo "$seg" | grep -Eq '^\./' ; then
      continue
    else
      out+=("$seg")
    fi
  done

  [ "$has_dot" -eq 1 ] && out+=(".")

  local joined=""
  local i
  for i in "${!out[@]}"; do
    joined+="${out[$i]}"
    [ "$i" -lt $((${#out[@]}-1)) ] && joined+=":"
  done
  printf '%s' "$joined"
}

join_top_n_lines() {
  local n="$1"; shift
  local i=0
  for x in "$@"; do
    i=$((i+1))
    printf '%s\n' "$x"
    [ "$i" -ge "$n" ] && break
  done
}

# Detect (BF)
detect_bf() {
  BF_PATH_CONFIG_EVIDENCE=()

  log "============================================================"
  log "      [U-05] Root PATH '.' inclusion check"
  log "============================================================"
  log_info "assessment time: $(date '+%Y-%m-%d %H:%M:%S')"
  log_info "assessment files: PATH, ${TARGET_FILES[*]}"
  log "============================================================"

  # root PATH 확보
  BF_ROOT_PATH="$(su -s /bin/bash -c 'echo "$PATH"' root 2>/dev/null)"
  [ -n "$BF_ROOT_PATH" ] || BF_ROOT_PATH="$PATH"

  if has_dot_segment "$BF_ROOT_PATH"; then
    BF_ROOT_PATH_DOT="yes"
  else
    BF_ROOT_PATH_DOT="no"
  fi

  # 설정 파일 내 PATH 라인 점검( '.' 세그먼트 포함 여부 )
  for f in "${TARGET_FILES[@]}"; do
    [ -f "$f" ] || continue
    [ -r "$f" ] || continue

    while IFS= read -r src; do
      local line_no content val
      line_no="$(printf '%s' "$src" | cut -d: -f1)"
      content="$(printf '%s' "$src" | cut -d: -f2-)"
      val="$(extract_path_value_from_line "$content")"
      [ -n "$val" ] || continue

      if has_dot_segment "$val"; then
        BF_PATH_CONFIG_EVIDENCE+=("$f:$line_no:$content")
      fi
    done < <(sed -e '/^[[:space:]]*#/d' "$f" 2>/dev/null | grep -nE '(^|[[:space:]])PATH[[:space:]]*=' 2>/dev/null | head -n 50)
  done

  # 판정: root PATH에 dot 있거나, 설정 파일 PATH에 dot 있으면 FAIL
  DETECT_STATUS="PASS"
  if [ "$BF_ROOT_PATH_DOT" = "yes" ]; then DETECT_STATUS="FAIL"; fi
  if [ "${#BF_PATH_CONFIG_EVIDENCE[@]}" -gt 0 ]; then DETECT_STATUS="FAIL"; fi

  log "======================= Detect Result ======================="
  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
  else
    log_detected "Detect Status: FAIL"
  fi

  log_info "Root PATH: $BF_ROOT_PATH"
  log_info "Root PATH contains '.': $BF_ROOT_PATH_DOT"

  if [ "${#BF_PATH_CONFIG_EVIDENCE[@]}" -gt 0 ]; then
    log_detected "Vulnerable PATH settings found in config files (top):"
    while IFS= read -r line; do
      log "  - $line"
    done < <(join_top_n_lines 10 "${BF_PATH_CONFIG_EVIDENCE[@]}")
  fi

  log "============================================================"
}

# AF 수집
detect_af_silent() {
  AF_PATH_CONFIG_EVIDENCE=()

  AF_ROOT_PATH="$(su -s /bin/bash -c 'echo "$PATH"' root 2>/dev/null)"
  [ -n "$AF_ROOT_PATH" ] || AF_ROOT_PATH="$PATH"

  if has_dot_segment "$AF_ROOT_PATH"; then
    AF_ROOT_PATH_DOT="yes"
  else
    AF_ROOT_PATH_DOT="no"
  fi

  for f in "${TARGET_FILES[@]}"; do
    [ -f "$f" ] || continue
    [ -r "$f" ] || continue

    while IFS= read -r src; do
      local line_no content val
      line_no="$(printf '%s' "$src" | cut -d: -f1)"
      content="$(printf '%s' "$src" | cut -d: -f2-)"
      val="$(extract_path_value_from_line "$content")"
      [ -n "$val" ] || continue

      if has_dot_segment "$val"; then
        AF_PATH_CONFIG_EVIDENCE+=("$f:$line_no:$content")
      fi
    done < <(sed -e '/^[[:space:]]*#/d' "$f" 2>/dev/null | grep -nE '(^|[[:space:]])PATH[[:space:]]*=' 2>/dev/null | head -n 50)
  done
}

# 수정
remediate() {
  if [ "$DETECT_STATUS" != "FAIL" ]; then
    log_info "Not vulnerable. Remediation skipped."
    REMEDIATE_STATUS="PASS"
    # AF=BF
    AF_ROOT_PATH="$BF_ROOT_PATH"
    AF_ROOT_PATH_DOT="$BF_ROOT_PATH_DOT"
    AF_PATH_CONFIG_EVIDENCE=("${BF_PATH_CONFIG_EVIDENCE[@]}")
    return 0
  fi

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

  if [ "$DO_REMEDIATE" = "no" ]; then
    REMEDIATE_STATUS="SKIPPED"
    log_info "Remediation skipped by user request."
    AF_ROOT_PATH="$BF_ROOT_PATH"
    AF_ROOT_PATH_DOT="$BF_ROOT_PATH_DOT"
    AF_PATH_CONFIG_EVIDENCE=("${BF_PATH_CONFIG_EVIDENCE[@]}")
    log "====================== Remediate Result ======================="
    log_detected "Remediate Status: SKIPPED"
    log_detected "System remains vulnerable (user skipped remediation)."
    log "==============================================================="
    return 0
  fi

  log "========================= Remediation ========================="

  # 설정 파일 PATH 라인에서 '.' 세그먼트 제거
  local files_to_fix=() seen=""
  for e in "${BF_PATH_CONFIG_EVIDENCE[@]}"; do
    local f
    f="$(printf '%s' "$e" | cut -d: -f1)"
    if ! printf '%s\n' "$seen" | grep -qxF "$f"; then
      files_to_fix+=("$f")
      seen="$(printf '%s\n%s' "$seen" "$f")"
    fi
  done

  for f in "${files_to_fix[@]}"; do
    [ -f "$f" ] || continue
    [ -r "$f" ] || continue

    backup "$f"

    local tmp
    tmp="$(mktemp)"
    while IFS= read -r line; do
      if echo "$line" | grep -Eq '^[[:space:]]*#'; then
        echo "$line" >>"$tmp"
        continue
      fi

      if echo "$line" | grep -Eq '(^|[[:space:]])PATH[[:space:]]*='; then
        local val new_val
        val="$(extract_path_value_from_line "$line")"
        new_val="$(sanitize_path_dot_to_end "$val")"

        if echo "$line" | grep -Eq '^[[:space:]]*export[[:space:]]+PATH'; then
          echo "export PATH=$new_val" >>"$tmp"
        else
          echo "PATH=$new_val" >>"$tmp"
        fi

        log_patched "$f removed '.' segment from PATH"
      else
        echo "$line" >>"$tmp"
      fi
    done <"$f"
    mv -f "$tmp" "$f"
  done

  # 조치 후 상태(AF) 수집
  detect_af_silent

  log "====================== Remediate Result ======================="
  if [ "$AF_ROOT_PATH_DOT" = "no" ] && [ "${#AF_PATH_CONFIG_EVIDENCE[@]}" -eq 0 ]; then
    REMEDIATE_STATUS="PASS"
    log_ok "Remediate Status: PASS"
    log_ok "All required settings are applied."
  else
    REMEDIATE_STATUS="FAIL"
    log_detected "Remediate Status: FAIL"
    log_detected "System still vulnerable or errors occurred."
  fi
  log "==============================================================="
}

# JSON
json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

to_json_array_top() {
  local n="$1"; shift
  local i=0
  printf '['
  for x in "$@"; do
    i=$((i+1))
    printf '"%s"' "$(json_escape "$x")"
    [ "$i" -ge "$n" ] && break
    if [ "$i" -lt "$n" ] && [ "$i" -lt "$#" ]; then
      printf ','
    fi
  done
  printf ']'
}

write_json() {
  local bf_cfg_top af_cfg_top backup_top
  bf_cfg_top="$(to_json_array_top 10 "${BF_PATH_CONFIG_EVIDENCE[@]}")"
  af_cfg_top="$(to_json_array_top 10 "${AF_PATH_CONFIG_EVIDENCE[@]}")"
  backup_top="$(to_json_array_top 10 "${BACKUP_FILES[@]}")"

  cat >"$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-2", "AC-6"],
  "check_target": "Prevent PATH hijacking by removing '.' from root PATH",
  "discussion": "Good: Root PATH does not include '.' as a path segment.\\nVulnerable: Root PATH includes '.' (current directory), which may allow malicious command execution via PATH hijacking.",
  "check_content": "[Linux]\\n# su - root\\n# echo \\$PATH\\n- Ensure '.' is not included as a PATH segment (e.g., '.:' or ':.' or ':/./')\\n\\n# Review PATH config files\\n- /etc/profile, /root/.profile, /root/.bash_profile, /root/.bashrc, etc.",
  "fix_text": "[Linux]\\nStep 1) Remove '.' segment from PATH in config files.\\nStep 2) Re-login (or source the profile) to apply changes.",
  "payload": {
    "severity": "high",
    "port": [],
    "service": ["shell", "environment"],
    "protocol": [],
    "threat": ["PATH hijacking", "Malicious command execution"],
    "TTP": ["T1574.007"],
    "files_checked": ["/etc/profile", "/root/.profile", "/root/.bash_profile", "/root/.bashrc", "/root/.cshrc", "/root/.login", "/root/.kshrc"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "root_path": "$(json_escape "$BF_ROOT_PATH")",
      "root_path_contains_dot": "$BF_ROOT_PATH_DOT",
      "path_config_evidence_top": $bf_cfg_top
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "root_path": "$(json_escape "$AF_ROOT_PATH")",
      "root_path_contains_dot": "$AF_ROOT_PATH_DOT",
      "path_config_evidence_top": $af_cfg_top,
      "backup_files_top": $backup_top
    }
  ]
}
EOF
}

# -----------------------------
# Main
# -----------------------------
main() {
  init_path

  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    log_error "Root privileges are required. Run with sudo."
    exit 1
  fi

  detect_bf
  local initial="$DETECT_STATUS"

  remediate
  write_json

  if [ "$initial" = "FAIL" ]; then
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    for f in "${BACKUP_FILES[@]}"; do
      log_info "$f"
    done
    log_info "Exit."
  fi
}

main "$@"