#!/usr/bin/env bash
# run_all.sh — Run all KISA U-XX.sh scripts sequentially.
# Usage:
#   sudo bash Ubuntu/run_all.sh -y     # auto-remediate all
#   sudo bash Ubuntu/run_all.sh -n     # detect only (no changes)
#   sudo bash Ubuntu/run_all.sh        # interactive (prompts each script)

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PASS_ARG="${1:-}"   # -y, -n, or empty (interactive)

SCRIPTS=(
  U-01 U-02 U-03 U-04 U-05 U-06 U-07 U-08 U-09 U-10
  U-11 U-12 U-13 U-14 U-15 U-16 U-17 U-18 U-19 U-20
  U-21 U-22 U-23 U-24 U-25 U-26 U-27 U-28 U-29 U-30
  U-31 U-32 U-33 U-34 U-35 U-36 U-37 U-38 U-39 U-40
  U-41 U-42 U-43 U-44 U-45 U-46 U-47 U-48 U-49 U-50 U-51
  U-52 U-53 U-54 U-55 U-56 U-57 U-58 U-59 U-60 U-61 U-62
  U-63 U-64 U-65 U-66 U-67 U-68 U-69 U-70 U-71 U-72
)

TOTAL_SCRIPTS=${#SCRIPTS[@]}
DONE=0
PASS_COUNT=0; FAIL_COUNT=0; SKIPPED_COUNT=0; ERR_COUNT=0; SKIP_COUNT=0

declare -a SUMMARY_LINES=()

# 색상
C_RESET=$'\033[0m'
C_BOLD=$'\033[1m'
C_GREEN=$'\033[32m'
C_RED=$'\033[31m'
C_YELLOW=$'\033[33m'
C_GRAY=$'\033[90m'
C_CYAN=$'\033[36m'

# 진행바 출력 함수
# $1=완료수, $2=전체수, $3=현재 항목ID, $4=상태라벨
draw_progress() {
  local done=$1
  local total=$2
  local current_id=$3
  local last_status="${4:-}"

  local bar_width=40
  local filled=$(( done * bar_width / total ))
  local empty=$(( bar_width - filled ))
  local pct=$(( done * 100 / total ))

  local bar=""
  for (( i=0; i<filled; i++ )); do bar+="█"; done
  for (( i=0; i<empty;  i++ )); do bar+="░"; done

  # 상태 색상
  local status_colored=""
  case "$last_status" in
    PASS)    status_colored="${C_GREEN}PASS${C_RESET}" ;;
    FAIL)    status_colored="${C_RED}FAIL${C_RESET}" ;;
    SKIPPED) status_colored="${C_YELLOW}SKIPPED${C_RESET}" ;;
    ERR)     status_colored="${C_RED}ERR${C_RESET}" ;;
    *)       status_colored="${C_GRAY}---${C_RESET}" ;;
  esac

  # 커서를 진행바 영역(3줄) 위로 이동 후 덮어쓰기
  printf "\033[3A"
  printf "\r\033[K  ${C_BOLD}[%s]${C_RESET}  %3d%%  (%d/%d)\n" "$bar" "$pct" "$done" "$total"
  printf "\r\033[K  현재: ${C_CYAN}%-6s${C_RESET}   완료: %s\n" "$current_id" "$status_colored"
  printf "\r\033[K  ${C_GREEN}PASS:%-3d${C_RESET}  ${C_RED}FAIL:%-3d${C_RESET}  ${C_YELLOW}SKIPPED:%-3d${C_RESET}  ${C_GRAY}ERR:%-3d${C_RESET}\n" \
    "$PASS_COUNT" "$FAIL_COUNT" "$SKIPPED_COUNT" "$ERR_COUNT"
}

get_detect_status() {
  local id="$1"
  local json_file="$SCRIPT_DIR/results/${id}.json"
  if [ ! -f "$json_file" ]; then echo "NO_JSON"; return; fi
  local status
  status=$(grep -A3 '"phase": "detect"' "$json_file" | grep '"status"' | head -1 \
           | sed 's/.*"status":[[:space:]]*"\([^"]*\)".*/\1/')
  [ -z "$status" ] && echo "PARSE_ERR" || echo "$status"
}

mkdir -p "$SCRIPT_DIR/logs" "$SCRIPT_DIR/results" "$SCRIPT_DIR/backup"

# 헤더 출력
echo ""
echo -e "  ${C_BOLD}KISA RMF — 전체 점검 실행${C_RESET}  (총 ${TOTAL_SCRIPTS}개 항목)"
echo ""

# 진행바가 차지할 3줄 미리 확보
printf "\n\n\n"

# 초기 진행바
draw_progress 0 "$TOTAL_SCRIPTS" "---" ""

for id in "${SCRIPTS[@]}"; do
  script="$SCRIPT_DIR/${id}.sh"

  if [ ! -f "$script" ]; then
    SUMMARY_LINES+=("$(printf '  %-6s  %-8s  %s' "$id" "SKIP" "script not found")")
    ((SKIP_COUNT++)) || true
    continue
  fi

  # 스크립트 출력을 로그 파일로만 리다이렉트 (진행바 보호)
  log_out="$SCRIPT_DIR/logs/${id}.run.log"
  if bash "$script" $PASS_ARG > "$log_out" 2>&1; then
    exit_ok=true
  else
    exit_ok=false
  fi

  detect_status=$(get_detect_status "$id")
  ((DONE++)) || true

  if [ "$exit_ok" = false ]; then
    status_label="ERR"; ((ERR_COUNT++)) || true
  elif [ "$detect_status" = "PASS" ]; then
    status_label="PASS"; ((PASS_COUNT++)) || true
  elif [ "$detect_status" = "FAIL" ]; then
    status_label="FAIL"; ((FAIL_COUNT++)) || true
  elif [ "$detect_status" = "SKIPPED" ]; then
    status_label="SKIPPED"; ((SKIPPED_COUNT++)) || true
  elif [ "$detect_status" = "NO_JSON" ]; then
    status_label="ERR"; ((ERR_COUNT++)) || true; detect_status="no result JSON"
  else
    status_label="ERR"; ((ERR_COUNT++)) || true
  fi

  SUMMARY_LINES+=("$(printf '  %-6s  %-8s  detect=%s' "$id" "$status_label" "$detect_status")")
  draw_progress "$DONE" "$TOTAL_SCRIPTS" "$id" "$status_label"
done

# 완료 후 진행바 마지막 상태
draw_progress "$DONE" "$TOTAL_SCRIPTS" "완료" ""

echo ""
echo ""
echo -e "════════════════════════════════════════════════════════════════"
echo -e "  Per-Script Detect Results"
echo -e "════════════════════════════════════════════════════════════════"
for line in "${SUMMARY_LINES[@]}"; do
  # 상태별 색상 적용
  if   [[ "$line" == *"PASS"* ]];    then echo -e "${C_GREEN}${line}${C_RESET}"
  elif [[ "$line" == *"FAIL"* ]];    then echo -e "${C_RED}${line}${C_RESET}"
  elif [[ "$line" == *"SKIPPED"* ]]; then echo -e "${C_YELLOW}${line}${C_RESET}"
  elif [[ "$line" == *"ERR"* ]];     then echo -e "${C_RED}${line}${C_RESET}"
  else echo "$line"
  fi
done
echo -e "════════════════════════════════════════════════════════════════"
echo -e "  Summary: Total=${DONE}  ${C_GREEN}PASS=${PASS_COUNT}${C_RESET}  ${C_RED}FAIL=${FAIL_COUNT}${C_RESET}  ${C_YELLOW}SKIPPED=${SKIPPED_COUNT}${C_RESET}  ${C_RED}ERR=${ERR_COUNT}${C_RESET}  SKIP=${SKIP_COUNT}"
echo -e "════════════════════════════════════════════════════════════════"
echo ""
