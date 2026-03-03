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
  U-41 U-42 U-44 U-45 U-46 U-47 U-48 U-49 U-50 U-51
  U-52 U-53 U-54 U-55 U-56 U-57 U-58 U-60 U-61 U-62
  U-63 U-64 U-65 U-66 U-67 U-68 U-69 U-70 U-71
)

TOTAL=0; PASS_COUNT=0; FAIL_COUNT=0; ERR_COUNT=0; SKIP_COUNT=0

# Per-script result summary (populated after each run)
declare -a SUMMARY_LINES=()

get_detect_status() {
  local id="$1"
  local json_file="$SCRIPT_DIR/results/${id}.json"
  if [ ! -f "$json_file" ]; then
    echo "NO_JSON"
    return
  fi
  # Extract the detect phase status from JSON
  local status
  status=$(grep -A3 '"phase": "detect"' "$json_file" | grep '"status"' | head -1 | sed 's/.*"status":[[:space:]]*"\([^"]*\)".*/\1/')
  if [ -z "$status" ]; then
    echo "PARSE_ERR"
  else
    echo "$status"
  fi
}

for id in "${SCRIPTS[@]}"; do
  script="$SCRIPT_DIR/${id}.sh"
  if [ ! -f "$script" ]; then
    echo "[SKIP] $id — script not found"
    SUMMARY_LINES+=("$(printf '  %-6s  %-8s  %s' "$id" "SKIP" "script not found")")
    ((SKIP_COUNT++)) || true
    continue
  fi
  ((TOTAL++)) || true
  echo ""
  if bash "$script" $PASS_ARG; then
    exit_ok=true
  else
    exit_ok=false
    echo "[WARN] $id exited with non-zero status"
  fi

  detect_status=$(get_detect_status "$id")

  if [ "$exit_ok" = false ]; then
    status_label="ERR"
    ((ERR_COUNT++)) || true
  elif [ "$detect_status" = "PASS" ]; then
    status_label="PASS"
    ((PASS_COUNT++)) || true
  elif [ "$detect_status" = "FAIL" ]; then
    status_label="FAIL"
    ((FAIL_COUNT++)) || true
  elif [ "$detect_status" = "NO_JSON" ]; then
    status_label="ERR"
    ((ERR_COUNT++)) || true
    detect_status="no result JSON"
  else
    status_label="ERR"
    ((ERR_COUNT++)) || true
  fi

  SUMMARY_LINES+=("$(printf '  %-6s  %-8s  detect=%s' "$id" "$status_label" "$detect_status")")
done

echo ""
echo "════════════════════════════════════════════════════════════════"
echo "  Per-Script Detect Results"
echo "════════════════════════════════════════════════════════════════"
for line in "${SUMMARY_LINES[@]}"; do
  echo "$line"
done
echo "════════════════════════════════════════════════════════════════"
echo "  Summary: Total=$TOTAL  PASS=$PASS_COUNT  FAIL=$FAIL_COUNT  ERR=$ERR_COUNT  SKIP=$SKIP_COUNT"
echo "════════════════════════════════════════════════════════════════"
