# 스크립트 향상 리스트 (54개 스크립트 전체 분석)

> 분석일: 2026-02-13
> 대상: Ubuntu/U-01.sh ~ U-69.sh (구현된 54개)
> 기준: 2021 KISA 상세가이드

---

## 미구현 항목 (18개)

| 항목코드 | 분류 | 점검항목 | 중요도 |
|----------|------|----------|--------|
| U-08 | 파일 및 디렉터리 관리 | /etc/shadow 파일 소유자 및 권한 설정 | 상 |
| U-09 | 파일 및 디렉터리 관리 | /etc/hosts 파일 소유자 및 권한 설정 | 상 |
| U-12 | 파일 및 디렉터리 관리 | /etc/services 파일 소유자 및 권한 설정 | 상 |
| U-13 | 파일 및 디렉터리 관리 | SUID, SGID, Sticky bit 설정 파일 점검 | 상 |
| U-14 | 파일 및 디렉터리 관리 | 사용자, 시스템 시작파일 및 환경파일 소유자 및 권한 설정 | 상 |
| U-15 | 파일 및 디렉터리 관리 | world writable 파일 점검 | 상 |
| U-16 | 파일 및 디렉터리 관리 | /dev에 존재하지 않는 device 파일 점검 | 상 |
| U-17 | 파일 및 디렉터리 관리 | $HOME/.rhosts, hosts.equiv 사용 금지 | 상 |
| U-18 | 파일 및 디렉터리 관리 | 접속 IP 및 포트 제한 | 상 |
| U-19 | 서비스 관리 | finger 서비스 비활성화 | 상 |
| U-20 | 서비스 관리 | Anonymous FTP 비활성화 | 상 |
| U-31 | 서비스 관리 | 스팸 메일 릴레이 제한 | 상 |
| U-40 | 서비스 관리 | 웹서비스 파일 업로드 및 다운로드 제한 | 상 |
| U-43 | 로그 관리 | 로그의 정기적 검토 및 보고 | 상 |
| U-59 | 파일 및 디렉터리 관리 | 숨겨진 파일 및 디렉토리 검색 및 제거 | 하 |
| U-70 | 서비스 관리 | expn, vrfy 명령어 제한 | 중 |
| U-71 | 서비스 관리 | Apache 웹 서비스 정보 숨김 | 중 |
| U-72 | 로그 관리 | 정책에 따른 시스템 로깅 설정 | 하 |

---

## A. 치명적 버그 (즉시 수정 필요)

| # | 대상 | 문제 | 상세 |
|---|------|------|------|
| A1 | **U-49** | JSON 완전 깨짐 | `check_content` 라인에 따옴표가 중간에 닫히고, `fix_text`는 따옴표가 아예 안 닫힘. JSON 파싱 불가능 |
| A2 | **U-48** | JSON 깨짐 | `fix_text` 안에 `"/etc/login.defs"` 처럼 이스케이프 안 된 쌍따옴표 포함 |
| A3 | **U-50** | JSON 깨짐 | `fix_text` 안에 `"/etc/group"` 이스케이프 안 된 쌍따옴표 |
| A4 | **U-54** | 조치 스크립트 생성 버그 | heredoc에서 `EOF`를 `'EOF'`로 안 써서 `case $-`가 현재 쉘 플래그로 치환됨. 생성되는 `tmout.sh`가 완전히 깨짐 |
| A5 | **U-03** | BF_DETECT_STATUS 순서 버그 | `DETECT_STATUS`가 갱신되기 전에 `BF_DETECT_STATUS`를 저장해서 JSON detect 상태가 항상 `"FAIL"` |
| A6 | **U-04** | JSON detect 상태 덮어쓰기 | 조치 후 재점검이 `DETECT_STATUS`를 덮어써서 JSON에 원래 탐지 상태 대신 조치 후 상태가 들어감 |
| A7 | **U-07** | 퍼미션 비교 로직 오류 | `700 -le 644`로 비교 → 700(rwx------)이 644보다 더 제한적인데 "취약"으로 판정. 정수 비교가 아닌 비트별 비교 필요 |
| A8 | **U-10** | check_vuln 연산자 우선순위 | `[ owner != root ] \|\| [ perm != 600 ] && return 1` → 그룹핑 없어서 owner≠root이고 perm=600일 때 취약 판정 실패 |
| A9 | **U-41** | `local var=$?` 버그 | `local has_old_directory=$?` → `local`이 `$?`를 0으로 초기화해서 항상 0. Directory 블록 추가 로직이 실행 안 됨 |
| A10 | **U-41, U-42** | command injection | `source "$CONFIG_FILE_PATH"` → 사용자 지정 파일을 root로 실행. 악의적 코드 삽입 가능 |
| A11 | **U-22** | 배열 참조 버그 | `$VULN_ITEMS[$i]` → `${VULN_ITEMS[$i]}`여야 함. 항상 첫 번째 항목만 표시됨 |
| A12 | **U-67** | sed 워드 바운더리 미지원 | `sed -r`에서 `\<`, `\>`는 GNU sed에서 미지원. `public`/`private` 치환이 조용히 실패 가능 |
| A13 | **U-56** | `export umask` 무의미 | `umask`은 builtin이지 변수가 아님. `export umask`은 아무 효과 없음 |
| A14 | **U-51** | 미정의 변수 `$gid` | `fix_group_member_issues()`에서 `$gid` 참조하지만 해당 스코프에서 선언된 적 없음 |
| A15 | **U-41** | 조치 간 충돌 | 조치 시 `Options Indexes FollowSymLinks` 추가 → U-35(디렉토리 리스팅)와 U-39(심볼릭 링크) 조치를 무효화 |

---

## B. Root 권한 체크 누락 (24개 스크립트)

| # | 대상 | 상태 |
|---|------|------|
| B1 | **U-06, U-07** | root 체크 완전 없음 (chmod, chown 실행) |
| B2 | **U-21~U-30** | root 체크 완전 없음 (systemctl, pkill, sed -i 등 실행) |
| B3 | **U-51~U-58** | root 체크 완전 없음 (usermod, groupdel, chown, chmod 등 실행) |
| B4 | **U-60** | root 체크 완전 없음 (패키지 설치/제거, systemd 서비스 제어) |
| B5 | **U-02** | root 체크가 `remediate()` 안에만 있음 (detect는 체크 없이 실행) |

---

## C. 경로 규칙 불일치 (5가지 패턴 혼재)

| 패턴 | 대상 스크립트 |
|------|-------------|
| `$DIR/logs/`, `$DIR/results/`, `$DIR/backup/` | U-01~U-07, U-10, U-48~U-58, U-60 |
| `$DIR/logs/`, `$DIR/results/`, `$DIR/backups/` (복수형) | U-11, U-61~U-69 |
| `$DIR/../KISA_LOG/`, `$DIR/../KISA_RESULT/`, `$DIR/../KISA_BACKUP/` | U-21~U-30 |
| `$HOME/kisa_project/logs/` 등 (HOME 기반) | U-32~U-39 |
| `$CWD/logs/`, `$CWD/results/`, `$CWD/backup/` | U-41, U-42, U-44~U-47 |

변수명도 `DIR`, `CWD`, `SCRIPT_DIR`(U-52)로 제각각.

---

## D. JSON 스키마 불일치

| # | 문제 | 대상 |
|---|------|------|
| D1 | `payload.port`가 문자열(`""`)이어야 할 곳에 배열, 또는 반대 | U-06, U-07, U-10, U-41, U-48~U-56, U-60 |
| D2 | `payload.service`가 문자열/배열 혼재 | 같은 대상 |
| D3 | `files_checked`가 배열이 아닌 문자열 | U-52, U-53, U-54, U-55, U-56, U-60 |
| D4 | `control_family`가 문자열/배열 혼재 | U-47(배열), 나머지(문자열) |
| D5 | `\n` vs `\\n` → 유효하지 않은 JSON 생성 | U-03, U-05, U-41 |
| D6 | JSON 키에 공백 사용 (`"Remote service use"` 등) | U-51, U-54, U-55, U-60 |
| D7 | `TTP` 필드 누락 | U-69 |
| D8 | `discussion`, `check_content`, `fix_text` 누락 | U-37, U-42 |
| D9 | 숫자값이 `"N/A"`일 때 따옴표 없이 출력 → invalid JSON | U-46, U-47 |
| D10 | JSON 값에 특수문자 이스케이프 없음 (전체) | 모든 스크립트 |

---

## E. 구조 및 함수 불일치

| # | 항목 | 상태 |
|---|------|------|
| E1 | **Shebang** | `#!/bin/bash` (대부분) vs `#!/usr/bin/env bash` (U-21~U-30) |
| E2 | **set 옵션** | `set -u` (U-21~U-30만), 나머지 전부 없음 |
| E3 | **main() 래퍼** | U-21~U-30은 top-level 실행, 나머지는 `main()` 사용 |
| E4 | **로그 함수명** | `log_ok` / `log_ok_label` / `log_detected` / `log_detected_fail` 혼재 |
| E5 | **ANSI 코드 로그 기록** | U-01~U-11, U-32~U-69는 strip 후 기록, U-21~U-30은 `tee -a`로 ANSI 코드 그대로 기록 (로그 깨짐) |
| E6 | **로그 함수 파라미터** | `$*` (U-01~U-07, U-32~U-39, U-48~U-58) vs `$1` (U-41~U-47, U-61~U-69) |
| E7 | **상태 변수명** | `DETECT_STATUS` (대문자) vs `detect_status` (소문자, U-41~U-47) |
| E8 | **backup 디렉토리명** | `backup` (단수) vs `backups` (복수) |
| E9 | **backup 함수** | `backup()` / `bk()` / `backup_u60_configs()` 등 제각각 |
| E10 | **backup cp 플래그** | `cp -p` vs `cp -a` 혼재 |
| E11 | **조치 프롬프트 기본값** | Enter=Yes (U-01~U-11, U-32~U-58) vs Enter=No (U-21~U-30) |
| E12 | **조치 거부 시 상태** | `"FAIL"` vs `"SKIPPED"` (U-05, U-06, U-07) |
| E13 | **프롬프트 텍스트** | `"Proceed with remediation?"` vs `"Do you want to remediate?"` vs `"Do you want remediate?"` (문법오류, U-52, U-55) |
| E14 | **`-y`/`-r`/`-f` 플래그 지원** | 일부만 지원, 대부분 미지원 → 자동화 불가 |

---

## F. 로직/검증 문제

| # | 대상 | 문제 |
|---|------|------|
| F1 | **U-11** | 변수명 `UID_DUPLICATED`, `DUPLICATE_UIDS`가 파일 권한 점검에 사용됨 (복붙 잔재) |
| F2 | **U-30** | sendmail 버전을 감지하지만 실제 취약 버전 비교 없음. 실행 중이면 무조건 FAIL |
| F3 | **U-33** | BIND 버전 비교에서 major.minor만 비교, patch 레벨 무시 → 취약한 9.10.0이 PASS |
| F4 | **U-03, U-04, U-06** | `main()`에서 `remediate`에 `"$@"` 전달 안 함 → `-y`/`--yes` 인자 처리가 dead code |
| F5 | **U-06** | `backup()` 실패 시 return 0 → `if ! backup` 체크 무효 |
| F6 | **U-21~U-30** | `bk()` 로그 메시지가 실제 백업 파일명과 다름 (`.bak` 붙인다고 하지만 실제론 원본명 유지) |
| F7 | **U-24, U-28, U-29** | `pkill -9 -f`에 넓은 정규식 → 무관한 프로세스 kill 위험 |
| F8 | **U-26** | `ls -al` 출력을 `awk '{print $9}'`로 파싱 → 로케일/공백 의존, 깨질 수 있음 |
| F9 | **U-27** | `sed` 정규식에 변수의 `.`이 이스케이프 안 됨 → 의도치 않은 매칭 |
| F10 | **U-37** | `AllowOverride None`을 취약으로 판정 → KISA 가이드 해석이 반대일 가능성 |
| F11 | **U-50** | 조치 후 JSON에 조치 전 값 기록 (`ROOT_GROUP_USERS` 갱신 안 됨) |
| F12 | **U-55** | `stat -c "%a"` 결과를 `-eq`로 비교 → `0600` 같은 값은 8진수로 해석되어 오동작 |
| F13 | **U-58** | `$homedir` 빈 문자열 체크 → 실제론 거의 비지 않음. 디렉토리 존재 여부(`-d`) 체크 필요 |
| F14 | **U-67** | `shopt -s nocasematch` 설정 후 함수 조기 반환 시 원복 안 됨 → 전역 영향 |
| F15 | **U-10** | 조치 후 결과를 하드코딩 (`"yes"`) → 실제 성공 여부 무관 |

---

## G. 코드 품질/기타

| # | 대상 | 문제 |
|---|------|------|
| G1 | 모든 스크립트 | 로그/백업/JSON 보일러플레이트가 매 스크립트마다 복붙됨. 공통 라이브러리(`source lib/common.sh`) 없음 |
| G2 | U-48~U-58 | 변수 참조에 따옴표 누락 다수 (`log_info $TS`, `log_info $LOG_FILE` 등) |
| G3 | U-49, U-61, U-66 | deprecated된 `egrep` 사용 → `grep -E`로 변경 필요 |
| G4 | U-48, U-50 | `read answer` 에 `-r` 플래그 없음 → 백슬래시 이스케이프 문제 |
| G5 | U-60 | 기본 디렉토리 변수명이 `DIR` (다른 U-6x는 `CWD`) |
| G6 | U-41, U-42 | 1000줄+ 초거대 스크립트, 다른 스크립트(150~300줄)와 규모 격차 |
| G7 | U-66 | `nft add rule`에서 `{161,162}` 가 bash brace expansion될 위험 |

---

## 요약 통계

| 카테고리 | 건수 |
|----------|------|
| 치명적 버그 (A) | 15건 |
| Root 체크 누락 (B) | 24개 스크립트 |
| 경로 규칙 불일치 (C) | 5가지 패턴 |
| JSON 스키마 불일치 (D) | 10가지 유형 |
| 구조/함수 불일치 (E) | 14가지 차이 |
| 로직/검증 문제 (F) | 15건 |
| 코드 품질 (G) | 7건 |
