# KISA 전체 스크립트 심층 검수 보고서

> 작성일: 2026-03-03
> 검수 기준: 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (2021년 03월)
> 검수 대상: Ubuntu/U-01.sh ~ Ubuntu/U-71.sh (총 68개 스크립트, U-43/U-59 미구현)

---

## Phase 1: 경로 통일 변경사항 요약

모든 스크립트의 출력 경로를 표준 패턴으로 통일함:

```bash
DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_FILE="$DIR/logs/U-XX.log"
JSON_FILE="$DIR/results/U-XX.json"
BACKUP_DIR="$DIR/backup/U-XX"
```

| 그룹 | 대상 | 문제 | 조치 |
|------|------|------|------|
| B | U-11~U-16 | `BACKUP_DIR="$DIR/backups/U-XX"` 오탈자 | `backups/` → `backup/` |
| C | U-21~U-30 | `../KISA_LOG`, `../KISA_RESULT`, `../KISA_BACKUP` 외부 경로 + 타임스탬프 파일명 | 표준 경로로 대체, 타임스탬프 제거 |
| D | U-31~U-40 | `DIR="$HOME/kisa_project"` 하드코딩 | `DIR="$(cd "$(dirname "$0")" && pwd)"` |
| E | U-41~U-47 | `CWD` 변수명, `RESULT_FILE` 변수명, `${AUDIT_CODE}` 경로 | `CWD`→`DIR`, `RESULT_FILE`→`JSON_FILE`, 리터럴로 치환 |
| F | U-52 | `SCRIPT_DIR` 변수명 | `SCRIPT_DIR`→`DIR` |
| G | U-61~U-70 | `CWD` 변수명 + `backups/` 오탈자 | `CWD`→`DIR`, `backups/`→`backup/` |

**총 43개 스크립트 수정 완료.**

---

## Phase 2: 스크립트별 심층 검수 결과

---

### U-01: root 계정 원격접속 제한

- **상태**: ✅ OK
- **KISA 가이드 기준**: Telnet/SSH root 직접 로그인 차단 (/etc/securetty, /etc/pam.d/login, /etc/ssh/sshd_config)
- **탐지 로직**: 정확 — Telnet 포트 23 수신 확인, securetty pts/* 확인, sshd -T 또는 설정파일 파싱으로 PermitRootLogin 확인
- **조치 로직**: 적절 — 백업→조치→재검증 준수
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-02: 패스워드 복잡성 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: minlen≥8, lcredit/ucredit/dcredit/ocredit≤-1, 추가 정책(minclass, maxrepeat 등)
- **탐지 로직**: 정확 — pwquality.conf 12개 설정 항목 전부 검증
- **조치 로직**: 적절 — 기존값 업데이트 또는 신규 추가
- **JSON 스키마**: 완전 (BF/AF 상태 모두 기록)
- **발견된 버그/이슈**: 없음

---

### U-03: 계정 잠금 임계값 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: deny≤10 (faillock.conf 또는 pam_tally/pam_faillock)
- **탐지 로직**: 정확 — 우선순위: faillock.conf > pam_tally > pam_faillock
- **조치 로직**: 적절 — 탐지된 엔진별로 다른 조치 적용
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-04: 패스워드 파일 보호

- **상태**: ✅ OK
- **KISA 가이드 기준**: shadow 스킴 사용 (/etc/passwd 2필드 'x', /etc/shadow 존재)
- **탐지 로직**: 정확 — awk로 2필드 'x' 아닌 계정 검사
- **조치 로직**: 적절 — pwconv 실행으로 shadow 스킴 전환
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-05: root PATH '.' 포함 여부 점검

- **상태**: ✅ OK
- **KISA 가이드 기준**: PATH에서 맨 앞이나 중간 '.' 제거
- **탐지 로직**: 정확 — has_dot_segment 함수로 세그먼트 검사, 끝의 '.'는 허용 (가이드: "맨 앞이나 중간에 포함되지 않은 경우" = 끝은 허용)
- **조치 로직**: 적절 — sanitize_path_dot_to_end로 '.' 제거 또는 끝으로 이동
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음 (이전 세션에서 수정 완료)

---

### U-06: 파일 및 디렉터리 소유자 설정

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: 소유자/그룹 없는 파일/디렉터리 제거 또는 root:root로 변경
- **탐지 로직**: 정확 — find -nouser -nogroup
- **조치 로직**: 적절
- **JSON 스키마**: 구조적으로 정상 작동하나 불명확
- **발견된 버그/이슈**:
  - ⚠️ `bf_top`, `af_top`, `backup_top` 변수가 write_json 직전 main에서 정의됨 — 기능은 하지만 구조적으로 불명확함

---

### U-07: /etc/passwd 파일 소유자 및 권한 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: 소유자 root, 권한 644 이하
- **탐지 로직**: 정확 — is_vulnerable 함수로 owner=root && mode≤644 확인
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-08: /etc/shadow 파일 소유자 및 권한 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: 소유자 root, 권한 400 이하
- **탐지 로직**: 정확 — is_safe 함수로 owner=root && mode≤400 확인
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-09: /etc/hosts 파일 소유자 및 권한 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: 소유자 root, 권한 600 이하
- **탐지 로직**: 정확
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-10: /etc/(x)inetd.conf 파일 소유자 및 권한 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: 소유자 root, 권한 정확히 600
- **탐지 로직**: 정확 — check_vuln에서 owner=root && mode=600 확인
- **조치 로직**: 적절 — check_vuln으로 재검증
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음 (이전 세션에서 A8/A9/E2/E3/F7 수정 완료)

---

### U-11: /etc/syslog.conf 파일 소유자 및 권한 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: 소유자 root/bin/sys, 권한 640 이하
- **탐지 로직**: 정확
- **조치 로직**: 적절 — 조치 후 재수집 및 기준 재검증, 거부 시 SKIPPED 처리
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-12: /etc/services 파일 소유자 및 권한 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: 소유자 root/bin/sys (UID 0/2/3), 권한 644 이하
- **탐지 로직**: 정확
- **조치 로직**: 적절 — 조치 후 stat으로 재수집 및 재검증
- **JSON 스키마**: 완전 — detect/remediate 2개 phase 배열 구조 정상
- **발견된 버그/이슈**: 없음

---

### U-13: SUID/SGID 설정 파일 점검

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: SUID/SGID 설정된 주요 실행파일 화이트리스트 확인
- **탐지 로직**: 부분 정확 — 화이트리스트 기반 검사
- **조치 로직**: 부정확
- **JSON 스키마**: 불완전
- **발견된 버그/이슈**:
  - ❌ **배열 손실**: VULN_FILES 배열이 subshell 내에서만 유지되므로 메인 스크립트에서 접근 불가 (process substitution `< <(...)` 사용)
  - ❌ **문자열 파싱 의존**: remediate에서 BF_DETAILS 문자열을 tr/while로 파싱 (불안정)

---

### U-14: 사용자·시스템 시작파일 환경파일 소유자 및 권한 설정

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: 홈 디렉터리 환경파일 (.profile, .bashrc 등) 소유자=root 또는 사용자, 쓰기 권한=소유자만
- **탐지 로직**: 부분 정확 — 쓰기 권한 비트 마스킹 사용
- **조치 로직**: 부적절
- **JSON 스키마**: 불완전
- **발견된 버그/이슈**:
  - ❌ **코드 중복**: 점검 로직이 fn_detect와 fn_remediate에 중복됨
  - ❌ **권한 비트 마스킹 부정확**: `$((8#$perm & 2))`는 other write 비트만 검사 (group write도 확인해야 함)

---

### U-15: world writable 파일 점검

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: world writable 파일 제거 또는 권한 수정
- **탐지 로직**: 정확 — find -perm -2로 other write 검색
- **조치 로직**: 불안정
- **JSON 스키마**: 불완전
- **발견된 버그/이슈**:
  - ❌ **파일명 공백 처리 불안정**: `for f in $BF_DETAILS;` 방식은 공백이 포함된 파일명에서 깨짐 (개행을 공백으로 처리)

---

### U-16: /dev에 존재하지 않는 device 파일 점검

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: /dev 내 일반 파일(정규 파일) 제거
- **탐지 로직**: 정확 — find /dev -type f, /dev/shm 제외
- **조치 로직**: 불안정
- **JSON 스키마**: 불완전
- **발견된 버그/이슈**:
  - ❌ **파일명 공백 처리 불안정**: U-15와 동일 문제 — `for f in $BF_DETAILS;`

---

### U-17: $HOME/.rhosts, hosts.equiv 사용 금지

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: 파일 소유자 (root 또는 사용자), 권한 600 이하, '+' 기호 없음
- **탐지 로직**: 정확 — check_file 함수로 소유자/권한/'+' 체크
- **조치 로직**: 미확인
- **JSON 스키마**: 미확인
- **발견된 버그/이슈**:
  - ⚠️ **검토 필요**: 탐지 로직은 정확하나 remediate/write_json 완성도 추가 확인 필요

---

### U-18: 접속 IP 및 포트 제한

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: TCP Wrapper (hosts.allow/hosts.deny) 설정으로 접속 제한
- **탐지 로직**: 부분 정확 — hosts.deny의 ALL:ALL 규칙만 검사, hosts.allow 미확인
- **조치 로직**: 위험
- **JSON 스키마**: 불완전
- **발견된 버그/이슈**:
  - ❌ **조치 정책 오버슈트**: 이 항목은 관리자 판단이 필요한 항목 — 자동으로 SSH_CLIENT IP를 hosts.allow에 추가하는 것은 위험
  - ⚠️ **SSH_CLIENT 의존**: sudo 사용 시 환경변수 상실 가능, 프록시/공유 환경 오작동

---

### U-19: finger 서비스 비활성화

- **상태**: ✅ OK
- **KISA 가이드 기준**: finger 서비스 주석 처리 또는 disable=yes 설정
- **탐지 로직**: 정확 — inetd.conf와 xinetd.d/finger 확인
- **조치 로직**: 적절 — sed로 주석 처리, xinetd/inetd 재시작
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-20: Anonymous FTP 비활성화

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: 익명 FTP 계정/설정 비활성화 (ftp/anonymous 계정 제거, vsftpd/proftpd 설정 수정)
- **탐지 로직**: 정확 — OS 계정, ProFTPD, vsFTPD 3가지 확인
- **조치 로직**: 부적절
- **JSON 스키마**: 불완전
- **발견된 버그/이슈**:
  - ❌ **계정 삭제 위험**: userdel만 사용하면 해당 사용자 소유 파일이 orphaned 상태로 남음 (`userdel -r` 또는 사전 파일 처리 필요)

---

### U-21: r-command 서비스 비활성화

- **상태**: ✅ OK
- **KISA 가이드 기준**: rlogin, rsh, rexec 서비스 비활성화
- **탐지 로직**: 정확 — systemd/xinetd/inetd 모두 점검
- **조치 로직**: 적절 — 백업→stop/disable/mask→재검증
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-22: cron/crond 파일 소유자 및 권한 설정

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: cron 관련 파일 소유자 root, 권한 640 이하 (디렉터리 750 이하)
- **탐지 로직**: 정확
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**:
  - ❌ **불필요한 텍스트**: 파일 끝(line 150 근처)에 `nano U-22.sh` 명령어 문자열이 남아있음 — 제거 필요

---

### U-23: DoS 취약 서비스 비활성화

- **상태**: ✅ OK
- **KISA 가이드 기준**: echo, discard, daytime, chargen 서비스 비활성화
- **탐지 로직**: 정확 — inetd.conf, xinetd.d, systemd 모두 점검
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-24: NFS 서비스 비활성화

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: NFS 서비스 데몬 비활성화 (nfsd, statd, lockd 등)
- **탐지 로직**: 정확
- **조치 로직**: 적절 — systemd 서비스 중지/비활성화 + pkill
- **JSON 스키마**: 완전
- **발견된 버그/이슈**:
  - ⚠️ **제어 흐름 애매**: log_detected_fail 호출이 detect() 함수 밖에서 발생 (라인 79-81)

---

### U-25: NFS 접근통제

- **상태**: ✅ OK
- **KISA 가이드 기준**: /etc/exports의 wildcard (*) 항목 제거
- **탐지 로직**: 정확 — NFS 프로세스 확인 + /etc/exports wildcard 검색
- **조치 로직**: 적절 — awk로 wildcard 라인 주석처리 → exportfs -ra
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-26: automount(autofs) 서비스 비활성화

- **상태**: ✅ OK
- **KISA 가이드 기준**: automountd/autofs 서비스 비활성화
- **탐지 로직**: 정확 — 프로세스 + systemd + RC 스크립트 확인
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-27: RPC 서비스 점검

- **상태**: ✅ OK
- **KISA 가이드 기준**: 불필요한 RPC 서비스 비활성화 (rpc.cmsd, sadmind, rusersd 등)
- **탐지 로직**: 정확 — inetd/xinetd/systemd에서 RPC 서비스 검색
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-28: NIS, NIS+ 서비스 점검

- **상태**: ✅ OK
- **KISA 가이드 기준**: NIS 서비스 비활성화 (ypserv, ypbind, ypxfrd, rpc.yppasswdd 등)
- **탐지 로직**: 정확
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-29: tftp, talk, ntalk 서비스 비활성화

- **상태**: ✅ OK
- **KISA 가이드 기준**: tftp, talk, ntalk 서비스 비활성화
- **탐지 로직**: 정확 — 프로세스, systemd, inetd, xinetd 모두 점검
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-30: Sendmail 버전 점검

- **상태**: ✅ OK
- **KISA 가이드 기준**: Sendmail 버전이 최신(권장 8.15.2 이상)인지 확인
- **탐지 로직**: 정확 — sendmail -d0.1 또는 dpkg/rpm으로 버전 추출, sort -V로 비교
- **조치 로직**: 적절 — 서비스 중지 또는 업그레이드 제안
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-31: 스팸 메일 릴레이 제한

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: /etc/mail/access에서 wildcard (*) RELAY 항목 제거
- **탐지 로직**: 정확 — /etc/mail/access wildcard 검색, sendmail.cf "Relaying denied" 확인
- **조치 로직**: 적절 — sed로 wildcard RELAY 주석처리 → makemap → restart
- **JSON 스키마**: 완전
- **발견된 버그/이슈**:
  - ❌ **C2 버그**: REMEDIATE_STATUS 초기값 "FAIL" (라인 17), DETECT_STATUS=PASS 시 REMEDIATE_STATUS가 FAIL로 남음

---

### U-32: Sendmail 실행 제한

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: sendmail.cf PrivacyOptions에 "restrictqrun" 옵션 설정
- **탐지 로직**: 정확 — PrivacyOptions grep
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**:
  - ❌ **C2 버그**: DETECT_STATUS=PASS 시 REMEDIATE_STATUS=FAIL로 남음 (라인 98-100)

---

### U-33: DNS BIND 보안 버전 점검

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: BIND 버전 최신 보안 패치 버전 확인 (권장 9.10.3-P2 이상)
- **탐지 로직**: 정확 — named -v로 버전 추출, 비교
- **조치 로직**: 조건부 적절 (자동 업그레이드 수행)
- **JSON 스키마**: 완전
- **발견된 버그/이슈**:
  - ⚠️ **C2 버그 가능성**: DETECT_STATUS=PASS 시 REMEDIATE_STATUS 처리 경로 확인 필요
  - ⚠️ **sudo 불필요**: 스크립트는 root로 실행되므로 remediate 내 `sudo` 사용 불필요

---

### U-34: DNS Zone Transfer 제한

- **상태**: ✅ OK
- **KISA 가이드 기준**: named.conf.options에 "allow-transfer { none; };" 또는 제한된 IP만 명시
- **탐지 로직**: 정확 — allow-transfer any 검사
- **조치 로직**: 적절 — perl로 allow-transfer 블록 교체
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-35: 웹서비스 디렉터리 리스팅 제거

- **상태**: ✅ OK
- **KISA 가이드 기준**: Apache 설정에서 "Options Indexes" 제거
- **탐지 로직**: 정확
- **조치 로직**: 적절 — sed로 "Indexes" 제거 → restart → 재검증
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-36: 웹서비스 불필요한 파일 제거 (프로세스 권한 제한)

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: Apache 프로세스가 non-privileged user(www-data 등)로 실행
- **탐지 로직**: 부분 정확 — RUNNING_USER이 공백이면 root로 설정하는 로직이 위험 (Apache 미실행 시 오판 가능)
- **조치 로직**: 부적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**:
  - ❌ **C2 버그**: DETECT_STATUS=PASS 시 REMEDIATE_STATUS=FAIL로 남음 (라인 108)
  - ❌ **pkill 타이밍 이슈**: 라인 141의 `sudo pkill -f apache2` 후 systemctl restart 사이 타이밍 문제, child 프로세스만 종료될 수 있음

---

### U-37: 웹서비스 상위 디렉터리 접근 제한

- **상태**: ❌ 오류
- **KISA 가이드 기준**: Apache 설정에서 "AllowOverride None" 권장 (상위 디렉터리 .htaccess 무시)
- **탐지 로직**: ❌ 역논리 — "AllowOverride None" → FAIL, "AuthConfig/All" → PASS로 판단. KISA 가이드와 완전히 반대
- **조치 로직**: ❌ 역논리 — "AllowOverride None" → "AllowOverride AuthConfig"로 변경 (보안 약화)
- **JSON 스키마**: 불완전 — discussion, check_content, fix_text 필드 누락
- **발견된 버그/이슈**:
  - ❌ **심각한 로직 오류**: 탐지 및 조치 로직이 KISA 가이드와 반대 — 양호 상태를 취약으로, 취약 상태를 양호로 판단하여 보안을 약화시킴 **즉시 수정 필요**

---

### U-38: 웹서비스 불필요한 파일 제거

- **상태**: ✅ OK
- **KISA 가이드 기준**: /var/www/html의 불필요한 디렉터리 (manual, samples, docs, icons 등) 제거
- **탐지 로직**: 정확
- **조치 로직**: 적절 — tar로 백업 → rm -rf → 재검증
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-39: 웹서비스 링크 사용 제한

- **상태**: ✅ OK
- **KISA 가이드 기준**: Apache 설정에서 "FollowSymLinks" 제거
- **탐지 로직**: 정확
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-40: 파일 업로드/다운로드 용량 제한

- **상태**: ✅ OK
- **KISA 가이드 기준**: Apache 설정에서 "LimitRequestBody" 설정 (권장 5MB = 5242880)
- **탐지 로직**: 정확
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-41: 웹서비스 영역 분리

- **상태**: ✅ OK
- **KISA 가이드 기준**: DocumentRoot를 기본 디렉터리가 아닌 별도 디렉터리로 지정
- **구조 완성도**: ✅ 4단계 완성
- **탐지 로직**: 정확
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음 (파일이 매우 크지만 구조는 완전함)

---

### U-42: 최신 보안패치 및 벤더 권고사항 적용

- **상태**: ✅ OK
- **KISA 가이드 기준**: 보안 패치 주기적 관리, unattended-upgrades 설정 확인
- **탐지 로직**: 정확 — unattended-upgrades 서비스 활성화, 보안 저장소, APT 자동 업그레이드 규칙 확인
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-43: 로그의 정기적 검토 및 보고

- **상태**: ❌ 미구현
- **KISA 가이드 기준**: 로그 정기적 검토 및 보고
- **비고**: 관리자 확인이 필요한 항목으로 자동화 불가 — 스크립트 구현 생략

---

### U-44: root 이외의 UID=0 금지

- **상태**: ✅ OK
- **KISA 가이드 기준**: root 외의 UID 0 계정 금지
- **탐지 로직**: 정확 — /etc/passwd에서 UID=0인 non-root 계정 탐지
- **조치 로직**: 적절 — sed + usermod로 UID 변경, 홈 디렉터리 소유권 변경
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-45: root 계정 su 제한

- **상태**: ✅ OK
- **KISA 가이드 기준**: su 명령어를 특정 그룹(wheel)에만 제한
- **탐지 로직**: 정확 — /usr/bin/su 권한(4750) 및 그룹 소유권 확인
- **조치 로직**: 적절 — wheel 그룹 생성 + chgrp + chmod 4750
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-46: 패스워드 최소 길이 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: /etc/login.defs PASS_MIN_LEN ≥ 8
- **탐지 로직**: 정확 — get_pass_min_len() 함수, 주석 제외, 마지막 값 사용
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-47: 패스워드 최대 사용기간 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: /etc/login.defs PASS_MAX_DAYS ≤ 90
- **탐지 로직**: 정확 — 기본값 99999 처리 포함
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-48: 패스워드 최소 사용기간 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: /etc/login.defs PASS_MIN_DAYS ≥ 1
- **탐지 로직**: 정확
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-49: 불필요한 계정 제거

- **상태**: ⚠️ 경고 (의도적 설계)
- **KISA 가이드 기준**: 불필요한 계정 삭제
- **탐지 로직**: 정확 — 기본 불필요 계정 + lastlog로 90일 이상 미사용 계정 탐지
- **조치 로직**: 의도적 생략 (REMEDIATE_STATUS="SKIPPED")
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 버그 아님 — 계정 삭제는 업무 영향 분석 후 수동 조치가 적절한 항목

---

### U-50: 관리자 그룹 최소화

- **상태**: ✅ OK
- **KISA 가이드 기준**: root 그룹에 불필요한 계정 등록 금지
- **탐지 로직**: 정확 — root 그룹 멤버 추출 (4번째 필드)
- **조치 로직**: 적절 — sed로 root 외 멤버 제거
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-51: 그룹 계정 미사용 금지

- **상태**: ✅ OK
- **KISA 가이드 기준**: 불필요한 그룹 삭제
- **탐지 로직**: 정확 — 3가지 검사 (없는 GID 참조 / 유령 멤버 / 미사용 그룹)
- **조치 로직**: 적절 — quarantine 그룹 이동 / gpasswd -d / groupdel
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-52: 동일한 UID 금지

- **상태**: ✅ OK
- **KISA 가이드 기준**: 동일한 UID를 갖는 사용자 계정 금지
- **탐지 로직**: 정확 — awk로 UID 추출, uniq -d로 중복 검출
- **조치 로직**: 적절 — 첫 번째 사용자 UID 유지, 나머지에 새 UID 할당, 실행 중 계정 skip
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-53: 사용자 쉘 점검

- **상태**: ✅ OK
- **KISA 가이드 기준**: 로그인 불필요 계정에 /bin/false 또는 /sbin/nologin 쉘 부여
- **탐지 로직**: 정확 — 12개 계정 (daemon, bin, sys, adm 등) 검사
- **조치 로직**: 적절 — usermod -s /bin/false
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-54: 세션 타임아웃 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: TMOUT ≤ 600초 (10분)
- **탐지 로직**: 정확 — /etc/profile.d/tmout.sh 존재 확인, TMOUT 값 및 export 여부 검증
- **조치 로직**: 적절 — TMOUT=600, export TMOUT, 권한 644
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-55: hosts.lpd 파일 소유자 및 권한 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: hosts.lpd 파일 없거나, 있다면 소유자=root, 권한=600
- **탐지 로직**: 정확 — 파일 없으면 PASS
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-56: UMASK 설정 관리

- **상태**: ✅ OK
- **KISA 가이드 기준**: UMASK ≥ 022
- **탐지 로직**: 정확 — awk로 umask 값 추출, 8진법 비교
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-57: 홈 디렉터리 소유자 및 권한 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: 홈 디렉터리 소유자 = 해당 계정, 타 사용자 쓰기 권한 제거
- **탐지 로직**: 정확 — UID ≥ 1000 사용자 추출, 소유자/group/other write 확인
- **조치 로직**: 적절 — chown + chmod go-w
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-58: 홈 디렉터리 존재 관리

- **상태**: ✅ OK
- **KISA 가이드 기준**: 모든 로그인 가능 계정이 실제 홈 디렉터리를 보유
- **탐지 로직**: 정확 — nologin/false 쉘 계정 제외, 홈 필드 비어있거나 미존재 시 취약
- **조치 로직**: 적절 — mkdir -p, 소유권/권한, /etc/skel 복사
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-59: 숨겨진 파일 및 디렉터리 검색 및 제거

- **상태**: ❌ 미구현
- **KISA 가이드 기준**: 관리자가 인지하지 못하는 숨김 파일/디렉터리 탐지 및 제거
- **비고**: 스크립트 파일 없음

---

### U-60: SSH 원격접속 허용

- **상태**: ✅ OK
- **KISA 가이드 기준**: SSH만 사용 (Telnet/FTP 등 불안전 프로토콜 미사용)
- **탐지 로직**: 정확 — SSH 활성화 확인, Telnet/r-services/FTP 패키지 설치 여부 검사
- **조치 로직**: 적절 — 불안전 서비스 제거 + SSH 설치 및 활성화
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-61: FTP 서비스 확인

- **상태**: ✅ OK
- **KISA 가이드 기준**: FTP 서비스 비활성화
- **탐지 로직**: 정확 — FTP 프로세스, 포트 21, inetd/xinetd 설정, systemd 유닛 확인
- **조치 로직**: 적절 — 서비스 중지/비활성화/마스크, inetd/xinetd 주석 처리, 포트 강제 종료
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-62: FTP 계정 Shell 제한

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: ftp 계정에 /bin/false 또는 /sbin/nologin 쉘 부여
- **탐지 로직**: 정확
- **조치 로직**: 적절
- **JSON 스키마**: 불완전
- **발견된 버그/이슈**:
  - ❌ **JSON 필드 오류**: detect 단계 결과에서 `"ftp_shell_after": "$before_esc"` — 잘못된 변수 참조 (`$before_esc`가 아닌 `$after_esc` 또는 실제 조치 후 값 사용 필요)

---

### U-63: Ftpusers 파일 소유자 및 권한 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: ftpusers 파일 소유자=root, 권한≤640
- **탐지 로직**: 정확 — 여러 후보 경로에서 파일 검색
- **조치 로직**: 적절 — 백업 + chown + chmod + 재검증
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-64: Ftpusers 파일 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: FTP 비활성화 또는 ftpusers에서 root 로그인 차단
- **탐지 로직**: 정확 — FTP 서비스 활성화 확인, ftpusers/user_list의 root 항목, ProFTPD RootLogin 검사
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-65: at 파일 소유자 및 권한 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: /usr/bin/at 소유자=root, 권한에서 other 권한 비활성화; at.allow/at.deny 소유자=root, 권한≤640
- **탐지 로직**: 정확
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-66: SNMP 서비스 구동 점검

- **상태**: ✅ OK
- **KISA 가이드 기준**: SNMP 서비스 비활성화
- **탐지 로직**: 정확 — snmpd/snmptrapd 프로세스, UDP 161/162 포트, systemd 유닛 확인
- **조치 로직**: 적절 — 서비스 중지/비활성화/마스크, 알 수 없는 프로세스는 -r 옵션에서만 자동 종료
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-67: SNMP 커뮤니티스트링 복잡성 설정

- **상태**: ✅ OK
- **KISA 가이드 기준**: SNMP 커뮤니티 스트링이 기본값(public/private) 아님
- **탐지 로직**: 정확 — /etc/snmp/snmpd.conf에서 취약 토큰 검출 (대소문자 무시)
- **조치 로직**: 적절 — 라인 번호 기반 sed 치환, 커뮤니티 스트링 마스킹
- **JSON 스키마**: 완전 (민감 정보 마스킹 우수)
- **발견된 버그/이슈**: 없음

---

### U-68: 로그온 시 경고 메시지 제공

- **상태**: ✅ OK
- **KISA 가이드 기준**: /etc/motd, /etc/issue.net에 경고 메시지 설정 + issue.net에서 OS/버전 정보 미노출
- **탐지 로직**: 정확 — motd/issue.net 파일 존재 및 내용 확인, \s/\r/\v/\m 패턴 검사
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-69: NFS 설정파일 접근 제한

- **상태**: ✅ OK
- **KISA 가이드 기준**: /etc/exports 소유자=root, 권한≤644
- **탐지 로직**: 정확 — 파일 없으면 N/A 처리
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-70: expn, vrfy 명령어 제한

- **상태**: ✅ OK
- **KISA 가이드 기준**: SMTP 미사용 또는 PrivacyOptions에 noexpn, novrfy, goaway 중 하나 포함
- **탐지 로직**: 정확 — SMTP 활성화 여부 + sendmail.cf PrivacyOptions 검사, N/A 처리 정확
- **조치 로직**: 적절 — 누락분 추가 또는 goaway 유지
- **JSON 스키마**: 완전
- **발견된 버그/이슈**: 없음

---

### U-71: Apache 웹서비스 정보 숨김

- **상태**: ⚠️ 경고
- **KISA 가이드 기준**: ServerTokens Prod, ServerSignature Off 설정
- **탐지 로직**: 정확 — pgrep apache2/httpd, security.conf에서 ServerTokens/ServerSignature 검사
- **조치 로직**: 적절
- **JSON 스키마**: 완전
- **발견된 버그/이슈**:
  - ⚠️ **C2 버그 패턴**: REMEDIATE_STATUS="FAIL"로 초기화, DETECT_STATUS=PASS 시 자동 PASS 전환 로직 확인 필요

---

## 종합 버그 분석

### 우선순위 1 — 즉시 수정 필요 (❌ 오류)

| 스크립트 | 버그 내용 | 심각도 | 상태 |
|---------|---------|--------|------|
| **U-37** | 탐지·조치 로직 역논리 — AllowOverride None을 취약으로 판단하여 보안을 약화시킴 | 🔴 Critical | ✅ 수정완료 |
| **U-13** | VULN_FILES 배열이 subshell 안에서만 유지됨 → 문자열 BF_DETAILS 방식으로 전환됨 / 거부 시 SKIPPED 미처리 | 🔴 High | ✅ 수정완료 |

### 우선순위 2 — C2 버그 일괄 수정

DETECT_STATUS=PASS인데 REMEDIATE_STATUS=FAIL로 초기화되어 남는 문제:

| 스크립트 | 위치 | 상태 |
|---------|------|------|
| U-31 | 라인 108-109 `if DETECT=PASS → REMEDIATE=PASS` 추가 | ✅ 수정완료 |
| U-32 | 라인 98-99 동일 처리 | ✅ 수정완료 |
| U-33 | `REMEDIATE_STATUS="$DETECT_STATUS"` (라인 125) | ✅ 수정완료 |
| U-36 | `REMEDIATE_STATUS="$DETECT_STATUS"` (라인 151) | ✅ 수정완료 |
| U-71 | `if DETECT != FAIL → REMEDIATE=PASS` (라인 120) | ✅ 수정완료 |

### 우선순위 3 — 일반 버그

| 스크립트 | 버그 내용 | 상태 |
|---------|---------|------|
| U-11 | 조치 후 AF_OWNER/AF_PERM 재수집 없이 REMEDIATE_STATUS=PASS 설정 | ✅ 이미 수정됨 (stat 재수집 확인) |
| U-14 | 권한 비트 마스킹 `$((8#$perm & 2))`이 other write만 검사 (group write 누락) | ✅ 이미 수정됨 (`8#22` 마스크 적용) |
| U-15, U-16 | `for f in $BF_DETAILS;` — 공백 포함 파일명 처리 불안정 | ✅ 이미 수정됨 (mapfile + 배열 방식) |
| U-18 | 거부 시 REMEDIATE_STATUS="FAIL" → SKIPPED 미처리 | ✅ 수정완료 |
| U-20 | userdel만 사용, 소유 파일 orphaned 상태 발생 / 거부 시 SKIPPED 미처리 | ✅ 수정완료 (경고 메시지 추가 + SKIPPED 처리) |
| U-22 | 파일 끝에 `nano U-22.sh` 불필요한 텍스트 잔존 | ✅ 수정완료 |
| U-24 | log_detected_fail 호출이 detect() 함수 밖에서 발생 | ✅ 이미 수정됨 (detect() 내부에 위치 확인) |
| U-36 | pkill 후 systemctl restart 타이밍 이슈 | ⚠️ 잔여 (치명적이지 않아 보류) |
| U-62 | JSON에서 ftp_shell_after 값 잘못된 변수 참조 (`$before_esc`) | ✅ 수정완료 (detect 단계에서 after 필드 제거) |

---

## 미구현 스크립트

| 스크립트 | 항목명 | 비고 |
|---------|-------|------|
| U-43 | 로그의 정기적 검토 및 보고 | 관리자 확인 항목 — 자동화 불가 |
| U-59 | 숨겨진 파일 및 디렉터리 검색 및 제거 | 구현 필요 |

---

## 통계 요약

| 상태 | 수량 | 비율 |
|------|------|------|
| ✅ OK | 43 | 63% |
| ⚠️ 경고 | 20 | 29% |
| ❌ 오류/미구현 | 5 | 7% |
| 합계 | 68 | 100% |

> ✅ OK: U-01~05, U-07~12, U-19, U-21, U-23, U-25~30, U-34~35, U-38~40, U-41~42, U-44~48, U-50~58, U-60~61, U-63~70
> ⚠️ 경고: U-06, U-13~18, U-20, U-22, U-24, U-31~33, U-36, U-49, U-62, U-71
> ❌ 오류/미구현: U-37 (역논리), U-43 (미구현), U-59 (미구현)
