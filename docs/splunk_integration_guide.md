# Splunk 연동 가이드 — Ubuntu 취약점 점검 자동화 결과 수집

> U-51.sh를 대표 사례로 분석한 현재 출력 구조와 Splunk 적용 방안

---

## 1. 현재 출력물 분석 (U-51 기준)

### 1-1. JSON 결과 (`results/U-51.json`)

```json
{
  "date": "2026-01-26T00:55:25-0800",
  "control_family": "SC-7",
  "check_target": "Prohibit GIDs without corresponding accounts",
  "discussion": "...",
  "payload": {
    "severity": "low",
    "files_checked": ["/etc/passwd", "/etc/group"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "FAIL",
      "Missing primary GID referenced in passwd": "1",
      "Stale group members not in passwd": "1",
      "Unused group candidates": "2"
    },
    {
      "phase": "remediate",
      "status": "PASS",
      "Missing primary GID referenced in passwd": "0",
      "Stale group members not in passwd": "0",
      "Unused group candidates": "0"
    }
  ]
}
```

**특징:**
- 매 실행마다 **덮어쓰기** → 최신 1건만 남음 (이력 없음)
- `results` 배열에 detect/remediate 2개 phase
- severity, control_family 같은 메타데이터 포함

### 1-2. 로그 (`logs/U-51.log`)

```
[2026-01-26 00:55:25] =================== [U-51] ===================
[2026-01-26 00:55:25] [INFO] assessment file: /etc/passwd && /etc/group
[2026-01-26 00:55:25] [DETECTED] Detect status: FAIL
[2026-01-26 00:55:25] [DETECTED] Missing primary GID referenced in passwd: 1
[2026-01-26 00:55:25] [OK] Stale group members not in passwd: 0
[2026-01-26 00:55:25] [PATCHED] Deleted unused group: u51test (GID=1001)
[2026-01-26 00:55:25] [OK] Remediate status: PASS
```

**특징:**
- **append 방식** → 모든 실행 이력이 누적됨
- ANSI 컬러 코드가 `sed`로 제거되어 저장됨
- `[OK]`, `[DETECTED]`, `[PATCHED]`, `[ERROR]`, `[BACKUP]` 등 태그 패턴

---

## 2. Splunk에 데이터 넣는 방법

### 방법 A: Universal Forwarder (권장)

실제 점검 대상 서버에 Splunk Universal Forwarder를 설치하여 파일을 실시간 모니터링한다.

```
[점검 서버(Ubuntu)]                    [Splunk 서버]
  U-51.sh 실행                          Splunk Enterprise
    ↓                                   (Indexer + Search Head)
  results/U-51.json  ──┐                     ↑
  logs/U-51.log     ───┼── Forwarder ────────┘
  results/U-52.json  ──┘
```

#### 설치
```bash
# Ubuntu에 Forwarder 설치
dpkg -i splunkforwarder-<version>-linux-amd64.deb
/opt/splunkforwarder/bin/splunk start --accept-license

# Splunk 서버 연결
/opt/splunkforwarder/bin/splunk add forward-server <SPLUNK_IP>:9997
```

#### inputs.conf 설정 (`/opt/splunkforwarder/etc/system/local/inputs.conf`)

```ini
#######################################
# JSON 결과 파일 모니터링
#######################################
[monitor:///home/woojin/RMF/Ubuntu/results/*.json]
disabled = false
sourcetype = rmf:json
index = rmf_results
# JSON 파일은 덮어쓰기되므로 항상 처음부터 읽기
crcSalt = <SOURCE>

#######################################
# 로그 파일 모니터링
#######################################
[monitor:///home/woojin/RMF/Ubuntu/logs/*.log]
disabled = false
sourcetype = rmf:log
index = rmf_logs
```

### 방법 B: HTTP Event Collector (HEC)

스크립트 실행 후 직접 Splunk API로 전송. JSON 결과를 바로 보내기에 적합하다.

```bash
# U-51.sh의 write_json() 후에 추가
curl -k "https://<SPLUNK_IP>:8088/services/collector/event" \
  -H "Authorization: Splunk <HEC_TOKEN>" \
  -d "{\"sourcetype\":\"rmf:json\", \"index\":\"rmf_results\", \"event\": $(cat "$JSON_FILE")}"
```

### 방법 C: Splunk Add-on for Unix (scripted input)

Splunk이 직접 스크립트를 주기적으로 실행하고 stdout을 수집한다.

```ini
# inputs.conf
[script:///home/woojin/RMF/Ubuntu/U-51.sh]
disabled = false
interval = 86400        # 24시간마다 실행
sourcetype = rmf:script
index = rmf_results
```

> **주의:** 현재 U-51.sh는 `read -rp`로 사용자 입력을 요구하므로, scripted input으로 사용하려면 `-y` 같은 자동 승인 플래그를 추가해야 한다.

---

## 3. 현재 데이터의 문제점과 Splunk 최적화를 위한 개선 방향

### 문제점

| 문제 | 현재 상태 | Splunk에 미치는 영향 |
|------|-----------|---------------------|
| **JSON 덮어쓰기** | 매 실행마다 같은 파일에 덮어씀 | 이전 결과가 사라짐. Forwarder가 변경을 감지하지 못하거나 중복 수집 |
| **hostname 없음** | JSON에 호스트명이 없음 | 멀티서버 환경에서 어떤 서버의 결과인지 구분 불가 |
| **check_id 없음** | JSON에 "U-51" 식별자가 없음 | 항목별 필터링/집계 불가 |
| **로그 형식 비정형** | `[OK]`, `[DETECTED]` 등 태그가 자유 형식 | SPL 파싱에 정규식 필요 |
| **실행 상관관계 없음** | detect/remediate가 같은 실행인지 묶을 키가 없음 | 단일 실행 단위의 추적 불가 |

### 개선 제안: Splunk에 최적화된 JSON 구조

```json
{
  "run_id": "U-51_20260126_005525",
  "check_id": "U-51",
  "hostname": "ubuntu-server-01",
  "timestamp": "2026-01-26T00:55:25-0800",
  "control_family": "SC-7",
  "check_target": "Prohibit GIDs without corresponding accounts",
  "severity": "low",
  "detect": {
    "status": "FAIL",
    "missing_primary_gid": 1,
    "stale_group_members": 1,
    "unused_groups": 2
  },
  "remediate": {
    "status": "PASS",
    "missing_primary_gid": 0,
    "stale_group_members": 0,
    "unused_groups": 0
  },
  "files_checked": ["/etc/passwd", "/etc/group"],
  "remediation_actions": [
    {"action": "move_user", "target": "u51test", "to_group": "isa_quarantine"},
    {"action": "delete_group", "target": "u51test", "gid": 1001}
  ]
}
```

**변경 포인트:**
- `run_id` 추가 → 실행 단위 추적
- `check_id` 추가 → "U-51" 식별자로 필터링
- `hostname` 추가 → 멀티서버 구분
- `detect`/`remediate`를 객체로 분리 → SPL에서 `detect.status`, `remediate.status`로 접근
- 숫자 값을 문자열(`"1"`)이 아닌 정수(`1`)로 → SPL 집계 가능
- `remediation_actions` 배열 → 어떤 조치가 수행되었는지 추적

### 개선 제안: 로그 형식

현재:
```
[2026-01-26 00:55:25] [DETECTED] Missing primary GID referenced in passwd: 1
```

개선:
```
2026-01-26T00:55:25-0800 check_id=U-51 hostname=ubuntu-server-01 level=DETECTED msg="Missing primary GID referenced in passwd" count=1
```

> key=value 형식은 Splunk이 자동으로 필드를 추출(Auto Field Extraction)할 수 있어 별도 정규식 없이 검색/집계 가능하다.

---

## 4. Splunk에서의 활용 예시 (SPL 쿼리)

### 4-1. JSON 데이터 기반 (rmf:json)

```spl
# 전체 항목 중 FAIL인 것만 조회
index=rmf_results sourcetype=rmf:json detect.status=FAIL
| table timestamp, check_id, hostname, severity, detect.status

# 호스트별 취약점 현황 요약
index=rmf_results sourcetype=rmf:json
| stats count(eval(detect.status="FAIL")) as fail_count,
        count(eval(detect.status="PASS")) as pass_count
  by hostname

# severity별 FAIL 건수 (파이 차트용)
index=rmf_results sourcetype=rmf:json detect.status=FAIL
| stats count by severity

# 조치 성공률
index=rmf_results sourcetype=rmf:json detect.status=FAIL
| stats count(eval(remediate.status="PASS")) as remediated,
        count(eval(remediate.status="FAIL")) as failed
| eval success_rate = round(remediated/(remediated+failed)*100, 1)

# 시간별 취약점 트렌드
index=rmf_results sourcetype=rmf:json
| timechart span=1d count(eval(detect.status="FAIL")) as daily_failures
```

### 4-2. 로그 데이터 기반 (rmf:log)

```spl
# DETECTED 이벤트만 추출
index=rmf_logs sourcetype=rmf:log level=DETECTED
| table _time, check_id, hostname, msg, count

# PATCHED 조치 이력 조회
index=rmf_logs sourcetype=rmf:log level=PATCHED
| table _time, check_id, msg

# ERROR 발생 알림용
index=rmf_logs sourcetype=rmf:log level=ERROR
| table _time, check_id, hostname, msg
```

---

## 5. Splunk 대시보드 구성 예시

```
┌─────────────────────────────────────────────────────────┐
│                RMF 취약점 점검 현황 대시보드               │
├──────────────┬──────────────┬───────────────────────────┤
│ [숫자 패널]   │ [숫자 패널]   │ [숫자 패널]                │
│ 전체 점검: 72 │ FAIL: 15     │ 조치완료: 12               │
├──────────────┴──────────────┴───────────────────────────┤
│ [파이 차트] severity별 FAIL 분포                          │
│   ● high: 3   ● medium: 7   ● low: 5                   │
├─────────────────────────────────────────────────────────┤
│ [라인 차트] 일별 취약점 트렌드                             │
│   ▄▃▅▇▆▃▂  (시간 경과에 따른 FAIL 감소 추이)              │
├─────────────────────────────────────────────────────────┤
│ [테이블] 최근 FAIL 항목 목록                               │
│ check_id | hostname        | severity | detect | remed  │
│ U-51     | ubuntu-srv-01   | low      | FAIL   | PASS   │
│ U-01     | ubuntu-srv-01   | high     | FAIL   | FAIL   │
│ U-29     | ubuntu-srv-02   | medium   | FAIL   | PASS   │
├─────────────────────────────────────────────────────────┤
│ [테이블] 최근 조치(PATCHED) 이력                           │
│ _time               | check_id | action                  │
│ 2026-01-26 00:55:25 | U-51     | Deleted unused group    │
└─────────────────────────────────────────────────────────┘
```

---

## 6. 전체 아키텍처 요약

```
[Ubuntu 서버들]
  ├── U-01.sh ~ U-72.sh (cron 또는 수동 실행)
  ├── results/*.json  ──┐
  └── logs/*.log     ───┤
                        │
            ┌───────────┴───────────┐
            │  방법 선택              │
            ├─────────────────────────
            │ A) Universal Forwarder │ ← 파일 모니터링 (운영 환경 권장)
            │ B) HEC (curl)          │ ← 스크립트에서 직접 전송
            │ C) Scripted Input      │ ← Splunk이 스크립트 실행
            └───────────┬───────────┘
                        │
                        ▼
              ┌─────────────────┐
              │  Splunk Indexer  │
              │  index=rmf_*    │
              └────────┬────────┘
                       │
                       ▼
              ┌─────────────────┐
              │  Search Head     │
              │  대시보드 + 알림  │
              └─────────────────┘
```

---

## 7. 비용 없이 시작하려면 (오픈소스 대안)

Splunk 라이선스가 없다면 동일한 구조를 오픈소스로 구현 가능:

| 역할 | Splunk | 오픈소스 대체 |
|------|--------|-------------|
| Forwarder | Universal Forwarder | **Filebeat** / Fluentd |
| Indexer | Splunk Indexer | **OpenSearch** / Elasticsearch |
| Dashboard | Splunk Dashboard | **OpenSearch Dashboards** / Grafana |
| Alert | Splunk Alert | **ElastAlert2** / Grafana Alerting |

```bash
# 오픈소스 스택 예시 (Docker Compose 한 줄 요약)
# Filebeat → OpenSearch → OpenSearch Dashboards
docker-compose up -d opensearch opensearch-dashboards filebeat
```

이 경우 `inputs.conf` 대신 `filebeat.yml`에서 동일하게 JSON/로그 경로를 지정한다.

---

## 8. 대시보드 구축을 위해 JSON에 추가 필요한 필드

### 현재 JSON에 있는 것

```
date, control_family, check_target, discussion, check_content,
fix_text, payload(severity, threat, TTP, files_checked), results(phase, status, ...)
```

### 빠져 있는 필드 — 대시보드에 필요

#### 필수 (없으면 대시보드 자체가 성립 안 됨)

| 필드 | 이유 | 예시 값 |
|------|------|---------|
| **`check_id`** | 어떤 항목인지 식별 불가. 파일명에만 있고 JSON 안에 없음 | `"U-51"` |
| **`hostname`** | 서버가 여러 대면 어디 결과인지 구분 불가 | `"ubuntu-srv-01"` |
| **`category`** | STIG CAT I/II/III 분류. severity(low/medium)만으로는 OpenRMF식 CAT 분류 불가 | `"CAT III"` |

#### 강력 권장 (없으면 핵심 대시보드 패널을 못 만듦)

| 필드 | 이유 | 예시 값 |
|------|------|---------|
| **`run_id`** | 같은 시점에 실행된 U-01~U-72를 하나의 "점검 세션"으로 묶어야 전체 컴플라이언스 비율 계산 가능 | `"RUN-20260126-005500"` |
| **`os`** | OpenRMF는 OS별 필터링/그룹핑 제공 | `"Ubuntu 22.04"` |
| **`stig_id`** 또는 **`cci`** | NIST 800-53 컨트롤 매핑. `control_family`(SC-7 등)는 있지만 세부 CCI가 없음 | `"CCI-000366"` |

#### 있으면 좋음 (고급 대시보드/리포트용)

| 필드 | 이유 | 예시 값 |
|------|------|---------|
| `execution_time_sec` | 점검 소요 시간 통계 | `2.3` |
| `operator` | 누가 실행했는지 (감사 추적) | `"admin"` |
| `version` | 스크립트 버전 관리 | `"1.0.2"` |
| `poam` (POA&M) | 미조치 항목의 조치 계획 상태 | `"planned"`, `"accepted_risk"` |

### 대시보드 패널별 필요 데이터 매핑

```
┌─────────────────────────────────────────────────────┐
│  OpenRMF식 대시보드에 필요한 데이터 매핑              │
├─────────────────────────┬───────────────────────────┤
│ 패널                     │ 필요 필드                  │
├─────────────────────────┼───────────────────────────┤
│ 전체 컴플라이언스 비율     │ check_id + run_id ← 없음  │
│ (72개 중 PASS 몇 개)     │ status는 있음 ✓           │
├─────────────────────────┼───────────────────────────┤
│ CAT I/II/III 분포 파이차트 │ category ← 없음           │
│                          │ severity는 있음 ✓ (부분)   │
├─────────────────────────┼───────────────────────────┤
│ 호스트별 현황 테이블       │ hostname ← 없음           │
├─────────────────────────┼───────────────────────────┤
│ 시간별 트렌드 그래프       │ date ✓, run_id ← 없음     │
├─────────────────────────┼───────────────────────────┤
│ 조치 현황 (수정/미수정)    │ results.status ✓          │
├─────────────────────────┼───────────────────────────┤
│ Control Family 그룹핑     │ control_family ✓          │
├─────────────────────────┼───────────────────────────┤
│ MITRE ATT&CK 매핑        │ TTP ✓                     │
├─────────────────────────┼───────────────────────────┤
│ 항목 상세 조회            │ check_id ← 없음           │
│                          │ discussion, fix_text ✓     │
└─────────────────────────┴───────────────────────────┘
```

### 결론

**최소 3개는 반드시 추가 필요:**

1. **`check_id`** — `"U-51"` (JSON 내부에 항목 식별자가 없으면 대시보드에서 항목별 필터링/조회 자체가 불가능)
2. **`hostname`** — `hostname` 명령 결과 (단일 서버라도 향후 확장 대비)
3. **`category`** — `"CAT I"` / `"CAT II"` / `"CAT III"` (severity와 별개로 KISA/STIG 기준 위험도 분류)

그 다음으로 **`run_id`**가 있어야 "1월 26일 점검에서 72개 중 15개 FAIL" 같은 세션 단위 집계가 가능하다.

---

## 9. 생성형 AI 연동 방안

> 최종 목표: 취약점 점검/수정 자동화 → 대시보드 시각화 → **생성형 AI 연결**

```
[U-01~U-72.sh] → [JSON/LOG] → [대시보드(시각화)] → [생성형 AI]
                                                      ↕
                                                 사용자/관리자
```

### 활용 방안 1: 취약점 분석 및 권고

AI가 점검 결과(JSON/LOG)를 읽고 위험도를 분석하여 조치 방안을 자동 제안한다.

**동작 예시:**
```
[입력] U-51.json (detect.status=FAIL, severity=low, Missing primary GID=1)
       ↓
[AI 분석]
       ↓
[출력]
  - 위험 요약: "GID 1001이 /etc/passwd에서 참조되지만 /etc/group에 존재하지 않습니다"
  - 영향 분석: "해당 사용자의 그룹 권한이 정의되지 않아 의도치 않은 접근이 발생할 수 있음"
  - 조치 우선순위: "Low — 단독으로는 위험도가 낮으나 U-52(중복 UID)와 복합 시 권한 혼란 가능"
  - 연관 항목: "U-52, U-53과 함께 계정 관리 영역으로 묶어 일괄 점검 권장"
```

**필요 기술:**
- LLM API (OpenAI, Claude 등)에 JSON 데이터를 프롬프트로 전달
- RAG (Retrieval-Augmented Generation)로 KISA 가이드/STIG 문서를 참조 DB로 구성

**대시보드 연동:**
- 각 FAIL 항목 옆에 "AI 분석" 버튼 → 클릭 시 해당 JSON을 AI에 전달 → 결과 표시

---

### 활용 방안 2: 대시보드 챗봇 (자연어 질의)

사용자가 자연어로 질문하면 AI가 대시보드 데이터를 조회하여 답변한다.

**동작 예시:**
```
사용자: "현재 CAT I 미조치 항목이 몇 개야?"
   ↓
AI → DB/JSON 조회 → "CAT I 미조치 항목은 3개입니다: U-01, U-15, U-44"

사용자: "지난주 대비 개선된 항목 알려줘"
   ↓
AI → 이력 비교 → "지난주 FAIL 15개 → 이번주 FAIL 9개. 개선 항목: U-29, U-30, ..."

사용자: "U-51 항목 설명해줘"
   ↓
AI → U-51.json 참조 → "계정이 존재하지 않는 GID 점검 항목입니다. 현재 상태: 조치완료(PASS)..."
```

**필요 기술:**
- Text-to-SQL 또는 Text-to-Query: 자연어 → DB 쿼리 변환
- 대시보드에 채팅 UI 컴포넌트 내장
- 점검 결과 DB를 AI가 접근할 수 있도록 API 구성

**대시보드 연동:**
- 대시보드 하단 또는 사이드바에 채팅 패널 배치
- AI 응답에 관련 대시보드 패널 링크 포함

---

### 활용 방안 3: 자동 조치 스크립트 생성

FAIL 항목에 대해 AI가 remediation 스크립트를 자동 생성/제안한다.

**동작 예시:**
```
[입력] U-54.json → detect.status=FAIL, "Session timeout setting": "no"
       ↓
[AI 생성]
       ↓
[출력] 조치 스크립트:
  #!/bin/bash
  # U-54 자동 조치: 세션 타임아웃 설정
  cat > /etc/profile.d/tmout.sh << 'EOF'
  TMOUT=600
  export TMOUT
  readonly TMOUT
  EOF
  chmod 644 /etc/profile.d/tmout.sh
```

**필요 기술:**
- LLM에 fix_text + check_content + OS 정보를 컨텍스트로 전달
- 생성된 스크립트의 검증 레이어 (문법 검사, 안전성 확인)
- 사람의 승인 후 실행하는 워크플로우 (자동 실행은 위험)

**대시보드 연동:**
- FAIL 항목에 "조치 스크립트 생성" 버튼
- 생성된 스크립트를 미리보기 → 관리자 승인 → 실행
- 실행 결과를 다시 대시보드에 반영

**주의사항:**
- AI가 생성한 스크립트를 무검증 자동 실행하면 안 됨
- 반드시 **사람의 승인(Human-in-the-loop)** 단계 필요
- 생성된 스크립트의 이력 관리 필요

---

### 활용 방안 4: 보고서 자동 생성

점검 결과를 기반으로 AI가 RMF 컴플라이언스 보고서를 자연어로 작성한다.

**동작 예시:**
```
[입력] 전체 JSON 결과 (U-01 ~ U-72)
       ↓
[AI 생성]
       ↓
[출력] RMF 컴플라이언스 보고서:

  === 취약점 점검 결과 보고서 ===
  점검일: 2026-01-26
  대상 시스템: ubuntu-srv-01 (Ubuntu 22.04)
  점검 항목: 72개

  1. 종합 현황
     - 적합(PASS): 57개 (79.2%)
     - 취약(FAIL): 15개 (20.8%)
     - 조치완료: 12개 → 최종 미조치: 3개

  2. 위험도별 분류
     - CAT I (긴급): 2개 — U-01(root 원격접속 제한), U-15(...)
     - CAT II (경고): 8개 — ...
     - CAT III (정보): 5개 — U-51(GID 점검), ...

  3. 주요 발견사항
     U-01: root 계정의 원격 SSH 접속이 허용되어 있어
     무차별 대입 공격에 노출될 위험이 있습니다. (CAT I)
     ...

  4. 조치 권고사항
     [긴급] U-01: /etc/ssh/sshd_config에서 PermitRootLogin을 no로 변경
     [긴급] U-15: ...

  5. POA&M (조치 계획)
     미조치 3건에 대한 조치 일정 수립 필요
```

**필요 기술:**
- 전체 JSON을 종합하여 요약하는 LLM 프롬프트 설계
- 보고서 템플릿 (조직별 양식에 맞춤)
- PDF/DOCX 변환 기능

**대시보드 연동:**
- "보고서 생성" 버튼 → AI가 현재 대시보드 데이터 기반으로 보고서 작성
- PDF 다운로드 또는 이메일 자동 발송

---

### 활용 방안 비교

| 방안 | 구현 난이도 | 실용성 | AI 필요 수준 | 선행 조건 |
|------|-----------|--------|-------------|----------|
| 1. 취약점 분석/권고 | 중 | ★★★★★ | 기본 LLM API | JSON 구조 정리 |
| 2. 대시보드 챗봇 | 상 | ★★★★☆ | Text-to-SQL + LLM | DB 구축 + API |
| 3. 스크립트 자동 생성 | 상 | ★★★☆☆ | LLM + 검증 레이어 | Human-in-the-loop |
| 4. 보고서 자동 생성 | 중 | ★★★★★ | 기본 LLM API | 전체 JSON 수집 |

### 권장 시작 순서

```
1단계: 방안 4 (보고서 자동 생성) — 가장 빠르게 가치를 보여줄 수 있음
2단계: 방안 1 (취약점 분석/권고) — JSON만 있으면 바로 구현 가능
3단계: 방안 2 (챗봇) — 대시보드 + DB가 완성된 후
4단계: 방안 3 (스크립트 생성) — 충분한 검증 체계 구축 후
```
