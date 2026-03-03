# RMF JSON Result Schema

각 스크립트 실행 후 `Ubuntu/results/U-XX.json`에 기록되는 결과 파일의 스키마 문서입니다.

---

## 템플릿 JSON

```json
{
  "date": "2026-03-01T12:34:56+09:00",
  "control_family": ["AC-2", "IA-2"],
  "check_target": "Restrict remote root login",
  "discussion": "Good: Direct root login over SSH is blocked.\nVulnerable: PermitRootLogin is set to yes.",
  "check_content": "#cat /etc/ssh/sshd_config\nPermitRootLogin no",
  "fix_text": "Edit /etc/ssh/sshd_config:\n(Before) PermitRootLogin yes\n(After)  PermitRootLogin no",
  "payload": {
    "severity": "high",
    "port": [22, 23],
    "service": ["ssh", "telnet"],
    "protocol": ["TCP"],
    "threat": ["Brute Force", "Valid Accounts"],
    "TTP": ["T1110", "T1078"],
    "files_checked": ["/etc/ssh/sshd_config", "/etc/securetty"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "FAIL",
      "<item_specific_field>": "<value_before_remediation>"
    },
    {
      "phase": "remediate",
      "status": "PASS",
      "<item_specific_field>": "<value_after_remediation>"
    }
  ]
}
```

---

## 필드 설명

### 최상위 필드

| 필드 | 타입 | 필수 | 설명 |
|------|------|------|------|
| `date` | string | Y | 스크립트 실행 시각 (ISO-8601, 로컬 타임존 포함) |
| `control_family` | array\<string\> | Y | 관련 NIST SP 800-53 통제 항목 목록 (예: `["AC-2", "IA-2"]`) |
| `check_target` | string | Y | 점검 대상을 한 문장으로 요약 |
| `discussion` | string | Y | PASS/FAIL 판정 기준 설명. `\n`으로 줄 구분 |
| `check_content` | string | Y | 수동 점검 시 사용하는 명령어 또는 확인 방법 |
| `fix_text` | string | Y | 취약점 조치 절차 (Before/After 형태 권장) |
| `payload` | object | Y | 취약점 메타데이터 (아래 표 참조) |
| `results` | array | Y | 탐지·조치 단계별 결과 (항상 2개 요소) |

---

### `payload` 객체

| 필드 | 타입 | 필수 | 설명 |
|------|------|------|------|
| `severity` | string | Y | 위험도. `"high"` \| `"medium"` \| `"low"` |
| `port` | array\<int\> | N | 관련 포트 번호 목록. 해당 없으면 `[]` |
| `service` | array\<string\> | N | 관련 서비스 이름 목록. 해당 없으면 `[]` |
| `protocol` | array\<string\> | N | 관련 네트워크 프로토콜 목록 (`"TCP"`, `"UDP"` 등). 해당 없으면 `[]` |
| `threat` | array\<string\> | Y | 위협 유형 설명 목록 (자유 형식 문자열). 없으면 `[]` |
| `TTP` | array\<string\> | Y | 관련 MITRE ATT&CK 기법 ID 목록 (`"T1110"` 형식). 없으면 `[]` |
| `files_checked` | array\<string\> | Y | 점검 대상 파일/경로 목록 |

> `port`, `service`, `protocol`은 서비스·네트워크 관련 항목에서만 사용하며,
> 파일 권한·계정 설정 등의 항목에서는 생략하거나 빈 값을 사용합니다.

---

### `results` 배열

배열은 항상 두 개의 요소를 가집니다: `detect` 단계와 `remediate` 단계.

#### 공통 필드

| 필드 | 타입 | 필수 | 설명 |
|------|------|------|------|
| `phase` | string | Y | `"detect"` 또는 `"remediate"` |
| `status` | string | Y | `"PASS"` \| `"FAIL"` \| `"SKIPPED"` |

#### `status` 값 의미

| 값 | 의미 |
|----|------|
| `PASS` | 취약점 없음 (detect) 또는 조치 성공 (remediate) |
| `FAIL` | 취약점 확인 (detect) 또는 조치 실패 (remediate) |
| `SKIPPED` | 사용자가 조치를 거부하거나 detect가 PASS여서 조치가 불필요한 경우 |

#### 항목별 추가 필드

`detect`와 `remediate` 각 요소에는 해당 스크립트에 특화된 추가 필드가 포함될 수 있습니다.
`detect` 요소의 추가 필드는 조치 **전(BF_)** 상태를, `remediate` 요소의 추가 필드는 조치 **후(AF_)** 상태를 반영합니다.

예시 (U-01):
```json
{
  "phase": "detect",
  "status": "FAIL",
  "ssh_active": "yes",
  "ssh_root_allowed": "yes",
  "telnet_active": "no",
  "telnet_root_allowed": "N/A"
}
```

---

## 카테고리별 항목 목록

KISA 2021 가이드 기준 Linux 항목 분류입니다.

| 카테고리 | 항목 범위 |
|----------|-----------|
| 계정 관리 | U-01 ~ U-09 |
| 파일 및 디렉토리 관리 | U-10 ~ U-22 |
| 서비스 관리 | U-23 ~ U-58 |
| 패치 관리 | U-59 |
| 로그 관리 | U-60 ~ U-71 |

---

## 파일 경로 규칙

| 항목 | 경로 |
|------|------|
| JSON 결과 | `Ubuntu/results/U-XX.json` |
| 실행 로그 | `Ubuntu/logs/U-XX.log` |
| 조치 전 백업 | `Ubuntu/backup/U-XX/<파일명>.<타임스탬프>.bak` |

> 일부 스크립트(예: U-22)는 `Ubuntu/../KISA_RESULT/` 등 상위 경로를 사용하는 예외가 있습니다.
