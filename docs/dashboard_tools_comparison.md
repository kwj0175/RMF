# 취약점 점검 결과 시각화 대시보드 도구 비교

> OpenRMF와 유사한 취약점 점검/수정 결과 시각화 웹 구축을 위한 오픈소스 도구 비교

---

## 1. Grafana (기준)

| 항목 | 내용 |
|------|------|
| **라이선스** | AGPLv3 |
| **특징** | 가장 널리 사용되는 오픈소스 대시보드. 다양한 데이터소스 플러그인 지원 |

**장점**
- 플러그인 생태계가 매우 풍부 (Prometheus, Elasticsearch, PostgreSQL 등)
- 알림(Alerting) 기능 내장
- 커뮤니티가 크고 문서/템플릿이 많음
- 패널 종류가 다양 (그래프, 게이지, 히트맵, 테이블 등)

**단점**
- 로그/트레이스까지 활용하려면 Loki, Tempo, Mimir 등 별도 구성 필요
- AGPLv3 라이선스 — 상용/폐쇄 배포 시 주의
- 대규모 데이터소스 + 사용자 증가 시 성능 저하 가능

---

## 2. Apache Superset

| 항목 | 내용 |
|------|------|
| **라이선스** | Apache 2.0 |
| **GitHub** | github.com/apache/superset |
| **특징** | SQL 기반 BI/시각화 플랫폼. Airbnb에서 시작 |

**장점**
- SQL Lab으로 직접 쿼리 작성 후 차트화 가능 — 취약점 DB 직접 조회에 유리
- 다양한 차트 타입 (40개 이상)
- RBAC(역할 기반 접근제어) 내장
- Apache 2.0 라이선스로 자유로운 배포
- Python 기반이라 커스터마이징 용이

**단점**
- 실시간 스트리밍 데이터에는 약함 (배치/폴링 방식)
- 시계열 모니터링보다는 BI 분석에 최적화
- 초기 설정(Redis, PostgreSQL, Celery)이 복잡

**RMF 활용 적합도**: ★★★★★ — 취약점 점검 결과를 DB에 넣고 SQL로 분석/시각화하기에 가장 적합

---

## 3. Kibana (Elastic Stack / ELK)

| 항목 | 내용 |
|------|------|
| **라이선스** | Elastic License 2.0 (SSPL) / 일부 기능 오픈소스 |
| **특징** | Elasticsearch 데이터 전용 시각화 도구 |

**장점**
- 로그 검색/분석에 최강 — 취약점 스크립트 로그를 수집·분석하기 좋음
- Discover 탭에서 실시간 로그 탐색 가능
- Lens로 드래그앤드롭 차트 생성
- SIEM 기능(Elastic Security)으로 보안 이벤트 대시보드 구축 가능

**단점**
- Elasticsearch에 종속 — 다른 데이터소스 직접 연결 불가
- 라이선스가 순수 오픈소스(OSI)가 아님
- 리소스(메모리) 소모가 큼
- 학습 곡선이 높음 (KQL, Elasticsearch 쿼리 이해 필요)

**RMF 활용 적합도**: ★★★★☆ — 로그 기반 분석에 강하지만 Elasticsearch 인프라 필요

---

## 4. OpenSearch Dashboards

| 항목 | 내용 |
|------|------|
| **라이선스** | Apache 2.0 |
| **특징** | AWS가 Elasticsearch/Kibana 포크에서 시작한 프로젝트 |

**장점**
- Kibana와 거의 동일한 기능이지만 Apache 2.0 라이선스
- 보안 플러그인(인증, 감사 로그) 기본 내장
- 알림(Alerting), 이상 탐지(Anomaly Detection) 내장
- Kibana 대비 라이선스 부담 없음

**단점**
- Kibana와 마찬가지로 OpenSearch(Elasticsearch 포크)에 종속
- Elastic Stack 대비 플러그인/커뮤니티 규모가 작음
- 일부 최신 Elastic 기능이 누락

**RMF 활용 적합도**: ★★★★☆ — 라이선스 자유가 중요하면 Kibana 대신 선택

---

## 5. Redash

| 항목 | 내용 |
|------|------|
| **라이선스** | BSD-2-Clause |
| **GitHub** | github.com/getredash/redash |
| **특징** | SQL 쿼리 → 시각화에 특화된 경량 BI 도구 |

**장점**
- 설치/사용이 매우 간단
- 50개 이상 데이터소스 지원 (PostgreSQL, MySQL, SQLite, MongoDB 등)
- 쿼리 작성 → 즉시 차트화 → 대시보드 구성이 직관적
- 가벼움 — 소규모 팀에 적합

**단점**
- 차트 종류가 제한적 (Superset 대비)
- 실시간 모니터링에는 부적합
- 프로젝트 유지보수가 느린 편 (커뮤니티 주도)
- 알림 기능이 기본적

**RMF 활용 적합도**: ★★★☆☆ — 빠르게 프로토타입 만들기엔 좋지만 장기적으로는 한계

---

## 6. Perses

| 항목 | 내용 |
|------|------|
| **라이선스** | Apache 2.0 |
| **특징** | CNCF 프로젝트. Grafana의 Prometheus 시각화를 대체하기 위해 탄생 |

**장점**
- Dashboard-as-Code 지향 — 대시보드를 코드/Git으로 관리 가능
- 표준화된 대시보드 스펙 정의 목표
- Apache 2.0으로 라이선스 자유
- Grafana 대비 경량

**단점**
- 아직 초기 단계 — 기능이 제한적
- Prometheus 메트릭에 집중, 범용 BI에는 부적합
- 커뮤니티/문서가 작음
- 프로덕션 사용 사례가 적음

**RMF 활용 적합도**: ★★☆☆☆ — 메트릭 모니터링용이라 취약점 결과 시각화에는 부적합

---

## 7. Metabase

| 항목 | 내용 |
|------|------|
| **라이선스** | AGPL (Community Edition) |
| **특징** | 비개발자도 쉽게 사용 가능한 BI 도구 |

**장점**
- UI가 직관적이고 비개발자 친화적
- 클릭만으로 질문(Question) → 차트 생성 가능
- SQL 없이도 필터/그룹핑 가능
- 임베디드 대시보드 지원 — 자체 웹에 iframe으로 삽입 가능

**단점**
- 고급 시각화/커스터마이징에 한계
- 실시간 데이터 처리에는 약함
- 대규모 데이터에서 성능 이슈 가능

**RMF 활용 적합도**: ★★★★☆ — 비개발 관리자/감사관이 직접 조회해야 할 때 유리

---

## 비교 요약표

| 도구 | 라이선스 | 실시간 | SQL 지원 | 설치 난이도 | 커스터마이징 | RMF 적합도 |
|------|----------|--------|----------|-------------|-------------|------------|
| **Grafana** | AGPLv3 | ★★★★★ | 플러그인 | 중 | 높음 | ★★★★☆ |
| **Apache Superset** | Apache 2.0 | ★★☆☆☆ | ★★★★★ | 상 | 높음 | ★★★★★ |
| **Kibana** | Elastic 2.0 | ★★★★★ | KQL | 상 | 중 | ★★★★☆ |
| **OpenSearch** | Apache 2.0 | ★★★★★ | DQL | 상 | 중 | ★★★★☆ |
| **Redash** | BSD-2 | ★★☆☆☆ | ★★★★★ | 하 | 낮음 | ★★★☆☆ |
| **Perses** | Apache 2.0 | ★★★★☆ | ✕ | 하 | 중 | ★★☆☆☆ |
| **Metabase** | AGPL | ★★☆☆☆ | ★★★★☆ | 하 | 중 | ★★★★☆ |

---

## 추천 조합

취약점 점검/수정 자동화 결과를 OpenRMF처럼 시각화하려면:

1. **백엔드 DB**: PostgreSQL (점검 결과 저장)
2. **시각화**: **Apache Superset** 또는 **Grafana**
3. **로그 분석이 필요하면**: ELK(Kibana) 또는 OpenSearch 추가

---

## Splunk 활용 방안

### Splunk이란?
상용 SIEM/로그분석 플랫폼. 강력한 검색(SPL), 대시보드, 알림 기능을 제공한다.

### 취약점 관리에서 Splunk 활용 방법

#### 1. 점검 결과 수집 (Data Ingestion)
- **Universal Forwarder**를 각 서버에 설치하여 취약점 스크립트 실행 로그를 Splunk으로 전송
- Tenable, SCAP 스캐너 결과를 Splunk Add-on으로 자동 수집
- 자체 스크립트 결과(JSON/CSV)를 `inputs.conf`로 수집

#### 2. STIG 컴플라이언스 대시보드
- **Atlas STIG Compliance** (Splunkbase 앱): STIG 체크리스트를 Splunk에서 직접 관리
  - .ckl 파일 임포트/익스포트
  - 시스템별 컴플라이언스 현황 대시보드
  - 취약점 변경 이력 추적
  - SCAP/ACAS 스캔 결과와 체크리스트 자동 비교
- **Qmulos Q-Compliance**: SCAP 데이터를 NIST 800-53 컨트롤에 자동 매핑, POA&M 자동 생성

#### 3. RMF 워크플로우 자동화
```
[스크립트 실행] → [결과 로그] → [Splunk Forwarder] → [Splunk 인덱싱]
                                                           ↓
                                              [대시보드 + 알림]
                                                           ↓
                                              [컴플라이언스 리포트]
```

- SPL(Search Processing Language)로 취약점 통계 쿼리:
  ```spl
  index=vuln_results status="FAIL" | stats count by severity, hostname
  ```
- 알림 설정: CAT I(심각) 취약점 발견 시 즉시 알림
- 리포트 자동 생성: 주간/월간 컴플라이언스 현황 PDF 자동 발송

#### 4. Splunk의 장단점 (취약점 관리 관점)

**장점**
- 대규모 환경에서 중앙 집중 수집/분석 가능
- SPL로 복잡한 상관 분석 가능
- STIG 전용 앱(Atlas, Qmulos) 존재
- 실시간 알림 + 자동화(SOAR 연동)

**단점**
- **상용 라이선스** — 데이터 용량 기반 과금으로 비용이 매우 높음
- 초기 구축/학습 곡선이 높음
- 오픈소스가 아니므로 커스터마이징 제한

#### 5. 오픈소스 대안으로 Splunk을 대체하려면
| Splunk 기능 | 오픈소스 대체 |
|-------------|--------------|
| 로그 수집 | Fluentd / Filebeat |
| 인덱싱/검색 | Elasticsearch / OpenSearch |
| 대시보드 | Kibana / OpenSearch Dashboards / Grafana |
| 알림 | Grafana Alerting / ElastAlert |
| SIEM | Wazuh (오픈소스 SIEM) |

---

## 참고 자료
- [Grafana Alternatives - SigNoz](https://signoz.io/blog/grafana-alternatives/)
- [Open Source Dashboards 2026 - MetricFire](https://medium.com/@MetricFire/open-source-dashboards-the-9-best-tools-for-2026-50d3ebd50415)
- [Atlas STIG Compliance - Splunkbase](https://splunkbase.splunk.com/app/5630)
- [SCAP Compliance with Qmulos and Splunk](https://www.qmulos.com/scap-compliance-simplified-using-qmulos-and-splunk/)
- [SteelCloud Splunk Integration](https://www.steelcloud.com/get-more-done-with-splunk-integration-using-stig-compliance-software/)
- [Grafana Alternatives - Better Stack](https://betterstack.com/community/comparisons/grafana-alternatives/)
