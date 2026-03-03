import { ExternalLink } from "lucide-react";

const GRAFANA_URL = "http://localhost:8030";

const PANELS = [
  { title: "전체 PASS / FAIL", panelId: 1 },
  { title: "중요도별 분포", panelId: 2 },
  { title: "카테고리별 FAIL 현황", panelId: 3 },
];

export function AnalyticsPage() {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Grafana 분석 대시보드</h1>
        <a
          href={GRAFANA_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-2 rounded border border-[hsl(var(--border))] px-3 py-1.5 text-sm text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))]"
        >
          <ExternalLink size={14} />
          Grafana 전체 화면
        </a>
      </div>

      <p className="text-sm text-[hsl(var(--muted-foreground))]">
        PostgreSQL 데이터를 기반으로 Grafana가 직접 렌더링하는 분석 패널입니다.
        Grafana 컨테이너가 실행 중이어야 표시됩니다.
      </p>

      {/* 패널 iframe 그리드 */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {PANELS.map((panel) => (
          <div
            key={panel.panelId}
            className="overflow-hidden rounded-lg border border-[hsl(var(--border))]"
          >
            <div className="bg-[hsl(var(--card))] px-4 py-2 text-sm font-semibold">
              {panel.title}
            </div>
            <iframe
              src={`${GRAFANA_URL}/d-solo/rmf-overview/rmf-security-overview?orgId=1&panelId=${panel.panelId}&theme=dark&refresh=1m`}
              width="100%"
              height="240"
              className="bg-[hsl(var(--background))]"
              title={panel.title}
            />
          </div>
        ))}
      </div>

      {/* 전체 대시보드 임베딩 */}
      <div className="overflow-hidden rounded-lg border border-[hsl(var(--border))]">
        <div className="bg-[hsl(var(--card))] px-4 py-2 text-sm font-semibold">
          항목별 점검 결과 테이블
        </div>
        <iframe
          src={`${GRAFANA_URL}/d-solo/rmf-overview/rmf-security-overview?orgId=1&panelId=4&theme=dark`}
          width="100%"
          height="500"
          className="bg-[hsl(var(--background))]"
          title="항목별 점검 결과"
        />
      </div>
    </div>
  );
}
