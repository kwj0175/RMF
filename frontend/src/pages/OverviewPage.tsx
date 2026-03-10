import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { ShieldCheck, ShieldX, SkipForward, RefreshCw, ExternalLink } from "lucide-react";

const GRAFANA_URL = "http://localhost:8030";
const GRAFANA_BASE = `${GRAFANA_URL}/d-solo/rmf-overview/rmf-security-overview?orgId=1&theme=light&refresh=1m`;

export function OverviewPage() {
  const { data: stats, isLoading, refetch } = useQuery({
    queryKey: ["stats"],
    queryFn: api.getStats,
  });

  const handleIngest = async () => {
    await api.ingestAll();
    refetch();
  };

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center text-[hsl(var(--muted-foreground))]">
        로딩 중...
      </div>
    );
  }

  if (!stats) return null;

  return (
    <div className="space-y-6">
      {/* 헤더 */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">보안 취약점 점검 현황</h1>
        <div className="flex items-center gap-2">
          <a
            href={GRAFANA_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 rounded border border-[hsl(var(--border))] px-3 py-2 text-sm text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))]"
          >
            <ExternalLink size={14} />
            Grafana 전체 화면
          </a>
          <button
            onClick={handleIngest}
            className="flex items-center gap-2 rounded bg-[hsl(var(--primary))] px-4 py-2 text-sm font-medium text-white hover:opacity-90"
          >
            <RefreshCw size={14} />
            결과 가져오기
          </button>
        </div>
      </div>

      {/* 요약 카드 */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <StatCard label="전체 항목" value={stats.total} icon={<ShieldCheck />} color="text-[hsl(var(--primary))]" />
        <StatCard label="PASS" value={stats.pass_count} icon={<ShieldCheck />} color="text-green-600" />
        <StatCard label="FAIL" value={stats.fail_count} icon={<ShieldX />} color="text-red-600" />
        <StatCard label="SKIPPED" value={stats.skipped_count} icon={<SkipForward />} color="text-gray-500" />
      </div>

      {/* Grafana 차트 */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {[
          { title: "전체 PASS / FAIL / SKIPPED", panelId: 1 },
          { title: "중요도별 분포", panelId: 2 },
          { title: "카테고리별 현황", panelId: 3 },
        ].map((panel) => (
          <div key={panel.panelId} className="overflow-hidden rounded-lg border border-[hsl(var(--border))]">
            <iframe
              src={`${GRAFANA_BASE}&panelId=${panel.panelId}`}
              width="100%"
              height="240"
              title={panel.title}
            />
          </div>
        ))}
      </div>

      {/* Grafana 테이블 */}
      <div className="overflow-hidden rounded-lg border border-[hsl(var(--border))]">
        <iframe
          src={`${GRAFANA_BASE}&panelId=4`}
          width="100%"
          height="500"
          title="항목별 점검 결과"
        />
      </div>
    </div>
  );
}

function StatCard({
  label,
  value,
  icon,
  color,
}: {
  label: string;
  value: number;
  icon: React.ReactNode;
  color: string;
}) {
  return (
    <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-4">
      <div className={`mb-2 ${color}`}>{icon}</div>
      <div className="text-2xl font-bold">{value}</div>
      <div className="text-sm text-[hsl(var(--muted-foreground))]">{label}</div>
    </div>
  );
}
