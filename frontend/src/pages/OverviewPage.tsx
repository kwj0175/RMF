import { useQuery } from "@tanstack/react-query";
import {
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import { api } from "@/lib/api";
import { ShieldCheck, ShieldX, AlertTriangle, RefreshCw } from "lucide-react";

const STATUS_COLORS = { PASS: "#4ade80", FAIL: "#f87171" };
const SEV_COLORS = { high: "#f87171", medium: "#facc15", low: "#60a5fa" };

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

  const passFailData = [
    { name: "PASS", value: stats.pass_count },
    { name: "FAIL", value: stats.fail_count },
  ];

  const severityData = [
    { name: "High", value: stats.high },
    { name: "Medium", value: stats.medium },
    { name: "Low", value: stats.low },
  ];

  const categoryData = Object.entries(stats.by_category).map(([cat, v]) => ({
    name: cat,
    PASS: v.pass,
    FAIL: v.fail,
  }));

  return (
    <div className="space-y-6">
      {/* 헤더 */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">보안 취약점 점검 현황</h1>
        <button
          onClick={handleIngest}
          className="flex items-center gap-2 rounded bg-[hsl(var(--primary))] px-4 py-2 text-sm font-medium text-white hover:opacity-90"
        >
          <RefreshCw size={14} />
          결과 가져오기
        </button>
      </div>

      {/* 요약 카드 */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <StatCard label="전체 항목" value={stats.total} icon={<ShieldCheck />} color="text-[hsl(var(--primary))]" />
        <StatCard label="PASS" value={stats.pass_count} icon={<ShieldCheck />} color="text-green-400" />
        <StatCard label="FAIL" value={stats.fail_count} icon={<ShieldX />} color="text-red-400" />
        <StatCard label="High" value={stats.high} icon={<AlertTriangle />} color="text-red-400" />
      </div>

      {/* 차트 */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* PASS/FAIL 파이차트 */}
        <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-4">
          <h2 className="mb-4 text-sm font-semibold text-[hsl(var(--muted-foreground))]">
            전체 PASS / FAIL
          </h2>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie data={passFailData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={70} label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}>
                {passFailData.map((entry) => (
                  <Cell key={entry.name} fill={STATUS_COLORS[entry.name as keyof typeof STATUS_COLORS]} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background: "hsl(222,47%,15%)", border: "1px solid hsl(217,33%,25%)" }} itemStyle={{ color: "#e2e8f0" }} labelStyle={{ color: "#e2e8f0" }} />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* 중요도별 바차트 */}
        <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-4">
          <h2 className="mb-4 text-sm font-semibold text-[hsl(var(--muted-foreground))]">
            중요도별 분포
          </h2>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={severityData}>
              <XAxis dataKey="name" tick={{ fill: "hsl(215,20%,65%)", fontSize: 12 }} />
              <YAxis tick={{ fill: "hsl(215,20%,65%)", fontSize: 12 }} allowDecimals={false} />
              <Tooltip contentStyle={{ background: "hsl(222,47%,15%)", border: "1px solid hsl(217,33%,25%)" }} itemStyle={{ color: "#e2e8f0" }} labelStyle={{ color: "#e2e8f0" }} />
              <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                {severityData.map((entry) => (
                  <Cell key={entry.name} fill={SEV_COLORS[entry.name.toLowerCase() as keyof typeof SEV_COLORS]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* 카테고리별 바차트 */}
        <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-4">
          <h2 className="mb-4 text-sm font-semibold text-[hsl(var(--muted-foreground))]">
            카테고리별 현황
          </h2>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={categoryData} layout="vertical">
              <XAxis type="number" tick={{ fill: "hsl(215,20%,65%)", fontSize: 11 }} allowDecimals={false} />
              <YAxis type="category" dataKey="name" width={110} tick={{ fill: "hsl(215,20%,65%)", fontSize: 10 }} />
              <Tooltip contentStyle={{ background: "hsl(222,47%,15%)", border: "1px solid hsl(217,33%,25%)" }} itemStyle={{ color: "#e2e8f0" }} labelStyle={{ color: "#e2e8f0" }} />
              <Legend />
              <Bar dataKey="PASS" stackId="a" fill="#4ade80" radius={[0, 0, 0, 0]} />
              <Bar dataKey="FAIL" stackId="a" fill="#f87171" radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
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
