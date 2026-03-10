import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/StatusBadge";
import { SeverityBadge } from "@/components/SeverityBadge";
import { categoryOf } from "@/lib/utils";

const CATEGORIES = [
  "계정 관리",
  "파일 및 디렉토리 관리",
  "서비스 관리",
  "패치 관리",
  "로그 관리",
];

export function CategoriesPage() {
  const { data: stats } = useQuery({
    queryKey: ["stats"],
    queryFn: api.getStats,
  });
  const { data: allResults } = useQuery({
    queryKey: ["results", "", "", ""],
    queryFn: () => api.getResults(),
  });

  const byCategory = Object.fromEntries(
    CATEGORIES.map((cat) => [
      cat,
      allResults?.filter((r) => categoryOf(r.check_id) === cat) ?? [],
    ])
  );

  const chartData = CATEGORIES.map((cat) => {
    const v = stats?.by_category[cat] ?? { total: 0, pass: 0, fail: 0, skipped: 0 };
    return { name: cat, PASS: v.pass, FAIL: v.fail, SKIPPED: v.skipped };
  });

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">카테고리별 현황</h1>

      {/* 전체 바차트 */}
      <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-4">
        <h2 className="mb-4 text-sm font-semibold text-[hsl(var(--muted-foreground))]">
          카테고리별 PASS / FAIL / SKIPPED
        </h2>
        <ResponsiveContainer width="100%" height={220}>
          <BarChart data={chartData} layout="vertical" margin={{ left: 10 }}>
            <XAxis type="number" tick={{ fill: "hsl(215,20%,65%)", fontSize: 11 }} allowDecimals={false} />
            <YAxis type="category" dataKey="name" width={150} tick={{ fill: "hsl(215,20%,65%)", fontSize: 11 }} />
            <Tooltip contentStyle={{ background: "#ffffff", border: "1px solid #e2e8f0" }} itemStyle={{ color: "#1e293b" }} labelStyle={{ color: "#1e293b" }} />
            <Bar dataKey="PASS" stackId="a" fill="#4ade80" />
            <Bar dataKey="FAIL" stackId="a" fill="#f87171" />
            <Bar dataKey="SKIPPED" stackId="a" fill="#94a3b8" radius={[0, 4, 4, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* 카테고리별 항목 테이블 */}
      {CATEGORIES.map((cat) => {
        const items = byCategory[cat];
        if (!items.length) return null;
        const passCount = items.filter((r) => r.detect_status === "PASS").length;
        const failCount = items.filter((r) => r.detect_status === "FAIL").length;
        const skippedCount = items.filter((r) => r.detect_status === "SKIPPED").length;
        return (
          <div key={cat} className="rounded-lg border border-[hsl(var(--border))] overflow-hidden">
            {/* 카테고리 헤더 */}
            <div className="flex items-center justify-between bg-[hsl(var(--card))] px-4 py-3">
              <h2 className="font-semibold">{cat}</h2>
              <div className="flex items-center gap-3 text-sm">
                <span className="text-green-600">{passCount} PASS</span>
                <span className="text-red-600">{failCount} FAIL</span>
                {skippedCount > 0 && <span className="text-gray-500">{skippedCount} SKIPPED</span>}
                <span className="text-[hsl(var(--muted-foreground))]">/ {items.length}개</span>
              </div>
            </div>

            {/* 항목 목록 */}
            <table className="w-full text-sm">
              <tbody className="divide-y divide-[hsl(var(--border))]">
                {items.map((r) => (
                  <tr key={r.id} className="bg-[hsl(var(--background))] hover:bg-[hsl(var(--card))] transition-colors">
                    <td className="w-20 px-4 py-2.5 font-mono font-semibold">
                      <Link
                        to={`/results/${r.check_id}`}
                        className="text-[hsl(var(--primary))] hover:underline"
                      >
                        {r.check_id}
                      </Link>
                    </td>
                    <td className="px-4 py-2.5">{r.check_target}</td>
                    <td className="px-4 py-2.5">
                      <SeverityBadge severity={r.severity} />
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge status={r.detect_status} />
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge status={r.remediate_status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
      })}

      {!allResults?.length && (
        <div className="py-12 text-center text-[hsl(var(--muted-foreground))]">
          점검 결과가 없습니다. Overview에서 "결과 가져오기"를 클릭하세요.
        </div>
      )}
    </div>
  );
}
