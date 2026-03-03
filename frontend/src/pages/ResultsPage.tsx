import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/StatusBadge";
import { SeverityBadge } from "@/components/SeverityBadge";
import { categoryOf } from "@/lib/utils";
import { Search } from "lucide-react";

const SEVERITY_OPTIONS = ["", "high", "medium", "low"];
const STATUS_OPTIONS = ["", "PASS", "FAIL"];
const CATEGORY_OPTIONS = [
  "",
  "계정 관리",
  "파일 및 디렉토리 관리",
  "서비스 관리",
  "패치 관리",
  "로그 관리",
];

export function ResultsPage() {
  const [severity, setSeverity] = useState("");
  const [detectStatus, setDetectStatus] = useState("");
  const [category, setCategory] = useState("");
  const [search, setSearch] = useState("");

  const { data, isLoading } = useQuery({
    queryKey: ["results", severity, detectStatus, category],
    queryFn: () =>
      api.getResults({
        severity: severity || undefined,
        detect_status: detectStatus || undefined,
        category: category || undefined,
      }),
  });

  const filtered = data?.filter(
    (r) =>
      !search ||
      r.check_id.toLowerCase().includes(search.toLowerCase()) ||
      r.check_target.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">항목 목록</h1>

      {/* 필터 바 */}
      <div className="flex flex-wrap gap-3">
        {/* 검색 */}
        <div className="relative">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]" />
          <input
            type="text"
            placeholder="ID 또는 항목명 검색"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--card))] py-1.5 pl-8 pr-3 text-sm text-[hsl(var(--foreground))] placeholder:text-[hsl(var(--muted-foreground))] focus:outline-none focus:ring-1 focus:ring-[hsl(var(--primary))]"
          />
        </div>

        <Select
          value={severity}
          onChange={setSeverity}
          options={SEVERITY_OPTIONS}
          placeholder="심각도"
        />
        <Select
          value={detectStatus}
          onChange={setDetectStatus}
          options={STATUS_OPTIONS}
          placeholder="상태"
        />
        <Select
          value={category}
          onChange={setCategory}
          options={CATEGORY_OPTIONS}
          placeholder="카테고리"
        />
      </div>

      {/* 테이블 */}
      <div className="overflow-x-auto rounded-lg border border-[hsl(var(--border))]">
        <table className="w-full text-sm">
          <thead className="bg-[hsl(var(--card))] text-[hsl(var(--muted-foreground))]">
            <tr>
              <th className="px-4 py-3 text-left">ID</th>
              <th className="px-4 py-3 text-left">점검 항목</th>
              <th className="px-4 py-3 text-left">카테고리</th>
              <th className="px-4 py-3 text-left">심각도</th>
              <th className="px-4 py-3 text-left">탐지</th>
              <th className="px-4 py-3 text-left">조치</th>
              <th className="px-4 py-3 text-left">점검일</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[hsl(var(--border))]">
            {isLoading ? (
              <tr>
                <td colSpan={7} className="py-12 text-center text-[hsl(var(--muted-foreground))]">
                  로딩 중...
                </td>
              </tr>
            ) : !filtered?.length ? (
              <tr>
                <td colSpan={7} className="py-12 text-center text-[hsl(var(--muted-foreground))]">
                  결과 없음
                </td>
              </tr>
            ) : (
              filtered.map((r) => (
                <tr
                  key={r.id}
                  className="bg-[hsl(var(--background))] transition-colors hover:bg-[hsl(var(--card))]"
                >
                  <td className="px-4 py-3 font-mono font-semibold">
                    <Link
                      to={`/results/${r.check_id}`}
                      className="text-[hsl(var(--primary))] hover:underline"
                    >
                      {r.check_id}
                    </Link>
                  </td>
                  <td className="max-w-xs px-4 py-3 truncate">{r.check_target}</td>
                  <td className="px-4 py-3 text-[hsl(var(--muted-foreground))]">
                    {categoryOf(r.check_id)}
                  </td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge status={r.detect_status} />
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge status={r.remediate_status} />
                  </td>
                  <td className="px-4 py-3 text-[hsl(var(--muted-foreground))]">
                    {new Date(r.date).toLocaleDateString("ko-KR")}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {filtered && (
        <p className="text-xs text-[hsl(var(--muted-foreground))]">
          총 {filtered.length}개 항목
        </p>
      )}
    </div>
  );
}

function Select({
  value,
  onChange,
  options,
  placeholder,
}: {
  value: string;
  onChange: (v: string) => void;
  options: string[];
  placeholder: string;
}) {
  return (
    <select
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--card))] px-3 py-1.5 text-sm text-[hsl(var(--foreground))] focus:outline-none focus:ring-1 focus:ring-[hsl(var(--primary))]"
    >
      <option value="">{placeholder} 전체</option>
      {options.filter(Boolean).map((o) => (
        <option key={o} value={o}>
          {o}
        </option>
      ))}
    </select>
  );
}
