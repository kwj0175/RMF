import { useQuery } from "@tanstack/react-query";
import { useParams, Link } from "react-router-dom";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/StatusBadge";
import { SeverityBadge } from "@/components/SeverityBadge";
import { categoryOf } from "@/lib/utils";
import { ChevronLeft, ChevronRight } from "lucide-react";

export function ResultDetailPage() {
  const { checkId } = useParams<{ checkId: string }>();
  const { data, isLoading, error } = useQuery({
    queryKey: ["result", checkId],
    queryFn: () => api.getResult(checkId!),
    enabled: !!checkId,
  });
  const { data: list } = useQuery({
    queryKey: ["results"],
    queryFn: () => api.getResults(),
  });

  const sortedIds = list
    ?.map((r) => r.check_id)
    .sort((a, b) => {
      const n = (id: string) => parseInt(id.replace("U-", ""), 10);
      return n(a) - n(b);
    }) ?? [];
  const currentIndex = sortedIds.indexOf(checkId ?? "");
  const prevId = currentIndex > 0 ? sortedIds[currentIndex - 1] : null;
  const nextId = currentIndex < sortedIds.length - 1 ? sortedIds[currentIndex + 1] : null;

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center text-[hsl(var(--muted-foreground))]">
        로딩 중...
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="flex h-64 flex-col items-center justify-center gap-4 text-[hsl(var(--muted-foreground))]">
        <p>항목을 찾을 수 없습니다.</p>
        <Link to="/results" className="text-[hsl(var(--primary))] hover:underline">
          목록으로 돌아가기
        </Link>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* 네비게이션 */}
      <div className="flex items-center justify-between">
        <Link
          to="/results"
          className="inline-flex items-center gap-1 text-sm text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))]"
        >
          <ChevronLeft size={14} />
          목록으로
        </Link>
        <div className="flex gap-2">
          {prevId ? (
            <Link
              to={`/results/${prevId}`}
              className="inline-flex items-center gap-1 rounded border border-[hsl(var(--border))] px-3 py-1.5 text-sm hover:bg-[hsl(var(--card))]"
            >
              <ChevronLeft size={14} />
              {prevId}
            </Link>
          ) : (
            <span className="inline-flex items-center gap-1 rounded border border-[hsl(var(--border))] px-3 py-1.5 text-sm opacity-30 cursor-not-allowed">
              <ChevronLeft size={14} />
              이전
            </span>
          )}
          {nextId ? (
            <Link
              to={`/results/${nextId}`}
              className="inline-flex items-center gap-1 rounded border border-[hsl(var(--border))] px-3 py-1.5 text-sm hover:bg-[hsl(var(--card))]"
            >
              {nextId}
              <ChevronRight size={14} />
            </Link>
          ) : (
            <span className="inline-flex items-center gap-1 rounded border border-[hsl(var(--border))] px-3 py-1.5 text-sm opacity-30 cursor-not-allowed">
              다음
              <ChevronRight size={14} />
            </span>
          )}
        </div>
      </div>

      {/* 헤더 */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="font-mono text-3xl font-bold text-[hsl(var(--primary))]">
              {data.check_id}
            </h1>
            <SeverityBadge severity={data.severity} />
          </div>
          <p className="mt-1 text-lg">{data.check_target}</p>
          <p className="text-sm text-[hsl(var(--muted-foreground))]">
            {categoryOf(data.check_id)} · {new Date(data.date).toLocaleString("ko-KR")}
          </p>
        </div>
        <div className="flex gap-3">
          <div className="text-center">
            <div className="text-xs text-[hsl(var(--muted-foreground))]">탐지</div>
            <StatusBadge status={data.detect_status} />
          </div>
          <div className="text-center">
            <div className="text-xs text-[hsl(var(--muted-foreground))]">조치</div>
            <StatusBadge status={data.remediate_status} />
          </div>
        </div>
      </div>

      {/* 탐지 vs 조치 비교 */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <PhaseCard
          title="탐지 결과"
          status={data.detect_status}
          detail={data.detect_detail}
        />
        <PhaseCard
          title="조치 결과"
          status={data.remediate_status}
          detail={data.remediate_detail}
        />
      </div>

      {/* 세부 정보 */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* 메타 */}
        <InfoCard title="취약점 정보">
          <InfoRow label="NIST 통제" value={data.control_family.join(", ")} />
          {data.ttp && data.ttp.length > 0 && (
            <InfoRow label="MITRE ATT&CK" value={data.ttp.join(", ")} />
          )}
          {data.threat && data.threat.length > 0 && (
            <InfoRow label="위협" value={data.threat.join(", ")} />
          )}
          {data.service && data.service.length > 0 && (
            <InfoRow label="서비스" value={data.service.join(", ")} />
          )}
          {data.port && data.port.length > 0 && (
            <InfoRow label="포트" value={data.port.join(", ")} />
          )}
          {data.files_checked && data.files_checked.length > 0 && (
            <InfoRow label="점검 파일" value={data.files_checked.join("\n")} mono />
          )}
          {data.content_hash && (
            <InfoRow label="SHA-256" value={data.content_hash} mono truncate />
          )}
        </InfoCard>

        {/* 점검 기준 */}
        {data.discussion && (
          <InfoCard title="판단 기준">
            <pre className="whitespace-pre-wrap text-sm text-[hsl(var(--foreground))]">
              {data.discussion}
            </pre>
          </InfoCard>
        )}
      </div>

      {/* 점검 방법 & 조치 방법 */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {data.check_content && (
          <InfoCard title="점검 방법">
            <pre className="overflow-x-auto rounded bg-[hsl(var(--muted))] p-3 font-mono text-xs text-[hsl(var(--foreground))]">
              {data.check_content}
            </pre>
          </InfoCard>
        )}
        {data.fix_text && (
          <InfoCard title="조치 방법">
            <pre className="whitespace-pre-wrap text-sm text-[hsl(var(--foreground))]">
              {data.fix_text}
            </pre>
          </InfoCard>
        )}
      </div>
    </div>
  );
}

function PhaseCard({
  title,
  status,
  detail,
}: {
  title: string;
  status: string;
  detail: Record<string, unknown> | null;
}) {
  return (
    <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-4">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="font-semibold">{title}</h3>
        <StatusBadge status={status} />
      </div>
      {detail && Object.keys(detail).length > 0 ? (
        <table className="w-full table-fixed text-sm">
          <tbody className="divide-y divide-[hsl(var(--border))]">
            {Object.entries(detail).map(([k, v]) => (
              <tr key={k}>
                <td className="w-1/3 break-all py-1.5 pr-4 font-mono text-xs text-[hsl(var(--muted-foreground))]">
                  {k}
                </td>
                <td className="w-2/3 py-1.5 font-mono text-xs">
                  {Array.isArray(v) ? (
                    v.length === 0 ? (
                      <span className="text-[hsl(var(--muted-foreground))]">NONE</span>
                    ) : (
                      <ul className="space-y-0.5">
                        {(v as unknown[]).map((item, i) => (
                          <li key={i} className="break-all">{String(item)}</li>
                        ))}
                      </ul>
                    )
                  ) : (
                    <span className="break-all">{String(v)}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="text-sm text-[hsl(var(--muted-foreground))]">추가 정보 없음</p>
      )}
    </div>
  );
}

function InfoCard({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-4">
      <h3 className="mb-3 font-semibold text-[hsl(var(--muted-foreground))]">{title}</h3>
      {children}
    </div>
  );
}

function InfoRow({
  label,
  value,
  mono,
  truncate,
}: {
  label: string;
  value: string;
  mono?: boolean;
  truncate?: boolean;
}) {
  return (
    <div className="flex gap-3 py-1.5 text-sm border-b border-[hsl(var(--border))] last:border-0">
      <span className="w-28 shrink-0 text-[hsl(var(--muted-foreground))]">{label}</span>
      <span
        className={`${mono ? "font-mono text-xs" : ""} ${truncate ? "truncate" : "break-all"}`}
      >
        {value}
      </span>
    </div>
  );
}
