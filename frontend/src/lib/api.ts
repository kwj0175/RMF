const BASE = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

export interface ScanResultSummary {
  id: number;
  check_id: string;
  check_target: string;
  severity: "high" | "medium" | "low";
  detect_status: "PASS" | "FAIL";
  remediate_status: "PASS" | "FAIL" | "SKIPPED";
  date: string;
}

export interface ScanResultDetail {
  id: number;
  check_id: string;
  date: string;
  control_family: string[];
  check_target: string;
  discussion: string | null;
  check_content: string | null;
  fix_text: string | null;
  severity: "high" | "medium" | "low";
  port: number[] | null;
  service: string[] | null;
  protocol: string[] | null;
  threat: string[] | null;
  ttp: string[] | null;
  files_checked: string[] | null;
  detect_status: "PASS" | "FAIL";
  detect_detail: Record<string, unknown> | null;
  remediate_status: "PASS" | "FAIL" | "SKIPPED";
  remediate_detail: Record<string, unknown> | null;
  content_hash: string | null;
  created_at: string;
}

export interface StatsOut {
  total: number;
  pass_count: number;
  fail_count: number;
  skipped_count: number;
  high: number;
  medium: number;
  low: number;
  by_category: Record<string, { total: number; pass: number; fail: number; skipped: number }>;
}

async function fetchJson<T>(url: string): Promise<T> {
  const res = await fetch(BASE + url);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

export const api = {
  getStats: () => fetchJson<StatsOut>("/api/stats"),
  getResults: (params?: {
    severity?: string;
    detect_status?: string;
    category?: string;
  }) => {
    const qs = new URLSearchParams(
      Object.entries(params ?? {}).filter(([, v]) => v) as [string, string][]
    ).toString();
    return fetchJson<ScanResultSummary[]>(`/api/results${qs ? `?${qs}` : ""}`);
  },
  getResult: (checkId: string) =>
    fetchJson<ScanResultDetail>(`/api/results/${checkId}`),
  ingestAll: () =>
    fetch("/api/ingest/all", { method: "POST" }).then((r) => r.json()),
};
