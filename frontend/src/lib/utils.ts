import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function severityColor(severity: string) {
  switch (severity.toLowerCase()) {
    case "high":
      return "text-red-400";
    case "medium":
      return "text-yellow-400";
    case "low":
      return "text-blue-400";
    default:
      return "text-gray-400";
  }
}

export function statusColor(status: string) {
  switch (status.toUpperCase()) {
    case "PASS":
      return "text-green-400";
    case "FAIL":
      return "text-red-400";
    case "SKIPPED":
      return "text-gray-400";
    default:
      return "text-gray-400";
  }
}

export function categoryOf(checkId: string): string {
  const num = parseInt(checkId.split("-")[1], 10);
  if (num >= 1 && num <= 9) return "계정 관리";
  if (num >= 10 && num <= 22) return "파일 및 디렉토리 관리";
  if (num >= 23 && num <= 58) return "서비스 관리";
  if (num === 59) return "패치 관리";
  return "로그 관리";
}
