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

const CATEGORY_MAP: Record<string, number[]> = {
  "계정 관리":            [1, 2, 3, 4, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54],
  "파일 및 디렉토리 관리": [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 55, 56, 57, 58, 59],
  "서비스 관리":          [19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33,
                           34, 35, 36, 37, 38, 39, 40, 41, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71],
  "패치 관리":            [42],
  "로그 관리":            [43, 72],
};

const _numToCategory = new Map<number, string>(
  Object.entries(CATEGORY_MAP).flatMap(([cat, nums]) => nums.map((n) => [n, cat]))
);

export function categoryOf(checkId: string): string {
  const num = parseInt(checkId.split("-")[1], 10);
  return _numToCategory.get(num) ?? "기타";
}
