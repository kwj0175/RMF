import { cn } from "@/lib/utils";

interface Props {
  status: string;
  className?: string;
}

export function StatusBadge({ status, className }: Props) {
  const s = status.toUpperCase();
  return (
    <span
      className={cn(
        "inline-flex items-center rounded px-2 py-0.5 text-xs font-semibold",
        s === "PASS" && "bg-green-100 text-green-700 ring-1 ring-green-300",
        s === "FAIL" && "bg-red-100 text-red-700 ring-1 ring-red-300",
        s === "SKIPPED" && "bg-gray-100 text-gray-600 ring-1 ring-gray-300",
        s === "N/A" && "bg-gray-100 text-gray-600 ring-1 ring-gray-300",
        className
      )}
    >
      {status}
    </span>
  );
}
