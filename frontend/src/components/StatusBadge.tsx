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
        s === "PASS" && "bg-green-900/60 text-green-400",
        s === "FAIL" && "bg-red-900/60 text-red-400",
        s === "SKIPPED" && "bg-gray-800 text-gray-400",
        s === "N/A" && "bg-gray-800 text-gray-400",
        className
      )}
    >
      {status}
    </span>
  );
}
