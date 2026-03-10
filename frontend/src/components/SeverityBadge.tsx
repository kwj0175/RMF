import { cn } from "@/lib/utils";

interface Props {
  severity: string;
  className?: string;
}

export function SeverityBadge({ severity, className }: Props) {
  const s = severity.toLowerCase();
  return (
    <span
      className={cn(
        "inline-flex items-center rounded px-2 py-0.5 text-xs font-semibold uppercase",
        s === "high" && "bg-red-100 text-red-700 ring-1 ring-red-300",
        s === "medium" && "bg-amber-100 text-amber-700 ring-1 ring-amber-300",
        s === "low" && "bg-blue-100 text-blue-700 ring-1 ring-blue-300",
        className
      )}
    >
      {severity}
    </span>
  );
}
