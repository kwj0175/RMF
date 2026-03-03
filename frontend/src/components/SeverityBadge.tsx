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
        s === "high" && "bg-red-900/60 text-red-400",
        s === "medium" && "bg-yellow-900/60 text-yellow-400",
        s === "low" && "bg-blue-900/60 text-blue-400",
        className
      )}
    >
      {severity}
    </span>
  );
}
