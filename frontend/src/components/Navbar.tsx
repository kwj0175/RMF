import { Link, useLocation } from "react-router-dom";
import { cn } from "@/lib/utils";
import { ShieldCheck } from "lucide-react";

const NAV_ITEMS = [
  { to: "/", label: "Overview" },
  { to: "/results", label: "항목 목록" },
  { to: "/categories", label: "카테고리별 현황" },
  { to: "/analytics", label: "Grafana 분석" },
];

export function Navbar() {
  const { pathname } = useLocation();

  return (
    <nav className="border-b border-[hsl(var(--border))] bg-[hsl(var(--card))]">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex h-14 items-center justify-between">
          <div className="flex items-center gap-6">
            <Link to="/" className="flex items-center gap-2 font-bold text-[hsl(var(--primary))]">
              <ShieldCheck size={20} />
              RMF Dashboard
            </Link>
            <div className="flex gap-1">
              {NAV_ITEMS.map((item) => (
                <Link
                  key={item.to}
                  to={item.to}
                  className={cn(
                    "rounded px-3 py-1.5 text-sm transition-colors",
                    pathname === item.to
                      ? "bg-[hsl(var(--accent))] text-[hsl(var(--foreground))]"
                      : "text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))]"
                  )}
                >
                  {item.label}
                </Link>
              ))}
            </div>
          </div>
        </div>
      </div>
    </nav>
  );
}
