import { cn } from "@/lib/utils";
import type { Severity } from "@/lib/types";

const styles: Record<Severity, string> = {
  Critical: "bg-sev-critical/15 text-sev-critical border-sev-critical/40",
  High: "bg-sev-high/15 text-sev-high border-sev-high/40",
  Medium: "bg-sev-medium/15 text-sev-medium border-sev-medium/40",
  Low: "bg-sev-low/15 text-sev-low border-sev-low/40",
  Info: "bg-sev-info/15 text-sev-info border-sev-info/40",
};
export const SEV_VAR: Record<Severity, string> = { Critical: "var(--sev-critical)", High: "var(--sev-high)", Medium: "var(--sev-medium)", Low: "var(--sev-low)", Info: "var(--sev-info)" };

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-semibold", styles[severity], className)}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {severity}
    </span>
  );
}
export function PageHeader({ title, subtitle, children }: { title: string; subtitle?: string; children?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-2xl font-bold tracking-tight md:text-3xl">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted-foreground">{subtitle}</p>}
      </div>
      <div className="flex flex-wrap gap-2">{children}</div>
    </div>
  );
}
