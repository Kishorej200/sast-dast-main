import { Check, Loader2 } from "lucide-react";
import { cn } from "@/lib/utils";

export function ScanPhases({ phases, current }: { phases: string[]; current: number }) {
  return (
    <div className="space-y-3">
      <div className="h-1.5 overflow-hidden rounded-full bg-muted"><div className="h-full bg-gradient-primary transition-all duration-500" style={{ width: `${Math.min(100, (current / phases.length) * 100)}%` }} /></div>
      <ol className="grid gap-2 sm:grid-cols-5">
        {phases.map((p, i) => (
          <li key={p} className={cn("flex items-center gap-2 rounded-md border px-2 py-1.5 text-xs", i < current ? "border-success/40 text-success" : i === current ? "glow border-primary/50 text-primary" : "text-muted-foreground")}>
            {i < current ? <Check className="h-3.5 w-3.5" /> : i === current ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <span className="h-3.5 w-3.5 rounded-full border" />}
            {p}
          </li>
        ))}
      </ol>
    </div>
  );
}
