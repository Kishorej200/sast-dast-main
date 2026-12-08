import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription } from "@/components/ui/sheet";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ExternalLink } from "lucide-react";
import { SeverityBadge } from "./SeverityBadge";
import { CodeBlock } from "./CodeBlock";
import { setStatus, useStore } from "@/lib/store";
import { STATUSES, type FindingStatus } from "@/lib/types";

export function FindingDetail({ id, onClose }: { id: string | null; onClose: () => void }) {
  const f = useStore((s) => s.findings.find((x) => x.id === id));
  return (
    <Sheet open={!!id} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-2xl">
        {f && (
          <>
            <SheetHeader>
              <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="rounded border px-2 py-0.5 text-xs">{f.scanType}</span>
                <a className="inline-flex items-center gap-1 text-xs text-primary hover:underline" target="_blank" rel="noreferrer" href={`https://cwe.mitre.org/data/definitions/${f.cwe.replace("CWE-", "")}.html`}>{f.cwe}<ExternalLink className="h-3 w-3" /></a>
                <span className="text-xs text-muted-foreground">{f.owasp}</span></div>
              <SheetTitle className="text-xl">{f.title}</SheetTitle>
              <SheetDescription className="break-all font-mono text-xs">{f.method ? `${f.method} ` : ""}{f.location}{f.line ? `:${f.line}` : ""}</SheetDescription>
            </SheetHeader>
            <div className="space-y-5 px-4 pb-8 text-sm">
              <div className="flex items-center gap-3"><span className="text-muted-foreground">Status</span>
                <Select value={f.status} onValueChange={(v) => setStatus([f.id], v as FindingStatus)}>
                  <SelectTrigger className="w-48"><SelectValue /></SelectTrigger>
                  <SelectContent>{STATUSES.map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}</SelectContent>
                </Select></div>
              <Section title={f.scanType === "SAST" ? "Vulnerable code" : "HTTP evidence"}>
                {f.scanType === "SAST" && f.line ? <CodeBlock code={f.snippet} startLine={Math.max(1, f.line - 2)} highlight={f.line} /> : <pre className="whitespace-pre-wrap break-all rounded-lg border bg-background/70 p-3 font-mono text-xs">{f.snippet}</pre>}
              </Section>
              <Section title="Description & root cause"><p>{f.description}</p></Section>
              <Section title="Exploitation scenario"><p>{f.attackVector}</p></Section>
              <Section title="Business impact"><p>{f.impact}</p></Section>
              <Section title="Remediation"><p className="mb-2">{f.remediation}</p><pre className="whitespace-pre-wrap rounded-lg border border-success/30 bg-success/5 p-3 font-mono text-xs">{f.fixExample}</pre></Section>
              <Section title="Detection rule"><code className="font-mono text-xs text-primary">{f.ruleId}</code></Section>
              <Section title="Audit log"><ul className="space-y-1 text-xs">{[...f.audit].reverse().map((a, i) => <li key={i} className="flex gap-3"><span className="text-muted-foreground">{new Date(a.at).toLocaleString()}</span><span>{a.text}</span></li>)}</ul></Section>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}
function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return <div><h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">{title}</h4>{children}</div>;
}
