import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { toast } from "sonner";
import { FileDown, Sheet as SheetIcon, FileText } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { PageHeader, SEV_VAR } from "@/components/app/SeverityBadge";
import { countBySeverity, useStore } from "@/lib/store";
import { exportCsv, exportPdf } from "@/lib/reports";
import { SEVERITIES } from "@/lib/types";

export const Route = createFileRoute("/reports")({
  head: () => ({ meta: [
    { title: "Reports – SECURESCAN" }, { name: "description", content: "Export PDF vulnerability assessment reports and CSV data for Jira or ServiceNow." },
    { property: "og:title", content: "Reports – SECURESCAN" }, { property: "og:description", content: "Export PDF vulnerability assessment reports and CSV data for Jira or ServiceNow." },
    { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" } ] }),
  component: ReportsPage,
});

function ReportsPage() {
  const scans = useStore((s) => s.scans); const all = useStore((s) => s.findings);
  const [scope, setScope] = useState("all"); const [busy, setBusy] = useState(false);
  const findings = all.filter((f) => scope === "all" || (scope === "open" ? f.status === "Open" || f.status === "In Progress" : f.scanType === scope));
  const usedScans = scans.filter((s) => findings.some((f) => f.scanId === s.id) || scope === "all");
  const c = countBySeverity(findings);
  async function pdf() { setBusy(true); try { await exportPdf(findings, usedScans); toast.success("PDF report generated"); } catch { toast.error("PDF generation failed"); } finally { setBusy(false); } }
  return (
    <div className="space-y-6">
      <PageHeader title="Report Generation" subtitle="Official vulnerability assessment exports" />
      <div className="glass flex flex-wrap items-center gap-3 p-4"><span className="text-sm text-muted-foreground">Scope</span>
        <Select value={scope} onValueChange={setScope}><SelectTrigger className="w-56"><SelectValue /></SelectTrigger><SelectContent>
          <SelectItem value="all">All findings</SelectItem><SelectItem value="open">Open & in-progress only</SelectItem><SelectItem value="SAST">SAST only</SelectItem><SelectItem value="DAST">DAST only</SelectItem></SelectContent></Select>
        <div className="ml-auto flex gap-2">{SEVERITIES.map((s) => <span key={s} className="rounded px-2 py-0.5 text-xs font-bold" style={{ color: SEV_VAR[s], background: `color-mix(in oklab, ${SEV_VAR[s]} 14%, transparent)` }}>{s} {c[s]}</span>)}</div></div>
      <div className="grid gap-6 md:grid-cols-2">
        <div className="glass p-6"><FileText className="mb-3 h-10 w-10 text-primary" /><h3 className="text-lg font-semibold">PDF Assessment Report</h3>
          <p className="mt-1 text-sm text-muted-foreground">Branded report with executive summary, risk posture matrix, severity chart, detailed findings with CWEs and remediation matrix.</p>
          <Button disabled={!findings.length || busy} onClick={pdf} className="mt-5 bg-gradient-primary glow text-primary-foreground"><FileDown />{busy ? "Generating…" : "Export PDF"}</Button></div>
        <div className="glass p-6"><SheetIcon className="mb-3 h-10 w-10 text-primary-glow" /><h3 className="text-lg font-semibold">CSV Data Export</h3>
          <p className="mt-1 text-sm text-muted-foreground">Structured rows ready for Excel, Jira or ServiceNow import — severity, status, CWE, OWASP, location and remediation.</p>
          <Button disabled={!findings.length} variant="outline" onClick={() => exportCsv(findings)} className="mt-5"><SheetIcon />Export CSV</Button></div>
      </div>
      {!findings.length && <p className="text-center text-sm text-muted-foreground">Run a scan first to generate reports.</p>}
    </div>
  );
}
