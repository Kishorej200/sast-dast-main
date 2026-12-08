import { createFileRoute, Link } from "@tanstack/react-router";
import { useState } from "react";
import { Eye, FileDown, Search, Sheet as SheetIcon, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { PageHeader, SEV_VAR } from "@/components/app/SeverityBadge";
import { deleteScan, getState, useStore } from "@/lib/store";
import { exportCsv, exportPdf } from "@/lib/reports";
import { SEVERITIES } from "@/lib/types";

export const Route = createFileRoute("/history")({
  head: () => ({ meta: [
    { title: "Scan History – SECURESCAN" }, { name: "description", content: "Every SAST and DAST scan with duration, target and severity tally." },
    { property: "og:title", content: "Scan History – SECURESCAN" }, { property: "og:description", content: "Every SAST and DAST scan with duration, target and severity tally." },
    { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" } ] }),
  component: HistoryPage,
});

function HistoryPage() {
  const scans = useStore((s) => s.scans);
  const [q, setQ] = useState(""); const [type, setType] = useState("All"); const [status, setStatus] = useState("All");
  const list = scans.filter((s) => (type === "All" || s.type === type) && (status === "All" || s.status === status) && s.target.toLowerCase().includes(q.toLowerCase()));
  const findingsOf = (id: string) => getState().findings.filter((f) => f.scanId === id);
  return (
    <div className="space-y-4">
      <PageHeader title="Scan History" subtitle={`${scans.length} scans recorded`} />
      <div className="glass flex flex-wrap gap-3 p-3">
        <div className="relative min-w-56 flex-1"><Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" /><Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search target…" className="pl-9" /></div>
        <Select value={type} onValueChange={setType}><SelectTrigger className="w-36"><SelectValue /></SelectTrigger><SelectContent>{["All", "SAST", "DAST"].map((o) => <SelectItem key={o} value={o}>{o === "All" ? "All types" : o}</SelectItem>)}</SelectContent></Select>
        <Select value={status} onValueChange={setStatus}><SelectTrigger className="w-36"><SelectValue /></SelectTrigger><SelectContent>{["All", "Completed", "Failed"].map((o) => <SelectItem key={o} value={o}>{o === "All" ? "All statuses" : o}</SelectItem>)}</SelectContent></Select>
      </div>
      <div className="glass overflow-x-auto"><table className="w-full text-sm">
        <thead className="text-left text-xs uppercase text-muted-foreground"><tr className="border-b"><th className="p-3">Type</th><th>Target</th><th>Started</th><th>Duration</th><th>Status</th><th>Severity tally</th><th className="text-right pr-3">Actions</th></tr></thead>
        <tbody>{list.map((s) => (
          <tr key={s.id} className="border-b last:border-0">
            <td className="p-3"><span className="rounded border px-2 py-0.5 text-xs font-semibold text-primary">{s.type}</span></td><td className="max-w-xs truncate font-mono text-xs">{s.target}</td>
            <td className="text-xs text-muted-foreground">{new Date(s.startedAt).toLocaleString()}</td><td className="text-xs">{(s.durationMs / 1000).toFixed(1)}s</td>
            <td className="text-xs text-success">{s.status}</td>
            <td><div className="flex gap-1">{SEVERITIES.map((v) => <span key={v} title={v} className="min-w-6 rounded px-1.5 text-center text-xs font-bold" style={{ color: SEV_VAR[v], background: `color-mix(in oklab, ${SEV_VAR[v]} 14%, transparent)` }}>{s.counts[v]}</span>)}</div></td>
            <td className="pr-3"><div className="flex justify-end gap-1">
              <Button asChild size="sm" variant="ghost"><Link to="/vulnerabilities" search={{ scan: s.id }}><Eye />View Full Scan</Link></Button>
              <Button size="icon" variant="ghost" title="Export PDF" onClick={() => exportPdf(findingsOf(s.id), [s], `Scan Report — ${s.target}`)}><FileDown /></Button>
              <Button size="icon" variant="ghost" title="Export CSV" onClick={() => exportCsv(findingsOf(s.id), `securescan-${s.id}.csv`)}><SheetIcon /></Button>
              <Button size="icon" variant="ghost" title="Delete" onClick={() => deleteScan(s.id)}><Trash2 /></Button></div></td>
          </tr>))}
          {!list.length && <tr><td colSpan={7} className="p-10 text-center text-muted-foreground">No scans found.</td></tr>}</tbody>
      </table></div>
    </div>
  );
}
