import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { toast } from "sonner";
import { Search, CheckCheck, X, Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { PageHeader, SeverityBadge } from "@/components/app/SeverityBadge";
import { FindingDetail } from "@/components/app/FindingDetail";
import { setStatus, useStore } from "@/lib/store";
import { exportCsv } from "@/lib/reports";
import { SEVERITIES, STATUSES, type FindingStatus } from "@/lib/types";

export const Route = createFileRoute("/vulnerabilities")({
  validateSearch: (s: Record<string, unknown>): { scan?: string } => (typeof s["scan"] === "string" ? { scan: s["scan"] } : {}),
  head: () => ({ meta: [
    { title: "Vulnerability Management – SECURESCAN" }, { name: "description", content: "Triage, filter and remediate all SAST and DAST findings." },
    { property: "og:title", content: "Vulnerability Management – SECURESCAN" }, { property: "og:description", content: "Triage, filter and remediate all SAST and DAST findings." },
    { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" } ] }),
  component: VulnPage,
});

const statusColor: Record<FindingStatus, string> = { Open: "text-sev-high", "In Progress": "text-primary", Remediated: "text-success", "False Positive": "text-muted-foreground" };

function VulnPage() {
  const { scan } = Route.useSearch();
  const nav = useNavigate();
  const all = useStore((s) => s.findings);
  const scanTarget = useStore((s) => s.scans.find((x) => x.id === scan)?.target);
  const [sev, setSev] = useState("All"); const [type, setType] = useState("All"); const [status, setSt] = useState("All"); const [q, setQ] = useState("");
  const [sel, setSel] = useState<string[]>([]); const [open, setOpen] = useState<string | null>(null);
  const list = useMemo(() => all.filter((f) => (!scan || f.scanId === scan) && (sev === "All" || f.severity === sev) && (type === "All" || f.scanType === type) && (status === "All" || f.status === status)
    && (!q || `${f.title} ${f.cwe} ${f.location}`.toLowerCase().includes(q.toLowerCase())))
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)), [all, scan, sev, type, status, q]);
  const allSel = list.length > 0 && list.every((f) => sel.includes(f.id));
  const bulk = (s: FindingStatus) => { setStatus(sel, s); toast.success(`${sel.length} finding(s) → ${s}`); setSel([]); };

  return (
    <div className="space-y-4">
      <PageHeader title="Vulnerability Management" subtitle={`${list.length} of ${all.length} findings`}>
        <Button variant="outline" onClick={() => exportCsv(list)} disabled={!list.length}><Download />Export CSV</Button>
      </PageHeader>
      {scan && <div className="flex items-center gap-2 text-sm"><span className="rounded-full border border-primary/40 bg-primary/10 px-3 py-1 text-primary">Scan: <span className="font-mono">{scanTarget ?? scan}</span></span>
        <Button size="sm" variant="ghost" onClick={() => nav({ to: "/vulnerabilities", search: {} })}><X />Clear</Button></div>}
      <div className="glass flex flex-wrap items-center gap-3 p-3">
        <div className="relative min-w-56 flex-1"><Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" /><Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search title, CWE or location…" className="pl-9" /></div>
        <Filter value={sev} onChange={setSev} options={["All", ...SEVERITIES]} label="Severity" />
        <Filter value={type} onChange={setType} options={["All", "SAST", "DAST"]} label="Scanner" />
        <Filter value={status} onChange={setSt} options={["All", ...STATUSES]} label="Status" />
      </div>
      {sel.length > 0 && <div className="glass glow flex flex-wrap items-center gap-2 p-3 text-sm"><span className="mr-2 font-medium">{sel.length} selected</span>
        <Button size="sm" onClick={() => bulk("Remediated")} className="bg-gradient-primary text-primary-foreground"><CheckCheck />Mark Remediated</Button>
        {STATUSES.filter((s) => s !== "Remediated").map((s) => <Button key={s} size="sm" variant="outline" onClick={() => bulk(s)}>{s}</Button>)}
        <Button size="sm" variant="ghost" onClick={() => setSel([])}>Cancel</Button></div>}
      <div className="glass overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-muted-foreground"><tr className="border-b"><th className="w-10 p-3"><Checkbox checked={allSel} onCheckedChange={(c) => setSel(c ? list.map((f) => f.id) : [])} aria-label="Select all" /></th><th>Severity</th><th>Title</th><th>CWE</th><th>Type</th><th>Location</th><th>Status</th></tr></thead>
          <tbody>
            {list.map((f) => (
              <tr key={f.id} onClick={() => setOpen(f.id)} className="cursor-pointer border-b last:border-0 hover:bg-accent/30">
                <td className="p-3" onClick={(e) => e.stopPropagation()}><Checkbox checked={sel.includes(f.id)} onCheckedChange={(c) => setSel((p) => (c ? [...p, f.id] : p.filter((x) => x !== f.id)))} aria-label="Select" /></td>
                <td><SeverityBadge severity={f.severity} /></td><td className="max-w-xs py-3 pr-3 font-medium">{f.title}</td><td className="font-mono text-xs">{f.cwe}</td>
                <td><span className="rounded border px-1.5 text-xs">{f.scanType}</span></td><td className="max-w-[16rem] truncate pr-3 font-mono text-xs text-muted-foreground">{f.location}{f.line ? `:${f.line}` : ""}</td>
                <td className={`text-xs font-semibold ${statusColor[f.status]}`}>{f.status}</td></tr>))}
            {!list.length && <tr><td colSpan={7} className="p-10 text-center text-muted-foreground">No findings match your filters.</td></tr>}
          </tbody>
        </table>
      </div>
      <FindingDetail id={open} onClose={() => setOpen(null)} />
    </div>
  );
}
function Filter({ value, onChange, options, label }: { value: string; onChange: (v: string) => void; options: string[]; label: string }) {
  return <Select value={value} onValueChange={onChange}><SelectTrigger className="w-40" aria-label={label}><SelectValue /></SelectTrigger><SelectContent>{options.map((o) => <SelectItem key={o} value={o}>{o === "All" ? `All ${label}` : o}</SelectItem>)}</SelectContent></Select>;
}
