import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { Globe, Play, ShieldAlert, Terminal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { Switch } from "@/components/ui/switch";
import { PageHeader, SeverityBadge } from "@/components/app/SeverityBadge";
import { ScanPhases } from "@/components/app/ScanPhases";
import { runDastScan, type DastFinding } from "@/lib/dast.functions";
import { validateTarget } from "@/lib/ssrf";
import { recordScan, sleep } from "@/lib/scan";
import { getState } from "@/lib/store";
import { SEVERITIES } from "@/lib/types";

export const Route = createFileRoute("/dast")({
  head: () => ({ meta: [
    { title: "DAST Web Scanner – SECURESCAN" }, { name: "description", content: "Authorized dynamic scanning of websites for headers, cookies, CORS and exposure issues." },
    { property: "og:title", content: "DAST Web Scanner – SECURESCAN" }, { property: "og:description", content: "Authorized dynamic scanning of websites for headers, cookies, CORS and exposure issues." },
    { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" } ] }),
  component: DastPage,
});

const DEMOS = ["https://example.com", "http://scanme.nmap.org", "https://httpbin.org/cookies/set?session=demo", "https://neverssl.com"];
const PHASES = ["Guardrails", "Crawl", "Passive Checks", "Active Probes", "Report"];

function DastPage() {
  const [url, setUrl] = useState("https://example.com");
  const [authorized, setAuthorized] = useState(false);
  const [active, setActive] = useState(true);
  const [log, setLog] = useState<string[]>([]);
  const [phase, setPhase] = useState(-1);
  const [results, setResults] = useState<DastFinding[] | null>(null);
  const [scanId, setScanId] = useState<string | null>(null);
  const term = useRef<HTMLDivElement>(null);
  const running = phase >= 0 && phase < PHASES.length;
  const v = url ? validateTarget(url) : null;
  useEffect(() => { term.current?.scrollTo({ top: term.current.scrollHeight }); }, [log]);
  const push = (l: string) => setLog((p) => [...p, `${new Date().toLocaleTimeString()}  ${l}`]);

  async function run(): Promise<void> {
    if (!authorized) return void toast.error("Confirm you are authorized to scan this target.");
    if (!v?.ok) return void toast.error(v?.reason ?? "Enter a target URL");
    const started = Date.now(); setLog([]); setResults(null); setScanId(null); setPhase(0);
    push(`SECURESCAN DAST engine — target ${url} (${active ? "passive + active" : "passive only"})`);
    const req = runDastScan({ data: { url, active, authorized, disabled: getState().settings.disabledDastChecks } });
    await sleep(400); setPhase(1); push("Resolving target and fetching baseline response…");
    try {
      const r = await req;
      setPhase(2);
      for (const l of r.log) { push(l); await sleep(90); if (l.startsWith("[active]")) setPhase(3); }
      if (!r.ok) { push(`[error] ${r.error}`); setPhase(-1); return void toast.error(r.error ?? "Scan failed"); }
      setPhase(4); await sleep(300);
      const sorted = [...r.findings].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
      const scan = recordScan("DAST", url, started, sorted.map((f) => ({ ...f, ruleId: `DAST-${f.checkId.toUpperCase()}`, location: f.url, snippet: f.evidence })));
      setPhase(PHASES.length); setResults(sorted); setScanId(scan.id);
      push(`[report] Scan ${scan.id} saved — ${sorted.length} alert(s)`);
      toast.success(`DAST scan complete — ${sorted.length} alert(s)`);
    } catch (e) { push(`[error] ${(e as Error).message}`); setPhase(-1); toast.error("Scan failed — target may be unreachable"); }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="DAST — Website Vulnerability Scanner" subtitle="Safe-by-default dynamic testing with SSRF guardrails" />
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="glass space-y-4 p-5 lg:col-span-2">
          <label className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Target URL</label>
          <div className="flex gap-2"><div className="relative flex-1"><Globe className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" /><Input value={url} onChange={(e) => setUrl(e.target.value)} className="pl-9 font-mono" placeholder="https://target.example" /></div>
            <Button disabled={running || !authorized || !v?.ok} onClick={run} className="bg-gradient-primary glow text-primary-foreground"><Play />{running ? "Scanning…" : "Start Scan"}</Button></div>
          {v && !v.ok && <p className="flex items-center gap-2 text-sm text-sev-critical"><ShieldAlert className="h-4 w-4" />{v.reason}</p>}
          <div className="flex flex-wrap gap-2"><span className="text-xs text-muted-foreground">Safe demo targets:</span>{DEMOS.map((d) => <button key={d} onClick={() => setUrl(d)} className="rounded border px-2 py-0.5 font-mono text-xs hover:border-primary hover:text-primary">{d.replace(/^https?:\/\//, "")}</button>)}</div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-lg border p-3"><div className="flex items-center justify-between"><span className="font-medium">Passive Scan</span><Switch checked disabled /></div><p className="mt-1 text-xs text-muted-foreground">Headers, TLS redirect, cookies, disclosure, clickjacking.</p></div>
            <div className="rounded-lg border p-3"><div className="flex items-center justify-between"><span className="font-medium">Active Scan</span><Switch checked={active} onCheckedChange={setActive} /></div><p className="mt-1 text-xs text-muted-foreground">Sensitive paths (.git, .env, robots, security.txt), CORS probing.</p></div>
          </div>
          <label className="flex items-start gap-3 rounded-lg border border-sev-medium/40 bg-sev-medium/5 p-3 text-sm">
            <Checkbox checked={authorized} onCheckedChange={(c) => setAuthorized(c === true)} className="mt-0.5" />
            <span>I verify that I own or have explicit authorized permission to scan this target.</span></label>
        </div>
        <div className="glass p-5 text-sm"><h3 className="mb-3 font-semibold">Guardrails active</h3><ul className="space-y-2 text-muted-foreground">
          {["RFC 1918 private subnets blocked", "Loopback & localhost blocked", "Cloud metadata 169.254.169.254 blocked", "Redirects re-validated each hop", "10s timeout, non-destructive GET only"].map((g) => <li key={g} className="flex gap-2"><span className="mt-1.5 h-1.5 w-1.5 rounded-full bg-success" />{g}</li>)}</ul></div>
      </div>
      {phase >= 0 && <div className="glass p-5"><ScanPhases phases={PHASES} current={phase} /></div>}
      {log.length > 0 && <div className="glass overflow-hidden"><div className="flex items-center gap-2 border-b px-4 py-2 text-xs text-muted-foreground"><Terminal className="h-3.5 w-3.5" />scan-console</div>
        <div ref={term} className="h-64 overflow-y-auto bg-background/80 p-4 font-mono text-xs leading-relaxed">{log.map((l, i) => <div key={i} className={l.includes("[error]") || l.includes("BLOCKED") ? "text-sev-critical" : l.includes("[active]") ? "text-sev-medium" : l.includes("[done]") || l.includes("[report]") ? "text-success" : "text-primary/90"}>{l}</div>)}{running && <span className="animate-pulse text-primary">▌</span>}</div></div>}
      {results && <div className="glass p-5">
        <div className="mb-4 flex items-center justify-between"><h3 className="font-semibold">{results.length} alert(s)</h3>{scanId && <Button asChild size="sm" variant="outline"><Link to="/vulnerabilities" search={{ scan: scanId }}>Manage in Vulnerabilities</Link></Button>}</div>
        <div className="space-y-2">{results.map((f, i) => (
          <details key={i} className="group rounded-lg border"><summary className="flex cursor-pointer list-none items-center gap-3 p-3 hover:bg-accent/30"><SeverityBadge severity={f.severity} /><span className="flex-1 font-medium">{f.title}</span><span className="text-xs text-muted-foreground">{f.cwe}</span></summary>
            <div className="grid gap-3 border-t p-4 text-sm md:grid-cols-2"><div className="space-y-2"><pre className="whitespace-pre-wrap break-all rounded border bg-background/70 p-2 font-mono text-xs">{f.evidence}</pre><p>{f.description}</p><p className="text-muted-foreground">{f.attackVector}</p></div>
              <div className="space-y-2"><p>{f.remediation}</p><pre className="whitespace-pre-wrap rounded border border-success/30 bg-success/5 p-2 font-mono text-xs">{f.fixExample}</pre></div></div></details>))}</div>
      </div>}
    </div>
  );
}
