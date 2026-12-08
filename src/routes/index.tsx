import { createFileRoute, Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { Activity, AlertOctagon, AlertTriangle, FileCode2, Globe, Info, ShieldAlert, ShieldCheck, Eye } from "lucide-react";
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, BarChart, Bar, XAxis, YAxis, AreaChart, Area, CartesianGrid, Legend } from "recharts";
import { Button } from "@/components/ui/button";
import { PageHeader, SeverityBadge, SEV_VAR } from "@/components/app/SeverityBadge";
import { FindingDetail } from "@/components/app/FindingDetail";
import { countBySeverity, useStore } from "@/lib/store";
import { SEVERITIES } from "@/lib/types";

export const Route = createFileRoute("/")({
  head: () => ({ meta: [
    { title: "Dashboard – SECURESCAN" }, { name: "description", content: "Security posture overview across SAST and DAST scans." },
    { property: "og:title", content: "Dashboard – SECURESCAN" }, { property: "og:description", content: "Security posture overview across SAST and DAST scans." },
    { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" } ] }),
  component: Dashboard,
});

const tip = { contentStyle: { background: "var(--popover)", border: "1px solid var(--border)", borderRadius: 8, color: "var(--foreground)" } };

function Dashboard() {
  const scans = useStore((s) => s.scans);
  const findings = useStore((s) => s.findings);
  const [open, setOpen] = useState<string | null>(null);
  const c = useMemo(() => countBySeverity(findings), [findings]);
  const sevData = SEVERITIES.map((s) => ({ name: s, value: c[s] })).filter((d) => d.value);
  const typeData = SEVERITIES.map((s) => ({ name: s, SAST: findings.filter((f) => f.severity === s && f.scanType === "SAST").length, DAST: findings.filter((f) => f.severity === s && f.scanType === "DAST").length }));
  const owasp = useMemo(() => { const m: Record<string, number> = {}; findings.forEach((f) => { m[f.owasp] = (m[f.owasp] ?? 0) + 1; }); return Object.entries(m).map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value).slice(0, 8); }, [findings]);
  const timeline = useMemo(() => { const m = new Map<string, { day: string; scans: number; findings: number; open: number }>();
    [...scans].reverse().forEach((s) => { const d = new Date(s.startedAt).toLocaleDateString(undefined, { month: "short", day: "numeric" }); const e = m.get(d) ?? { day: d, scans: 0, findings: 0, open: 0 }; e.scans++; e.findings += Object.values(s.counts).reduce((a, b) => a + b, 0); m.set(d, e); });
    return [...m.values()]; }, [scans]);
  const alerts = findings.filter((f) => (f.severity === "Critical" || f.severity === "High") && f.status === "Open").slice(0, 6);

  const kpis = [
    { label: "Total Scans", v: scans.length, icon: Activity, color: "var(--primary)" },
    { label: "Vulnerabilities", v: findings.length, icon: ShieldAlert, color: "var(--primary-glow)" },
    { label: "Critical", v: c.Critical, icon: AlertOctagon, color: SEV_VAR.Critical },
    { label: "High", v: c.High, icon: AlertTriangle, color: SEV_VAR.High },
    { label: "Medium", v: c.Medium, icon: AlertTriangle, color: SEV_VAR.Medium },
    { label: "Low", v: c.Low, icon: Info, color: SEV_VAR.Low },
  ];
  const actions = <><Button asChild className="bg-gradient-primary glow text-primary-foreground"><Link to="/sast"><FileCode2 />New SAST Scan</Link></Button><Button asChild variant="outline"><Link to="/dast"><Globe />New DAST Scan</Link></Button></>;

  if (!scans.length) return (
    <div><PageHeader title="Security Command Center" subtitle="Unified SAST & DAST posture" />
      <div className="glass mx-auto mt-10 max-w-xl p-10 text-center">
        <div className="glow mx-auto mb-5 flex h-16 w-16 items-center justify-center rounded-2xl bg-gradient-primary"><ShieldCheck className="h-9 w-9 text-primary-foreground" /></div>
        <h2 className="text-xl font-semibold">No scans yet</h2>
        <p className="mt-2 text-sm text-muted-foreground">Run a Java source scan with a preloaded vulnerable template, or scan a safe demo website to populate your dashboard.</p>
        <div className="mt-6 flex justify-center gap-3">{actions}</div>
      </div></div>);

  return (
    <div className="space-y-6">
      <PageHeader title="Security Command Center" subtitle="Unified SAST & DAST posture">{actions}</PageHeader>
      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
        {kpis.map((k) => (
          <div key={k.label} className="glass p-4">
            <div className="flex items-center justify-between text-xs uppercase tracking-wider text-muted-foreground">{k.label}<k.icon className="h-4 w-4" style={{ color: k.color }} /></div>
            <div className="mt-2 text-3xl font-bold" style={{ color: k.color }}>{k.v}</div>
          </div>))}
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Vulnerabilities by Severity">
          <ResponsiveContainer width="100%" height={240}><PieChart><Pie data={sevData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={3} stroke="none">
            {sevData.map((d) => <Cell key={d.name} fill={SEV_VAR[d.name]} />)}</Pie><Tooltip {...tip} /><Legend /></PieChart></ResponsiveContainer>
        </Card>
        <Card title="SAST vs DAST Distribution">
          <ResponsiveContainer width="100%" height={240}><BarChart data={typeData}><CartesianGrid stroke="var(--border)" vertical={false} /><XAxis dataKey="name" stroke="var(--muted-foreground)" fontSize={11} /><YAxis allowDecimals={false} stroke="var(--muted-foreground)" fontSize={11} /><Tooltip {...tip} cursor={{ fill: "var(--muted)" }} /><Legend />
            <Bar dataKey="SAST" stackId="a" fill="var(--chart-1)" radius={[0, 0, 0, 0]} /><Bar dataKey="DAST" stackId="a" fill="var(--chart-2)" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer>
        </Card>
        <Card title="Scan Activity Over Time">
          <ResponsiveContainer width="100%" height={240}><AreaChart data={timeline}><defs><linearGradient id="g1" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="var(--chart-1)" stopOpacity={0.5} /><stop offset="100%" stopColor="var(--chart-1)" stopOpacity={0} /></linearGradient></defs>
            <CartesianGrid stroke="var(--border)" vertical={false} /><XAxis dataKey="day" stroke="var(--muted-foreground)" fontSize={11} /><YAxis allowDecimals={false} stroke="var(--muted-foreground)" fontSize={11} /><Tooltip {...tip} />
            <Area type="monotone" dataKey="findings" stroke="var(--chart-1)" fill="url(#g1)" /><Area type="monotone" dataKey="scans" stroke="var(--chart-3)" fill="transparent" /></AreaChart></ResponsiveContainer>
        </Card>
      </div>
      <div className="grid gap-4 lg:grid-cols-5">
        <Card title="Top Categories (OWASP Top 10)" className="lg:col-span-3">
          <ResponsiveContainer width="100%" height={260}><BarChart data={owasp} layout="vertical" margin={{ left: 40 }}><XAxis type="number" allowDecimals={false} stroke="var(--muted-foreground)" fontSize={11} /><YAxis type="category" dataKey="name" width={190} stroke="var(--muted-foreground)" fontSize={11} /><Tooltip {...tip} cursor={{ fill: "var(--muted)" }} /><Bar dataKey="value" fill="var(--chart-2)" radius={[0, 4, 4, 0]} /></BarChart></ResponsiveContainer>
        </Card>
        <Card title="Critical & High Alerts" className="lg:col-span-2">
          <ul className="space-y-2">
            {alerts.length ? alerts.map((f) => (
              <li key={f.id}><button onClick={() => setOpen(f.id)} className="flex w-full items-start gap-3 rounded-lg border p-2.5 text-left transition hover:border-primary/50 hover:bg-accent/40">
                <SeverityBadge severity={f.severity} /><div className="min-w-0"><div className="truncate text-sm font-medium">{f.title}</div><div className="truncate font-mono text-xs text-muted-foreground">{f.location}{f.line ? `:${f.line}` : ""}</div></div></button></li>
            )) : <li className="text-sm text-muted-foreground">No open critical or high findings. 🎯</li>}
          </ul>
        </Card>
      </div>
      <Card title="Recent Scans">
        <div className="overflow-x-auto"><table className="w-full text-sm"><thead className="text-left text-xs uppercase text-muted-foreground"><tr><th className="py-2">Type</th><th>Target</th><th>When</th><th>Findings</th><th /></tr></thead>
          <tbody>{scans.slice(0, 6).map((s) => (
            <tr key={s.id} className="border-t"><td className="py-2.5"><span className="rounded border px-2 py-0.5 text-xs font-semibold text-primary">{s.type}</span></td><td className="max-w-xs truncate font-mono text-xs">{s.target}</td>
              <td className="text-xs text-muted-foreground">{new Date(s.startedAt).toLocaleString()}</td>
              <td><div className="flex gap-1">{SEVERITIES.filter((v) => s.counts[v]).map((v) => <span key={v} className="rounded px-1.5 text-xs font-bold" style={{ color: SEV_VAR[v], background: `color-mix(in oklab, ${SEV_VAR[v]} 15%, transparent)` }}>{s.counts[v]}</span>)}</div></td>
              <td className="text-right"><Button asChild size="sm" variant="ghost"><Link to="/vulnerabilities" search={{ scan: s.id }}><Eye />View</Link></Button></td></tr>))}</tbody></table></div>
      </Card>
      <FindingDetail id={open} onClose={() => setOpen(null)} />
    </div>
  );
}
function Card({ title, children, className }: { title: string; children: React.ReactNode; className?: string }) {
  return <div className={`glass p-5 ${className ?? ""}`}><h3 className="mb-4 text-sm font-semibold uppercase tracking-wider text-muted-foreground">{title}</h3>{children}</div>;
}
