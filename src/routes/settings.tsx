import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { toast } from "sonner";
import { Plus, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { PageHeader, SeverityBadge } from "@/components/app/SeverityBadge";
import { clearAll, updateSettings, useStore } from "@/lib/store";
import { SAST_RULES } from "@/lib/sast";
import { DAST_CHECKS } from "@/lib/dast.functions";
import { SEVERITIES, type Severity } from "@/lib/types";

export const Route = createFileRoute("/settings")({
  head: () => ({ meta: [
    { title: "Settings – SECURESCAN" }, { name: "description", content: "Configure SAST rules, DAST checks, alert thresholds, allowlists and theme." },
    { property: "og:title", content: "Settings – SECURESCAN" }, { property: "og:description", content: "Configure SAST rules, DAST checks, alert thresholds, allowlists and theme." },
    { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" } ] }),
  component: SettingsPage,
});

const toggle = (arr: string[], id: string, on: boolean) => (on ? arr.filter((x) => x !== id) : [...arr, id]);

function SettingsPage() {
  const s = useStore((x) => x.settings);
  const [host, setHost] = useState("");
  return (
    <div className="space-y-6">
      <PageHeader title="Settings" subtitle="Scanner configuration & customization" />
      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="SAST Rules">
          {[...SAST_RULES.map((r) => ({ id: r.id, title: r.title, sev: r.severity })), { id: "DEP-CVE", title: "Maven dependency CVE audit", sev: "Critical" as Severity }].map((r) => (
            <Row key={r.id}><div className="min-w-0"><div className="truncate text-sm font-medium">{r.title}</div><div className="font-mono text-xs text-muted-foreground">{r.id}</div></div>
              <div className="flex items-center gap-3"><SeverityBadge severity={r.sev} /><Switch checked={!s.disabledSastRules.includes(r.id)} onCheckedChange={(on) => updateSettings({ disabledSastRules: toggle(s.disabledSastRules, r.id, on) })} /></div></Row>))}
        </Card>
        <div className="space-y-6">
          <Card title="DAST Check Modules">{DAST_CHECKS.map((c) => <Row key={c.id}><span className="text-sm">{c.label}</span><Switch checked={!s.disabledDastChecks.includes(c.id)} onCheckedChange={(on) => updateSettings({ disabledDastChecks: toggle(s.disabledDastChecks, c.id, on) })} /></Row>)}</Card>
          <Card title="Risk Threshold Alerts"><Row><span className="text-sm">Alert on findings at or above</span>
            <Select value={s.alertThreshold} onValueChange={(v) => updateSettings({ alertThreshold: v as Severity })}><SelectTrigger className="w-36"><SelectValue /></SelectTrigger><SelectContent>{SEVERITIES.map((v) => <SelectItem key={v} value={v}>{v}</SelectItem>)}</SelectContent></Select></Row></Card>
          <Card title="Target Allowlist">
            <form className="mb-3 flex gap-2" onSubmit={(e): void => { e.preventDefault(); const h = host.trim().toLowerCase(); if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(h)) return void toast.error("Enter a valid hostname"); if (!s.allowlist.includes(h)) updateSettings({ allowlist: [...s.allowlist, h] }); setHost(""); }}>
              <Input value={host} onChange={(e) => setHost(e.target.value)} placeholder="app.mycompany.com" className="font-mono" /><Button type="submit" variant="outline"><Plus />Add</Button></form>
            {s.allowlist.map((h) => <Row key={h}><span className="font-mono text-sm">{h}</span><Button size="icon" variant="ghost" onClick={() => updateSettings({ allowlist: s.allowlist.filter((x) => x !== h) })}><Trash2 /></Button></Row>)}
          </Card>
          <Card title="Appearance"><Row><span className="text-sm">Theme</span>
            <Select value={s.theme} onValueChange={(v) => updateSettings({ theme: v as "obsidian" | "navy" })}><SelectTrigger className="w-40"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="obsidian">Obsidian</SelectItem><SelectItem value="navy">Deep Navy</SelectItem></SelectContent></Select></Row></Card>
          <Card title="Data"><Row><span className="text-sm">Delete all scans and findings</span><Button variant="destructive" size="sm" onClick={() => { if (confirm("Delete all scan data?")) { clearAll(); toast.success("All data cleared"); } }}>Clear data</Button></Row></Card>
        </div>
      </div>
    </div>
  );
}
function Card({ title, children }: { title: string; children: React.ReactNode }) { return <div className="glass p-5"><h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-muted-foreground">{title}</h3><div className="divide-y">{children}</div></div>; }
function Row({ children }: { children: React.ReactNode }) { return <div className="flex items-center justify-between gap-3 py-2.5">{children}</div>; }
