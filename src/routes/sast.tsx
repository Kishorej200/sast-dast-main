import { createFileRoute, Link } from "@tanstack/react-router";
import { useRef, useState } from "react";
import { toast } from "sonner";
import { FileCode2, Upload, Package, Play, Eraser, ChevronDown } from "lucide-react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { PageHeader, SeverityBadge } from "@/components/app/SeverityBadge";
import { CodeBlock } from "@/components/app/CodeBlock";
import { ScanPhases } from "@/components/app/ScanPhases";
import { auditPom, scanJava, TEMPLATES, SAMPLE_POM, type RawFinding } from "@/lib/sast";
import { recordScan, sleep } from "@/lib/scan";
import { getState } from "@/lib/store";
import { SEVERITIES } from "@/lib/types";

export const Route = createFileRoute("/sast")({
  head: () => ({ meta: [
    { title: "SAST Java Scanner – SECURESCAN" }, { name: "description", content: "Static analysis of Java source code and Maven dependencies for security flaws." },
    { property: "og:title", content: "SAST Java Scanner – SECURESCAN" }, { property: "og:description", content: "Static analysis of Java source code and Maven dependencies for security flaws." },
    { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" } ] }),
  component: SastPage,
});

const PHASES = ["Lexical Analysis", "AST Parsing", "Rule Evaluation", "Dependency Audit", "Report Generation"];
type Src = { name: string; content: string };
const MAX = 5 * 1024 * 1024;

function SastPage() {
  const [code, setCode] = useState(TEMPLATES["SQL Injection"]!);
  const [tab, setTab] = useState("paste");
  const [files, setFiles] = useState<Src[]>([]);
  const [archive, setArchive] = useState<Src[]>([]);
  const [phase, setPhase] = useState(-1);
  const [results, setResults] = useState<RawFinding[] | null>(null);
  const [scanId, setScanId] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<number | null>(0);
  const running = phase >= 0 && phase < PHASES.length;

  async function run(): Promise<void> {
    const sources: Src[] = tab === "paste" ? [{ name: guessName(code), content: code }] : tab === "file" ? files : archive;
    if (!sources.length || sources.every((s) => !s.content.trim())) return void toast.error("Provide Java source to scan first.");
    const started = Date.now(); setResults(null); setScanId(null);
    try {
      const disabled = getState().settings.disabledSastRules;
      const out: RawFinding[] = [];
      for (let i = 0; i < PHASES.length; i++) {
        setPhase(i); await sleep(450 + Math.random() * 300);
        if (i === 2) sources.filter((s) => s.name.endsWith(".java") || s.name.endsWith(".jsp")).forEach((s) => out.push(...scanJava(s.name, s.content, disabled)));
        if (i === 3 && !disabled.includes("DEP-CVE")) sources.filter((s) => s.name.endsWith("pom.xml")).forEach((s) => out.push(...auditPom(s.name, s.content)));
      }
      setPhase(PHASES.length);
      out.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
      const scan = recordScan("SAST", sources.length === 1 ? sources[0]!.name : `${sources.length} files`, started, out.map((f) => ({ ...f, location: f.file })));
      setResults(out); setScanId(scan.id); setExpanded(0);
      toast.success(`SAST scan complete — ${out.length} finding(s)`);
    } catch (e) { setPhase(-1); toast.error(`Scan failed: ${(e as Error).message}`); }
  }

  async function onFiles(list: FileList | null) {
    if (!list) return;
    const ok: Src[] = [];
    for (const f of Array.from(list)) {
      if (!f.name.endsWith(".java")) { toast.error(`${f.name}: only .java files are accepted`); continue; }
      if (f.size > MAX) { toast.error(`${f.name}: exceeds 5MB`); continue; }
      ok.push({ name: f.name, content: await f.text() });
    }
    setFiles((p) => [...p, ...ok]);
  }
  async function onArchive(list: FileList | null): Promise<void> {
    const f = list?.[0]; if (!f) return;
    if (f.size > 25 * 1024 * 1024) return void toast.error("Archive exceeds 25MB");
    try {
      if (f.name.endsWith("pom.xml")) return setArchive([{ name: "pom.xml", content: await f.text() }]);
      if (!f.name.endsWith(".zip")) return void toast.error("Upload a .zip project archive or pom.xml");
      const JSZip = (await import("jszip")).default;
      const zip = await JSZip.loadAsync(f);
      const out: Src[] = [];
      for (const [path, entry] of Object.entries(zip.files)) if (!entry.dir && (/\.(java|jsp)$/.test(path) || path.endsWith("pom.xml")) && out.length < 500) out.push({ name: path, content: await entry.async("string") });
      if (!out.length) return void toast.error("No .java or pom.xml files found in archive");
      setArchive(out); toast.success(`Loaded ${out.length} source file(s) from archive`);
    } catch { toast.error("Could not read archive — is it a valid ZIP?"); }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="SAST — Java Source Scanner" subtitle="Static pattern & data-flow analysis across 13 rules plus Maven CVE audit" />
      <div className="glass p-5">
        <Tabs value={tab} onValueChange={setTab}>
          <TabsList><TabsTrigger value="paste"><FileCode2 />Paste Java Code</TabsTrigger><TabsTrigger value="file"><Upload />Upload .java</TabsTrigger><TabsTrigger value="zip"><Package />Maven Project</TabsTrigger></TabsList>
          <TabsContent value="paste" className="mt-4 space-y-3">
            <div className="flex flex-wrap gap-2">{Object.keys(TEMPLATES).map((t) => <Button key={t} size="sm" variant="outline" onClick={() => setCode(TEMPLATES[t]!)}>{t}</Button>)}
              <Button size="sm" variant="ghost" onClick={() => setCode("")}><Eraser />Clear</Button></div>
            <Editor value={code} onChange={setCode} />
          </TabsContent>
          <TabsContent value="file" className="mt-4">
            <Drop accept=".java" multiple onFiles={onFiles} label="Drop .java files here or click to browse" />
            {files.length > 0 && <FileList files={files} onClear={() => setFiles([])} />}
          </TabsContent>
          <TabsContent value="zip" className="mt-4 space-y-3">
            <Drop accept=".zip,.xml" onFiles={onArchive} label="Drop a Maven project .zip or pom.xml" />
            <Button size="sm" variant="outline" onClick={() => setArchive([{ name: "pom.xml", content: SAMPLE_POM }, { name: "src/main/java/Config.java", content: TEMPLATES["Hardcoded Secret"]! }])}>Load vulnerable demo project</Button>
            {archive.length > 0 && <FileList files={archive} onClear={() => setArchive([])} />}
          </TabsContent>
        </Tabs>
        <div className="mt-5 flex justify-end"><Button disabled={running} onClick={run} className="bg-gradient-primary glow text-primary-foreground"><Play />{running ? "Scanning…" : "Run SAST Scan"}</Button></div>
      </div>
      {phase >= 0 && <div className="glass p-5"><ScanPhases phases={PHASES} current={phase} /></div>}
      {results && (
        <div className="glass p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2"><h3 className="font-semibold">{results.length} finding(s)</h3>
            {scanId && <Button asChild size="sm" variant="outline"><Link to="/vulnerabilities" search={{ scan: scanId }}>Manage in Vulnerabilities</Link></Button>}</div>
          {!results.length && <p className="text-sm text-success">No vulnerabilities detected. Clean code! ✓</p>}
          <div className="space-y-2">{results.map((f, i) => (
            <div key={i} className="rounded-lg border">
              <button onClick={() => setExpanded(expanded === i ? null : i)} className="flex w-full items-center gap-3 p-3 text-left hover:bg-accent/30">
                <SeverityBadge severity={f.severity} /><span className="flex-1 font-medium">{f.title}</span><span className="hidden text-xs text-muted-foreground sm:inline">{f.cwe}</span>
                <span className="font-mono text-xs text-muted-foreground">{f.file}:{f.line}</span><ChevronDown className={`h-4 w-4 transition ${expanded === i ? "rotate-180" : ""}`} /></button>
              {expanded === i && <div className="grid gap-4 border-t p-4 text-sm lg:grid-cols-2">
                <div className="space-y-3"><CodeBlock code={f.snippet} startLine={Math.max(1, f.line - 2)} highlight={f.line} />
                  <Field k="Description" v={f.description} /><Field k="Attack vector" v={f.attackVector} /><Field k="Business impact" v={f.impact} /><Field k="Detection rule" v={`${f.ruleId} · ${f.owasp}`} /></div>
                <div className="space-y-2"><Field k="Remediation" v={f.remediation} /><pre className="whitespace-pre-wrap rounded-lg border border-success/30 bg-success/5 p-3 font-mono text-xs">{f.fixExample}</pre></div>
              </div>}
            </div>))}</div>
        </div>)}
    </div>
  );
}
const guessName = (c: string) => `${/class\s+(\w+)/.exec(c)?.[1] ?? "Snippet"}.java`;
function Field({ k, v }: { k: string; v: string }) { return <div><div className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">{k}</div><div>{v}</div></div>; }

function Editor({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const gutter = useRef<HTMLDivElement>(null);
  const n = value.split("\n").length;
  return (
    <div className="flex h-96 overflow-hidden rounded-lg border bg-background/70 font-mono text-xs leading-5">
      <div ref={gutter} className="select-none overflow-hidden border-r px-3 py-3 text-right text-muted-foreground/60">{Array.from({ length: n }, (_, i) => <div key={i}>{i + 1}</div>)}</div>
      <textarea spellCheck={false} value={value} onChange={(e) => onChange(e.target.value)} onScroll={(e) => { if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop; }}
        placeholder="// Paste Java source code here" className="flex-1 resize-none bg-transparent p-3 text-foreground caret-primary outline-none" aria-label="Java code editor" />
    </div>
  );
}
function Drop({ accept, multiple, onFiles, label }: { accept: string; multiple?: boolean; onFiles: (f: FileList | null) => void; label: string }) {
  const [over, setOver] = useState(false);
  return (
    <label onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); onFiles(e.dataTransfer.files); }}
      className={`flex h-44 cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed transition ${over ? "glow border-primary bg-primary/5" : "hover:border-primary/50"}`}>
      <Upload className="h-8 w-8 text-primary" /><span className="text-sm">{label}</span><span className="text-xs text-muted-foreground">Accepted: {accept}</span>
      <input type="file" className="hidden" accept={accept} multiple={multiple} onChange={(e) => onFiles(e.target.files)} />
    </label>
  );
}
function FileList({ files, onClear }: { files: Src[]; onClear: () => void }) {
  return <div className="mt-3 rounded-lg border p-3"><div className="mb-2 flex justify-between text-xs text-muted-foreground"><span>{files.length} file(s) queued</span><button onClick={onClear} className="hover:text-foreground">Clear</button></div>
    <ul className="max-h-40 space-y-1 overflow-y-auto font-mono text-xs">{files.map((f, i) => <li key={i}>{f.name} <span className="text-muted-foreground">({f.content.split("\n").length} lines)</span></li>)}</ul></div>;
}
