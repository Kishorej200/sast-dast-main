import { useSyncExternalStore } from "react";
import type { Finding, FindingStatus, Scan, Settings, Severity } from "./types";

interface State { scans: Scan[]; findings: Finding[]; settings: Settings }
const KEY = "securescan:v1";
const defaults: State = {
  scans: [],
  findings: [],
  settings: { disabledSastRules: [], disabledDastChecks: [], alertThreshold: "High", allowlist: ["example.com", "scanme.nmap.org"], theme: "obsidian" },
};
let state: State = defaults;
let loaded = false;
const listeners = new Set<() => void>();

function load() {
  if (loaded || typeof window === "undefined") return;
  loaded = true;
  try {
    const raw = localStorage.getItem(KEY);
    if (raw) { const p = JSON.parse(raw) as Partial<State>; state = { ...defaults, ...p, settings: { ...defaults.settings, ...p.settings } }; }
  } catch { /* corrupted storage: start fresh */ }
}
function set(next: State) {
  state = next;
  try { localStorage.setItem(KEY, JSON.stringify(state)); } catch { /* quota */ }
  listeners.forEach((l) => l());
}
const subscribe = (l: () => void) => {
  load();
  listeners.add(l);
  queueMicrotask(l); // re-read after hydration (server snapshot is empty defaults)
  return () => listeners.delete(l);
};

export function useStore<T>(sel: (s: State) => T): T {
  return useSyncExternalStore(subscribe, () => { load(); return sel(state); }, () => sel(defaults));
}
export const getState = () => { load(); return state; };

export function countBySeverity(fs: Pick<Finding, "severity">[]): Record<Severity, number> {
  const c = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
  fs.forEach((f) => c[f.severity]++);
  return c;
}
export function addScan(scan: Scan, findings: Finding[]) {
  load();
  set({ ...state, scans: [scan, ...state.scans], findings: [...findings, ...state.findings] });
}
export function setStatus(ids: string[], status: FindingStatus) {
  load();
  const now = Date.now();
  set({ ...state, findings: state.findings.map((f) => ids.includes(f.id) && f.status !== status
    ? { ...f, status, audit: [...f.audit, { at: now, text: `Status changed ${f.status} → ${status}` }] } : f) });
}
export function deleteScan(id: string) {
  load();
  set({ ...state, scans: state.scans.filter((s) => s.id !== id), findings: state.findings.filter((f) => f.scanId !== id) });
}
export function updateSettings(p: Partial<Settings>) { load(); set({ ...state, settings: { ...state.settings, ...p } }); }
export function clearAll() { load(); set({ ...defaults, settings: state.settings }); }
export const uid = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
