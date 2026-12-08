import type { Finding, Scan, ScanType } from "./types";
import { addScan, countBySeverity, uid } from "./store";

export interface Normalized { ruleId: string; title: string; severity: Finding["severity"]; cwe: string; owasp: string; location: string; line?: number; method?: string;
  snippet: string; description: string; attackVector: string; impact: string; remediation: string; fixExample: string }

export function recordScan(type: ScanType, target: string, startedAt: number, items: Normalized[]): Scan {
  const id = uid(); const now = Date.now();
  const findings: Finding[] = items.map((n) => ({ ...n, id: uid(), scanId: id, scanType: type, status: "Open", createdAt: now, audit: [{ at: now, text: `Detected by ${type} scan` }] }));
  const scan: Scan = { id, type, target, startedAt, durationMs: now - startedAt, status: "Completed", counts: countBySeverity(findings) };
  addScan(scan, findings);
  return scan;
}
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
