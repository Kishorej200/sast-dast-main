export type Severity = "Critical" | "High" | "Medium" | "Low" | "Info";
export type ScanType = "SAST" | "DAST";
export type FindingStatus = "Open" | "In Progress" | "Remediated" | "False Positive";
export const SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Low", "Info"];
export const STATUSES: FindingStatus[] = ["Open", "In Progress", "Remediated", "False Positive"];

export interface Finding {
  id: string;
  scanId: string;
  scanType: ScanType;
  ruleId: string;
  title: string;
  severity: Severity;
  cwe: string;
  owasp: string;
  location: string; // file or URL
  line?: number;
  method?: string;
  snippet: string;
  description: string;
  attackVector: string;
  impact: string;
  remediation: string;
  fixExample: string;
  status: FindingStatus;
  createdAt: number;
  audit: { at: number; text: string }[];
}

export interface Scan {
  id: string;
  type: ScanType;
  target: string;
  startedAt: number;
  durationMs: number;
  status: "Completed" | "Failed";
  counts: Record<Severity, number>;
  error?: string;
}

export interface Settings {
  disabledSastRules: string[];
  disabledDastChecks: string[];
  alertThreshold: Severity;
  allowlist: string[];
  theme: "obsidian" | "navy";
}
