import type { Finding, Scan } from "./types";
import { SEVERITIES } from "./types";
import { countBySeverity } from "./store";

function download(blob: Blob, name: string) {
  const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
const esc = (v: unknown) => { const s = String(v ?? ""); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };

export function exportCsv(findings: Finding[], name = "securescan-findings.csv") {
  const cols = ["ID", "Scanner", "Title", "Severity", "Status", "CWE", "OWASP", "Location", "Line", "Method", "Description", "Remediation", "Detected"];
  const rows = findings.map((f) => [f.id, f.scanType, f.title, f.severity, f.status, f.cwe, f.owasp, f.location, f.line ?? "", f.method ?? "", f.description, f.remediation, new Date(f.createdAt).toISOString()]);
  download(new Blob([[cols, ...rows].map((r) => r.map(esc).join(",")).join("\n")], { type: "text/csv" }), name);
}

const SEV_RGB: Record<string, [number, number, number]> = { Critical: [220, 38, 38], High: [249, 115, 22], Medium: [245, 158, 11], Low: [59, 130, 246], Info: [100, 116, 139] };

export async function exportPdf(findings: Finding[], scans: Scan[], title = "Vulnerability Assessment Report") {
  const { jsPDF } = await import("jspdf");
  const autoTable = (await import("jspdf-autotable")).default;
  const doc = new jsPDF({ unit: "pt", format: "a4" });
  const W = doc.internal.pageSize.getWidth();
  const c = countBySeverity(findings);
  const header = () => { doc.setFillColor(10, 15, 29); doc.rect(0, 0, W, 60, "F"); doc.setTextColor(0, 242, 254); doc.setFontSize(18); doc.setFont("helvetica", "bold"); doc.text("SECURESCAN", 40, 38);
    doc.setTextColor(200, 210, 230); doc.setFontSize(9); doc.setFont("helvetica", "normal"); doc.text("SAST & DAST Vulnerability Scanner", 160, 38); doc.text(new Date().toLocaleString(), W - 40, 38, { align: "right" }); };
  header();
  doc.setTextColor(20, 20, 30); doc.setFontSize(20); doc.setFont("helvetica", "bold"); doc.text(title, 40, 100);
  doc.setFontSize(12); doc.text("Executive Summary", 40, 135);
  doc.setFont("helvetica", "normal"); doc.setFontSize(10);
  const risk = c.Critical ? "CRITICAL" : c.High ? "HIGH" : c.Medium ? "MODERATE" : "LOW";
  const summary = `This assessment covers ${scans.length} scan(s) (${scans.filter((s) => s.type === "SAST").length} SAST, ${scans.filter((s) => s.type === "DAST").length} DAST) and identified ${findings.length} finding(s). Overall risk posture is rated ${risk}. ${c.Critical + c.High} finding(s) are rated Critical or High and should be remediated with priority.`;
  doc.text(doc.splitTextToSize(summary, W - 80), 40, 155);
  // severity bar chart
  doc.setFont("helvetica", "bold"); doc.setFontSize(12); doc.text("Severity Distribution", 40, 215);
  const max = Math.max(1, ...SEVERITIES.map((s) => c[s]));
  SEVERITIES.forEach((s, i) => { const y = 232 + i * 22; const [r, g, b] = SEV_RGB[s]!; doc.setFillColor(r, g, b); doc.rect(110, y, (c[s] / max) * (W - 200), 14, "F");
    doc.setFont("helvetica", "normal"); doc.setFontSize(10); doc.setTextColor(20, 20, 30); doc.text(s, 40, y + 11); doc.text(String(c[s]), W - 70, y + 11); });
  // risk matrix
  doc.setFont("helvetica", "bold"); doc.setFontSize(12); doc.text("Risk Posture Matrix", 40, 360);
  autoTable(doc, { startY: 370, head: [["Severity", "SAST", "DAST", "Open", "Remediated"]],
    body: SEVERITIES.map((s) => { const fs = findings.filter((f) => f.severity === s); return [s, fs.filter((f) => f.scanType === "SAST").length, fs.filter((f) => f.scanType === "DAST").length, fs.filter((f) => f.status === "Open" || f.status === "In Progress").length, fs.filter((f) => f.status === "Remediated").length]; }),
    headStyles: { fillColor: [13, 21, 39], textColor: [0, 242, 254] }, styles: { fontSize: 9 } });
  doc.addPage(); header();
  doc.setTextColor(20, 20, 30); doc.setFont("helvetica", "bold"); doc.setFontSize(14); doc.text("Detailed Findings", 40, 95);
  autoTable(doc, { startY: 105, head: [["#", "Severity", "Title", "CWE", "Type", "Location", "Status"]],
    body: findings.map((f, i) => [i + 1, f.severity, f.title, f.cwe, f.scanType, `${f.location}${f.line ? ":" + f.line : ""}`, f.status]),
    headStyles: { fillColor: [13, 21, 39], textColor: [0, 242, 254] }, styles: { fontSize: 8, cellPadding: 4 }, columnStyles: { 2: { cellWidth: 150 }, 5: { cellWidth: 130 } },
    didParseCell: (d) => { if (d.section === "body" && d.column.index === 1) { const rgb = SEV_RGB[String(d.cell.raw)]; if (rgb) { d.cell.styles.textColor = rgb; d.cell.styles.fontStyle = "bold"; } } },
    margin: { top: 80 }, didDrawPage: header });
  doc.addPage(); header();
  doc.setTextColor(20, 20, 30); doc.setFont("helvetica", "bold"); doc.setFontSize(14); doc.text("Remediation Matrix", 40, 95);
  const uniq = new Map<string, Finding>(); findings.forEach((f) => { if (!uniq.has(f.title)) uniq.set(f.title, f); });
  autoTable(doc, { startY: 105, head: [["Issue", "Severity", "CWE", "Remediation"]], body: [...uniq.values()].map((f) => [f.title, f.severity, f.cwe, f.remediation]),
    headStyles: { fillColor: [13, 21, 39], textColor: [0, 242, 254] }, styles: { fontSize: 8, cellPadding: 4 }, columnStyles: { 3: { cellWidth: 250 } }, margin: { top: 80 }, didDrawPage: header });
  const pages = doc.getNumberOfPages();
  for (let i = 1; i <= pages; i++) { doc.setPage(i); doc.setFontSize(8); doc.setTextColor(120); doc.text(`SECURESCAN Confidential — Page ${i} of ${pages}`, W / 2, doc.internal.pageSize.getHeight() - 20, { align: "center" }); }
  doc.save(`securescan-report-${Date.now()}.pdf`);
}
