import { createServerFn } from "@tanstack/react-start";
import { validateTarget } from "./ssrf";
import type { Severity } from "./types";

export interface DastFinding {
  checkId: string; title: string; severity: Severity; cwe: string; owasp: string; url: string; method: string;
  evidence: string; description: string; attackVector: string; impact: string; remediation: string; fixExample: string;
}
export interface DastResult { ok: boolean; error?: string; log: string[]; findings: DastFinding[]; finalUrl?: string; status?: number }

export const DAST_CHECKS = [
  { id: "headers", label: "Security headers" }, { id: "cookies", label: "Cookie attributes" },
  { id: "disclosure", label: "Server information disclosure" }, { id: "https", label: "HTTP → HTTPS redirect" },
  { id: "clickjacking", label: "Clickjacking protection" }, { id: "exposure", label: "Sensitive file exposure (active)" },
  { id: "cors", label: "CORS misconfiguration (active)" },
] as const;

const UA = "SECURESCAN-DAST/1.0 (+authorized security testing)";
async function safeFetch(url: string, init: RequestInit = {}, hops = 0): Promise<Response> {
  const v = validateTarget(url);
  if (!v.ok) throw new Error(`Blocked by SSRF guard: ${v.reason}`);
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 10000);
  try {
    const res = await fetch(url, { ...init, redirect: "manual", signal: ctrl.signal, headers: { "user-agent": UA, ...(init.headers ?? {}) } });
    if (res.status >= 300 && res.status < 400 && res.headers.get("location") && hops < 5 && init.method !== "HEAD-NOFOLLOW")
      return safeFetch(new URL(res.headers.get("location")!, url).toString(), init, hops + 1);
    return res;
  } finally { clearTimeout(t); }
}

const HEADERS: { h: string; sev: Severity; cwe: string; fix: string; why: string }[] = [
  { h: "content-security-policy", sev: "Medium", cwe: "CWE-693", fix: "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'", why: "Without CSP, injected scripts execute freely, amplifying XSS." },
  { h: "strict-transport-security", sev: "Medium", cwe: "CWE-319", fix: "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload", why: "Browsers may be downgraded to HTTP via SSL stripping." },
  { h: "x-content-type-options", sev: "Low", cwe: "CWE-693", fix: "X-Content-Type-Options: nosniff", why: "MIME sniffing can turn uploads into executable scripts." },
  { h: "referrer-policy", sev: "Low", cwe: "CWE-200", fix: "Referrer-Policy: strict-origin-when-cross-origin", why: "Full URLs including tokens may leak to third parties." },
  { h: "permissions-policy", sev: "Info", cwe: "CWE-693", fix: "Permissions-Policy: camera=(), microphone=(), geolocation=()", why: "Powerful browser features are not restricted." },
];

export const runDastScan = createServerFn({ method: "POST" })
  .inputValidator((d: { url: string; active: boolean; authorized: boolean; disabled: string[] }) => d)
  .handler(async ({ data }): Promise<DastResult> => {
    const log: string[] = []; const findings: DastFinding[] = [];
    if (!data.authorized) return { ok: false, error: "Authorization confirmation is required.", log, findings };
    const v = validateTarget(data.url);
    if (!v.ok) return { ok: false, error: v.reason, log: [`[guard] BLOCKED ${data.url}: ${v.reason}`], findings };
    const on = (id: string) => !data.disabled.includes(id) && (data.active || (id !== "exposure" && id !== "cors"));
    const add = (f: Omit<DastFinding, "method"> & { method?: string }) => findings.push({ method: "GET", ...f });
    const target = v.url.toString();
    log.push(`[guard] Target ${v.url.hostname} passed SSRF guardrails`);
    let res: Response;
    try { log.push(`[http] GET ${target}`); res = await safeFetch(target); }
    catch (e) { return { ok: false, error: `Target unreachable: ${(e as Error).message}`, log, findings }; }
    const finalUrl = res.url || target; const hd = res.headers;
    log.push(`[http] ${res.status} ${res.statusText} — ${[...hd.keys()].length} headers received`);

    if (on("headers")) {
      log.push("[check] Evaluating security headers");
      for (const h of HEADERS) if (!hd.get(h.h)) add({ checkId: "headers", title: `Missing ${h.h.replace(/(^|-)(\w)/g, (_, a, b) => a + b.toUpperCase())} header`, severity: h.sev, cwe: h.cwe, owasp: "A05 Security Misconfiguration",
        url: finalUrl, evidence: `Response headers do not include "${h.h}"`, description: `The ${h.h} response header is absent.`, attackVector: h.why,
        impact: "Weakened browser-side defenses.", remediation: `Add the ${h.h} header to all responses.`, fixExample: h.fix });
    }
    if (on("clickjacking")) {
      log.push("[check] Clickjacking protection");
      const csp = hd.get("content-security-policy") ?? "";
      if (!hd.get("x-frame-options") && !/frame-ancestors/i.test(csp)) add({ checkId: "clickjacking", title: "Clickjacking: no framing protection", severity: "Medium", cwe: "CWE-1021", owasp: "A05 Security Misconfiguration",
        url: finalUrl, evidence: "Neither X-Frame-Options nor CSP frame-ancestors present", description: "The page can be embedded in a hostile iframe.",
        attackVector: "Attacker overlays an invisible frame to trick users into clicking.", impact: "Unintended actions performed by victims.",
        remediation: "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.", fixExample: "X-Frame-Options: DENY\nContent-Security-Policy: frame-ancestors 'none'" });
    }
    if (on("cookies")) {
      const cookies = typeof hd.getSetCookie === "function" ? hd.getSetCookie() : (hd.get("set-cookie") ? [hd.get("set-cookie")!] : []);
      log.push(`[check] Cookie attributes — ${cookies.length} cookie(s)`);
      for (const c of cookies) {
        const name = c.split("=")[0] ?? "cookie"; const missing = [!/;\s*secure/i.test(c) && "Secure", !/;\s*httponly/i.test(c) && "HttpOnly", !/;\s*samesite/i.test(c) && "SameSite"].filter(Boolean);
        if (missing.length) add({ checkId: "cookies", title: `Cookie "${name}" missing ${missing.join(", ")}`, severity: missing.includes("Secure") || missing.includes("HttpOnly") ? "Medium" : "Low",
          cwe: missing.includes("HttpOnly") ? "CWE-1004" : "CWE-614", owasp: "A05 Security Misconfiguration", url: finalUrl, evidence: `Set-Cookie: ${c.slice(0, 200)}`,
          description: "Cookie lacks protective attributes.", attackVector: "Cookies can be stolen via XSS, sent over HTTP or in cross-site requests.",
          impact: "Session hijacking, CSRF.", remediation: "Set Secure; HttpOnly; SameSite=Lax (or Strict).", fixExample: `Set-Cookie: ${name}=…; Path=/; Secure; HttpOnly; SameSite=Lax` });
      }
    }
    if (on("disclosure")) {
      log.push("[check] Server information disclosure");
      for (const h of ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]) {
        const val = hd.get(h);
        if (val && (h !== "server" || /\d/.test(val) || /apache|nginx|iis|php|express|tomcat|jetty/i.test(val)))
          add({ checkId: "disclosure", title: `Technology disclosure via ${h}`, severity: /\d/.test(val) ? "Low" : "Info", cwe: "CWE-200", owasp: "A05 Security Misconfiguration",
            url: finalUrl, evidence: `${h}: ${val}`, description: "Response reveals server software/version.", attackVector: "Attackers map versions to known CVEs.",
            impact: "Faster targeted exploitation.", remediation: `Remove or genericize the ${h} header.`, fixExample: h === "server" ? "nginx: server_tokens off;" : `Disable ${h} in framework config` });
      }
    }
    if (on("https")) {
      log.push("[check] HTTP → HTTPS redirection");
      const httpUrl = `http://${v.url.host}/`;
      try {
        const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 8000);
        const r = await fetch(httpUrl, { redirect: "manual", signal: ctrl.signal, headers: { "user-agent": UA } }); clearTimeout(t);
        const loc = r.headers.get("location") ?? "";
        log.push(`[http] GET ${httpUrl} → ${r.status} ${loc}`);
        if (!(r.status >= 300 && r.status < 400 && loc.startsWith("https://")))
          add({ checkId: "https", title: "HTTP does not redirect to HTTPS", severity: "Medium", cwe: "CWE-319", owasp: "A02 Cryptographic Failures", url: httpUrl,
            evidence: `HTTP ${r.status}${loc ? ` Location: ${loc}` : ""}`, description: "Plain-HTTP requests are served instead of being upgraded.",
            attackVector: "Network attackers intercept or modify cleartext traffic.", impact: "Credential and session theft.",
            remediation: "Issue a 301 redirect from HTTP to HTTPS and enable HSTS.", fixExample: "server { listen 80; return 301 https://$host$request_uri; }" });
      } catch { log.push("[http] Port 80 not reachable — skipping redirect check"); }
    }
    if (on("exposure")) {
      log.push("[active] Probing sensitive paths");
      const origin = v.url.origin;
      const probes: { p: string; test: (s: number, b: string) => boolean; sev: Severity; title: string; cwe: string }[] = [
        { p: "/.git/HEAD", test: (s, b) => s === 200 && /^ref:\s/.test(b), sev: "High", title: "Exposed .git repository", cwe: "CWE-538" },
        { p: "/.env", test: (s, b) => s === 200 && /^[A-Z_]+=.+/m.test(b) && !/<html/i.test(b), sev: "Critical", title: "Exposed .env file", cwe: "CWE-538" },
        { p: "/robots.txt", test: (s, b) => s === 200 && /disallow:\s*\/(admin|backup|private|internal|config)/i.test(b), sev: "Info", title: "robots.txt reveals sensitive paths", cwe: "CWE-200" },
      ];
      for (const pr of probes) {
        try { const r = await safeFetch(origin + pr.p); const b = (await r.text()).slice(0, 500); log.push(`[active] GET ${pr.p} → ${r.status}`);
          if (pr.test(r.status, b)) add({ checkId: "exposure", title: pr.title, severity: pr.sev, cwe: pr.cwe, owasp: "A05 Security Misconfiguration", url: origin + pr.p,
            evidence: b.slice(0, 200), description: `${pr.p} is publicly accessible.`, attackVector: "Attacker downloads the file directly.", impact: "Source code, secrets or internal structure disclosed.",
            remediation: `Block access to ${pr.p} at the web server.`, fixExample: "location ~ /\\.(git|env) { deny all; }" });
        } catch { log.push(`[active] GET ${pr.p} → error`); }
      }
      try { const r = await safeFetch(origin + "/.well-known/security.txt"); log.push(`[active] GET /.well-known/security.txt → ${r.status}`);
        if (r.status !== 200) add({ checkId: "exposure", title: "No security.txt published", severity: "Info", cwe: "CWE-1059", owasp: "A05 Security Misconfiguration", url: origin + "/.well-known/security.txt",
          evidence: `HTTP ${r.status}`, description: "No vulnerability disclosure contact is published.", attackVector: "N/A", impact: "Researchers cannot report issues responsibly.",
          remediation: "Publish /.well-known/security.txt (RFC 9116).", fixExample: "Contact: mailto:security@example.com\nExpires: 2027-12-31T00:00:00Z" });
      } catch { /* ignore */ }
    }
    if (on("cors")) {
      log.push("[active] CORS verification with Origin: https://evil.securescan.test");
      try { const r = await safeFetch(target, { headers: { origin: "https://evil.securescan.test" } });
        const acao = r.headers.get("access-control-allow-origin"); const acac = r.headers.get("access-control-allow-credentials");
        log.push(`[active] ACAO=${acao ?? "none"} ACAC=${acac ?? "none"}`);
        if (acao === "*" || acao === "https://evil.securescan.test") add({ checkId: "cors", title: acao === "*" ? "Wildcard CORS policy" : "CORS reflects arbitrary origin",
          severity: acac === "true" ? "High" : acao === "*" ? "Low" : "Medium", cwe: "CWE-942", owasp: "A05 Security Misconfiguration", url: target,
          evidence: `Access-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac ?? "(absent)"}`, description: "Cross-origin reads are permitted from untrusted origins.",
          attackVector: "Malicious site reads authenticated responses via fetch().", impact: "Data theft from logged-in users.",
          remediation: "Allowlist specific trusted origins; never combine wildcard with credentials.", fixExample: "Access-Control-Allow-Origin: https://app.example.com\nVary: Origin" });
      } catch { log.push("[active] CORS probe failed"); }
    }
    log.push(`[done] ${findings.length} finding(s)`);
    return { ok: true, log, findings, finalUrl, status: res.status };
  });
