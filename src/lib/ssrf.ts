// SSRF guardrails for DAST targets. Shared by browser (early feedback) and server (enforcement).
export function validateTarget(input: string): { ok: true; url: URL } | { ok: false; reason: string } {
  let url: URL;
  try { url = new URL(input.trim()); } catch { return { ok: false, reason: "Invalid URL. Include http:// or https://" }; }
  if (url.protocol !== "http:" && url.protocol !== "https:") return { ok: false, reason: "Only http and https targets are allowed." };
  if (url.username || url.password) return { ok: false, reason: "Credentials in URLs are not allowed." };
  const h = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return { ok: false, reason: "Loopback / internal hostnames are blocked." };
  if (h === "metadata.google.internal") return { ok: false, reason: "Cloud metadata endpoints are blocked." };
  if (h.includes(":")) {
    if (h === "::1" || h === "::" || /^f[cd]/.test(h) || /^fe80/.test(h) || h.startsWith("::ffff:")) return { ok: false, reason: "Private / loopback IPv6 addresses are blocked." };
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 169 && b === 254) return { ok: false, reason: "Cloud metadata / link-local range (169.254.0.0/16) is blocked." };
    if (a === 127 || a === 0) return { ok: false, reason: "Loopback addresses are blocked." };
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127))
      return { ok: false, reason: "Private network ranges (RFC 1918) are blocked." };
  } else if (/^\d+$/.test(h) || /^0x/i.test(h)) return { ok: false, reason: "Numeric-encoded hosts are blocked." };
  return { ok: true, url };
}
