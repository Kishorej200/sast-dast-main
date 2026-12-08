import { describe, expect, it } from "vitest";
import { validateTarget } from "@/lib/ssrf";
import { auditPom, scanJava, TEMPLATES, SAMPLE_POM } from "@/lib/sast";

describe("SSRF guardrails", () => {
  it.each(["http://10.1.2.3", "http://172.16.0.1", "http://192.168.1.1", "http://127.0.0.1", "http://localhost:3000", "http://169.254.169.254/latest", "ftp://example.com"])("blocks %s", (u) => {
    expect(validateTarget(u).ok).toBe(false);
  });
  it("allows public demo targets", () => {
    expect(validateTarget("https://example.com").ok).toBe(true);
    expect(validateTarget("http://scanme.nmap.org").ok).toBe(true);
    expect(validateTarget("http://172.32.0.1").ok).toBe(true);
  });
});

describe("SAST engine", () => {
  const ids = (k: string) => scanJava("T.java", TEMPLATES[k]!).map((f) => f.ruleId);
  it("detects SQL injection", () => expect(ids("SQL Injection")).toEqual(expect.arrayContaining(["JAVA-SQLI-001", "JAVA-SQLI-002"])));
  it("detects command injection", () => expect(ids("Command Injection")).toContain("JAVA-CMDI-001"));
  it("detects hardcoded secrets", () => expect(ids("Hardcoded Secret")).toContain("JAVA-SECRET-001"));
  it("detects MD5, ECB and insecure random", () => expect(ids("Insecure Crypto")).toEqual(expect.arrayContaining(["JAVA-CRYPTO-001", "JAVA-CRYPTO-002", "JAVA-RAND-001"])));
  it("detects deserialization", () => expect(ids("Unsafe Deserialization")).toContain("JAVA-DESER-001"));
  it("detects TLS trust-all", () => expect(ids("Insecure TLS")).toEqual(expect.arrayContaining(["JAVA-TLS-001", "JAVA-TLS-002"])));
  it("ignores commented code", () => expect(scanJava("A.java", '// MessageDigest.getInstance("MD5")')).toHaveLength(0));
  it("flags Log4Shell, Spring4Shell, Jackson and Text4Shell in pom", () => {
    const t = auditPom("pom.xml", SAMPLE_POM).map((f) => f.title).join(" ");
    for (const c of ["CVE-2021-44228", "CVE-2022-22965", "CVE-2019-12384", "CVE-2022-42889"]) expect(t).toContain(c);
  });
  it("does not flag patched log4j", () => expect(auditPom("pom.xml", "<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.17.1</version></dependency>")).toHaveLength(0));
});
