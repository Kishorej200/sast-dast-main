# Sast Dast

Build a complete, professional, full-stack cybersecurity web application named SECURESCAN – SAST & DAST VULNERABILITY SCANNER.

# 1. APPLICATION PURPOSE & THEME
- SECURESCAN is an enterprise-grade Application Security Testing platform combining Static Application Security Testing (SAST) for Java and Dynamic Application Security Testing (DAST) for web applications.
- Visual Aesthetic: Modern cybersecurity command center aesthetic. Dark navy and obsidian background (#0a0f1d, #0d1527), vibrant cyan/electric blue accents (#00f2fe, #4facfe, #38bdf8), subtle glassmorphism cards, glowing status indicators, crisp typography, and high-contrast severity tags (Critical: Crimson/Red, High: Orange, Medium: Amber, Low: Blue, Informational: Slate).
- Must include responsive sidebar navigation, real-time scanning feedback, interactive charts, and rich data tables.

# 2. CORE MODULES & NAVIGATION
1. **Dashboard**
   - KPI metric cards: Total Scans, Total Vulnerabilities, Critical Findings, High Findings, Medium Findings, Low Findings.
   - Interactive charts (using Lucide icons & Recharts):
     - Vulnerabilities by Severity (donut/bar chart)
     - SAST vs DAST finding distribution
     - Scan activity and security posture over time
     - Top vulnerability categories (OWASP Top 10 breakdown)
   - Recent Scans table with quick view actions
   - Latest critical/high vulnerability alerts feed
   - Quick Scan trigger buttons (New SAST Scan, New DAST Scan)
   - Empty state when no scans exist with quick-start action

2. **SAST Module (Java Source Code Scanner)**
   - Input options with smooth tabs:
     1. Paste Java Code: Integrated Java code editor with syntax styling, line numbers, clear button, and preloaded vulnerable code templates (e.g. SQL Injection demo, Command Injection demo, Hardcoded Secret demo, Insecure Crypto demo, Unsafe Deserialization demo).
     2. Upload Java File (.java): Drag-and-drop file uploader with file validation.
     3. Upload Maven Project ZIP: Support uploading a project archive or pom.xml to analyze dependencies and Java sources.
   - Real AST and pattern-based Java SAST scanning engine:
     - SQL Injection (string concatenation in raw Statement.executeQuery, StringBuilder SQL query building, PreparedStatement parameter misuse)
     - Command Injection (Runtime.getRuntime().exec(), ProcessBuilder with unvalidated input)
     - Hardcoded Secrets & Credentials (API keys, AWS secret tokens, JWT signing keys, database passwords, private keys)
     - Insecure Cryptography (MD5 usage via MessageDigest.getInstance("MD5"), SHA-1, DES/DESede, ECB cipher modes like AES/ECB/PKCS5Padding)
     - Insecure Randomness (java.util.Random instead of java.security.SecureRandom in security contexts)
     - Unsafe Deserialization (ObjectInputStream.readObject() on untrusted input, XMLDecoder)
     - Path Traversal (new File(dir, userInput) without getCanonicalPath validation)
     - Cross-Site Scripting (XSS) risks (unescaped user input reflected in response/JSP/Servlet output)
     - Insecure TLS/SSL (TrustManager that trusts all certificates, HostnameVerifier that allows all hosts)
     - Sensitive Information Exposure (e.printStackTrace(), System.out.println() leaking user credentials/tokens, verbose error traces)
     - Dependency Vulnerability Checker: Analyzes Maven pom.xml dependencies for known CVEs (e.g. Log4j 2.14.1 Log4Shell CVE-2021-44228, Spring4Shell CVE-2022-22965, Jackson deserialization CVE-2019-12384, commons-text CVE-2022-42889).
   - Real-time scanning progress visualization with animated phase steps (Lexical Analysis -> AST Parsing -> Security Rule Evaluation -> Dependency Audit -> Report Generation).
   - Instant findings display: Vulnerability title, Severity badge, CWE ID, File name, Line number, Code snippet with highlight, Description, Attack Vector, Business Impact, Detection Rule, and Remediated Code Example.

3. **DAST Module (Website Vulnerability Scanner)**
   - Target URL input with protocol validation (http/https)
   - Mandatory authorization confirmation checkbox: "I verify that I own or have explicit authorized permission to scan this target" (enforced before scan runs)
   - Scan options: Passive Scan (safe header, TLS, cookie, and configuration analysis) and Active Scan (parameter analysis, directory checks, CORS verification)
   - Built-in safe-by-default guardrails & SSRF protection:
     - Block RFC 1918 private subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
     - Block loopback (127.0.0.1, localhost)
     - Block cloud metadata endpoints (169.254.169.254)
     - Provide pre-configured safe demo targets (e.g., example.com, scanme.nmap.org) for immediate testing
   - Real DAST checks executed:
     - Missing Security Headers (Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, Permissions-Policy, Referrer-Policy)
     - Insecure Cookie Attributes (Missing Secure, HttpOnly, SameSite flags)
     - Server Information Disclosure (Server banner, X-Powered-By, technology leakage)
     - Insecure HTTP to HTTPS redirection verification
     - Sensitive endpoint/directory exposure checks (robots.txt, .git, security.txt)
     - CORS Misconfiguration (Wildcard Access-Control-Allow-Origin with credentials)
     - Clickjacking protection verification
   - Real-time animated scan console with terminal output, step progress, and detailed alert breakdown.

4. **Vulnerability Management**
   - Centralized repository of all findings across SAST & DAST.
   - Comprehensive filter bar: Severity (All, Critical, High, Medium, Low, Info), Scanner Type (All, SAST, DAST), Status (Open, In Progress, Remediated, False Positive), and live search by title/CWE.
   - Bulk actions (Mark Remediated, Change Status).
   - Vulnerability Detail Drawer / Modal:
     - Title, Severity, CWE identifier with link
     - Affected file or URL path, line number / HTTP method
     - Vulnerable Code snippet or HTTP response evidence
     - Technical description & Root cause analysis
     - Exploitation scenario & Business impact
     - Concrete Remediation Guide with Secure Code or Configuration fix
     - Interactive Status changer with audit log

5. **Scan History**
   - Persistent record of all previous scans with timestamp, duration, scan type, target, and severity tally.
   - Search, filter by type/status, and one-click "View Full Scan" to load historical findings.
   - Quick export actions per scan.

6. **Report Generation (PDF & CSV)**
   - Export official Vulnerability Assessment Reports:
     - PDF Export: Professional cybersecurity report layout with SECURESCAN branding, Executive Summary, Risk Posture Matrix, Severity Charts, Detailed Findings list with CWEs, and Remediation Matrix.
     - CSV Export: Structured vulnerability data export ready for Excel, Jira, or ServiceNow import.

7. **Settings & Customization**
   - Scanner configuration: Enable/disable individual SAST rules, DAST check modules, set risk threshold alerts, manage target allowlists, and toggle dark/deep navy UI themes.

Implement the application end-to-end with persistent state (mock/local storage or Lovable Cloud database), clean modular components, robust error handling, beautiful cybersecurity visual polish, and working demo scan presets so the platform is immediately interactive and impressive.

This project was built with [Lovable](https://lovable.dev).

**Live app**: https://sast-dast.lovable.app

## Build with Lovable

Continue developing this project in the [Lovable editor](https://lovable.dev/projects/eb832a52-aae6-4c9c-a132-bc01772c1c67).

- **Ship faster**: describe what you want to build and Lovable handles the code.
- **Stay in sync**: every change made in Lovable is committed straight to this repository.
- **Full ownership**: this code is yours. Push to `main` on GitHub and your changes sync back into Lovable, ready for your next prompt.

## Development

Prefer working locally? You need Node.js and npm — [install with nvm](https://github.com/nvm-sh/nvm#installing-and-updating).

```sh
git clone <this-repository-url>
cd <repository-name>
npm i
npm run dev
```
#   s a s t - d a s t - s e c u r e s c a n  
 