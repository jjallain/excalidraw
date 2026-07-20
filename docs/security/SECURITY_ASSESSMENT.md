# OWASP Top 10 Security Assessment Report

> **Disclaimer** — This is a static, source-level review performed against the OWASP Top 10 (2021) framework. It is based on the public `main` branch of the repository at the time of assessment. It does not include dynamic testing (DAST), running the live infrastructure, or a full dependency CVE scan. Findings should be validated by the maintainers before acting on them.

## 1. Executive Summary

| | |
|---|---|
| **Repository** | `excalidraw/excalidraw` |
| **Assessment date** | 2025 |
| **Technology stack** | TypeScript, React 19, Vite 5, Yarn 1 workspaces (monorepo), Firebase (Firestore + Storage), Socket.IO (collaboration), Docker + Nginx, Vercel hosting |
| **Application type** | Client-side SPA / virtual whiteboard with optional end-to-end-encrypted real-time collaboration |
| **Overall risk rating** | **Low–Medium** |

### Findings summary

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 4 |
| Low | 3 |
| Informational | 3 |

**Overall posture is good.** Excalidraw is a client-heavy application whose sensitive data path (collaboration & share links) is protected by **client-side end-to-end AES-GCM encryption** with the key kept in the URL fragment and never sent to the backend. The main observations concern **security misconfiguration** (missing Content-Security-Policy, permissive `Feature-Policy`), **intentionally open backend authorization rules** (Firestore/Storage `if true`), and **third-party script loading without Subresource Integrity**.

---

## 2. Scope & Methodology

### Components assessed
- Root configuration (`package.json`, `Dockerfile`, `docker-compose.yml`, `vercel.json`, `.env.*`, `.npmrc`)
- End-to-end encryption module (`packages/excalidraw/data/encryption.ts`)
- Collaboration / share-link data layer (`excalidraw-app/data/index.ts`)
- Firebase security rules (`firebase-project/firestore.rules`, `storage.rules`)
- Application entry point & headers (`excalidraw-app/index.html`, `vercel.json`)
- Element rendering / embeddable handling (`packages/element/src/embeddable.ts`)

### OWASP categories evaluated
A01–A10 (2021). Each category below is marked **Vulnerable**, **Passed**, or **Not Applicable**, with evidence.

### Limitations
- No lockfile CVE scan was performed against the 517 KB `yarn.lock`; the dependency section lists observations, not a definitive CVE audit.
- Server-side components (`json.excalidraw.com`, `oss-collab.excalidraw.com`, `oss-ai.excalidraw.com`) are **out of scope** — they live in separate repositories/infrastructure.

---

## 3. Findings by OWASP Category

### A01: Broken Access Control — ⚠️ Vulnerable (by design, review recommended)

- **Finding**: Firebase Firestore and Storage rules grant unauthenticated `get` and `write` to any document/object.
- **Severity**: Medium
- **Location**: `firebase-project/firestore.rules`, `firebase-project/storage.rules`
- **Evidence**:
  ```
  // firestore.rules
  match /{document=**} {
    allow get, write: if true;
    allow list: if false;
  }
  ```
  ```
  // storage.rules
  match /{files}/rooms/{room}/{file} { allow get, write: if true; }
  match /{files}/shareLinks/{shareLink}/{file} { allow get, write: if true; }
  ```
- **Impact**: Anyone who knows (or brute-forces / guesses) a room ID or share-link ID can **read or overwrite** the (encrypted) blob stored there. Confidentiality of *content* is still protected by E2E encryption, but **integrity and availability are not**: an attacker could overwrite/delete another user's stored scene, or upload arbitrary blobs (storage abuse / cost). `list: if false` correctly prevents enumeration.
- **Mitigating factor**: Room/share IDs are generated with `crypto.getRandomValues` (high entropy), so guessing is impractical. This is a deliberate architectural trade-off for an anonymous, keyless collaboration model.
- **Remediation**:
  - Add write constraints: reject objects above a max size, validate content-type, and consider write-once semantics for share links (`allow create: if !exists(...)` rather than blanket `write`).
  - Consider App Check / token-based rate limiting to reduce anonymous storage abuse.
  - Document this trade-off explicitly in the repo so downstream self-hosters understand the model.

---

### A02: Cryptographic Failures — ✅ Passed (strong)

- **Finding**: End-to-end encryption is correctly implemented.
- **Severity**: Informational
- **Location**: `packages/excalidraw/data/encryption.ts`, `excalidraw-app/data/index.ts`
- **Evidence**:
  - AES-GCM (authenticated encryption) via WebCrypto: `window.crypto.subtle.encrypt({ name: "AES-GCM", iv }, ...)`.
  - Random 12-byte IV per operation: `createIV()` uses `window.crypto.getRandomValues`.
  - Keys generated with `crypto.subtle.generateKey`.
  - **The encryption key is stored in the URL hash fragment and never transmitted to the server**:
    ```
    // "We need to store the key ... as hash instead of queryParam
    //  in order to never send it to the server"
    url.hash = `json=${json.id},${encryptionKey}`;
    ```
- **Positive notes**: The code comment explicitly documents that AES-GCM provides tamper detection. A legacy fixed-IV fallback path exists (`legacy_decodeFromBackend`) for backward compatibility — this only affects decryption of old data and is acceptable, but should eventually be retired.
- **Remediation**: None required. Consider a timeline to deprecate the legacy fixed-IV decryption path.

---

### A03: Injection (SQL / NoSQL / Command / XSS) — ✅ Mostly Passed (Low)

- **Finding**: No SQL/NoSQL/command injection surface in the client. React auto-escaping is used throughout; no `dangerouslySetInnerHTML` was found in production application code (matches are limited to `QRCode.tsx` which renders a generated SVG string).
- **Severity**: Low
- **Location**: `excalidraw-app/share/QRCode.tsx`
- **Evidence**: Search for `dangerouslySetInnerHTML` returns a single hit in QR code rendering; no raw SQL string concatenation or `child_process`/`eval` on user input in app code.
- **Impact**: Low. SVG/font/embeddable content handling is the main theoretical XSS surface for a drawing tool. `DOMPurify` was **not** found in the dependency set, so SVG import/paste sanitization relies on the browser and custom logic.
- **Remediation**:
  - Verify that imported SVG images and library items are sanitized (strip `<script>`, `on*` handlers, `javascript:` URLs) before rendering. Consider adopting `DOMPurify` for any path that injects externally-sourced markup.
  - Audit `QRCode.tsx` to confirm the SVG string is fully library-controlled (not user-influenced).

---

### A04: Insecure Design — ⚠️ Minor observations

- **Finding**: The anonymous/keyless collaboration design intentionally trades server-side authorization for client-side E2E encryption (see A01). This is a reasonable, well-understood design, but the lack of write/size constraints on Storage is a design gap.
- **Severity**: Medium
- **Location**: `firebase-project/storage.rules`, `excalidraw-app/data/index.ts` (`FILE_UPLOAD_MAX_BYTES` is enforced client-side only)
- **Evidence**: `encodeFilesForUpload({ ..., maxBytes: FILE_UPLOAD_MAX_BYTES })` enforces size in the client, but the Storage rule accepts any write, so the limit is not enforced server-side.
- **Impact**: A malicious client bypassing the UI can upload oversized/arbitrary blobs.
- **Remediation**: Enforce size and content-type constraints in the Storage rules (`request.resource.size < N && request.resource.contentType.matches(...)`).

---

### A05: Security Misconfiguration — ⚠️ Vulnerable

- **Finding 1**: No Content-Security-Policy (CSP) is defined.
- **Severity**: Medium
- **Location**: `excalidraw-app/index.html`, `vercel.json`
- **Evidence**: `vercel.json` sets `X-Content-Type-Options: nosniff`, `Referrer-Policy: origin`, and CORS headers, but **no `Content-Security-Policy`** and no `X-Frame-Options`. `index.html` contains no CSP `<meta>` tag.
- **Impact**: Absence of CSP removes a strong defense-in-depth layer against XSS and unwanted resource loading. Absence of framing controls may allow clickjacking (though the app is designed to be embeddable, so a framing policy needs care).
- **Remediation**: Introduce a CSP (start in `report-only` mode) scoping `script-src`, `style-src`, `connect-src` (backend, ws, firebase, analytics), `img-src`, `frame-ancestors`.

- **Finding 2**: Overly permissive `Feature-Policy`.
- **Severity**: Low
- **Location**: `vercel.json`
- **Evidence**:
  ```json
  { "key": "Feature-Policy", "value": "*" }
  ```
- **Impact**: `Feature-Policy: *` grants all browser features. Also, `Feature-Policy` is deprecated in favour of `Permissions-Policy`.
- **Remediation**: Replace with a restrictive `Permissions-Policy` (e.g. disable `geolocation`, `microphone`, `camera` unless needed).

---

### A06: Vulnerable and Outdated Components — ℹ️ Observation

- **Finding**: Some tooling/dev dependencies are older; a full CVE scan was not run.
- **Severity**: Low
- **Location**: `package.json`, `yarn.lock`
- **Evidence**: Pinned versions (`save-exact=true`) is good hygiene. Notable older pins: `prettier@2.6.2`, `husky@7.0.4`, `jsdom@22.1.0`, `vite@5.0.12`. `legacy-peer-deps=true` in `.npmrc` can mask peer-dependency conflicts.
- **Impact**: Low — most are dev/build-time only. Runtime deps should still be scanned.
- **Remediation**: Enable Dependabot / `yarn npm audit` in CI; periodically bump Vite and transitive runtime deps.

---

### A07: Identification and Authentication Failures — ✅ Not Applicable (OSS app)

- **Finding**: The open-source app is anonymous; there is no user authentication system in this repository. Excalidraw+ authentication lives in separate infrastructure.
- **Severity**: Informational
- **Remediation**: None for this repo.

---

### A08: Software and Data Integrity Failures — ⚠️ Vulnerable (Low)

- **Finding**: A third-party analytics script is injected at runtime without Subresource Integrity (SRI).
- **Severity**: Low
- **Location**: `excalidraw-app/index.html`
- **Evidence**:
  ```js
  var scriptEle = document.createElement("script");
  scriptEle.setAttribute("src", "https://scripts.simpleanalyticscdn.com/latest.js");
  ```
  No `integrity`/`crossorigin` attributes; script loaded from an external CDN.
- **Impact**: If the CDN is compromised, arbitrary JS runs in the app origin. `latest.js` cannot use a static SRI hash by nature (it is a moving target), which is itself a supply-chain consideration.
- **Remediation**: Pin a versioned analytics script with SRI where possible, and constrain it via CSP `script-src`. The Docker image correctly pins base images by digest (`node:24@sha256:...`, `nginx:...@sha256:...`) — apply the same integrity mindset to runtime scripts.

---

### A09: Security Logging and Monitoring Failures — ✅ Not Applicable / Low

- **Finding**: As a client-side app, there is no server-side security logging in this repo. Client errors are surfaced via `console.warn`/`console.error`.
- **Severity**: Informational
- **Remediation**: None for the client. Ensure backend services (out of scope) log auth/anomalies.

---

### A10: Server-Side Request Forgery (SSRF) — ✅ Not Applicable

- **Finding**: There is no server-side component in this repository that fetches user-controlled URLs. Outbound `fetch` calls target fixed, configured backends (`VITE_APP_BACKEND_V2_*`). Embeddable iframes render user-provided URLs **in the browser** (client-side), which is an embedding/framing concern, not classic SSRF.
- **Severity**: Informational
- **Location**: `excalidraw-app/data/index.ts`, `packages/element/src/embeddable.ts`
- **Remediation**: None for SSRF. Ensure the embeddable allow-list remains restrictive to limit phishing/clickjacking via embeds.

---

## 4. Dependency & Component Audit

| Component | Version | Note |
|---|---|---|
| react / react-dom | 19.x | Current |
| vite | 5.0.12 | Consider updating (5.4.x+) |
| prettier (dev) | 2.6.2 | Old (dev only) |
| husky (dev) | 7.0.4 | Old (dev only) |
| jsdom (dev) | 22.1.0 | Old (dev only) |
| Docker base images | pinned by digest | ✅ Good practice |

**Recommendation**: Add automated dependency scanning (Dependabot / `yarn npm audit` / Snyk) to CI to convert this section into a continuously-verified control.

---

## 5. Prioritized Remediation Roadmap

1. **(Medium)** Add server-side constraints to Firebase Storage/Firestore rules — size limits, content-type checks, write-once for share links. *(A01/A04)*
2. **(Medium)** Introduce a Content-Security-Policy (report-only first, then enforce). *(A05)*
3. **(Medium)** Replace `Feature-Policy: *` with a restrictive `Permissions-Policy`. *(A05)*
4. **(Low)** Constrain / pin the third-party analytics script and cover it with CSP. *(A08)*
5. **(Low)** Confirm SVG / library-item / embeddable sanitization; consider DOMPurify. *(A03)*
6. **(Low)** Enable automated dependency CVE scanning in CI. *(A06)*
7. **(Info)** Plan deprecation of the legacy fixed-IV decryption path. *(A02)*

---

## 6. Delivery Artifacts

- **Pull Request**: this report (`docs/security/SECURITY_ASSESSMENT.md`) delivered via PR on the fork.
- **Tracked issues**: created for the Medium-severity findings (see the repository Issues tab).

*Generated by an automated OWASP Top 10 assessment agent. Validate findings before remediation.*
