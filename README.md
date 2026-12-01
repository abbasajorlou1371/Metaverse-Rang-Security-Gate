# Metaverse-Rang-Security-Gate

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Organization](https://img.shields.io/badge/Org-iranpsc-0D9488.svg)](https://github.com/iranpsc)
[![DevSecOps](https://img.shields.io/badge/Security-RedTeam%20Gate-B91C1C.svg)](#english-documentation)

**Centralized, plugin-based Pre-Merge Security Gate & Context-Aware AI Red Team Agent for the MetaRang (`iranpsc`) open-source ecosystem.**

---

## English Documentation

### Overview
`Metaverse-Rang-Security-Gate` enforces an automated, three-layer **Pentester / Red Team** inspection pipeline before any Pull Request can be merged into `main` across `iranpsc` repositories (Go/gRPC microservices, Next.js/React frontends, Laravel/Vue admin panels, Solidity/Foundry smart contracts, Unity/C#, and MCP servers).

### Core Capabilities
1. **Layer 1 — Deterministic Scanners (Auto-Detected by Files):**
   - **Gitleaks:** Blocks leaked secrets, private keys, and tokens (`CRITICAL`).
   - **Semgrep (SAST + SARIF):** OWASP Top 10 and stack-specific static analysis uploaded to GitHub Code Scanning.
   - **Trivy:** Filesystem, dependency, and Dockerfile misconfiguration scanning (`CRITICAL`, `HIGH`, `MEDIUM`).
   - **Stack-Specific Analyzers:** `govulncheck` + `gosec` (Go), `pnpm/npm audit` (Node/Next.js), `composer audit` (Laravel), and `Slither` + `Foundry Fuzzing` (Solidity).
2. **Layer 2 — Dynamic Application Security Testing (DAST on Staging):**
   - **Nuclei:** Runs non-destructive security templates against `vars.STAGING_URL` with optional Cloudflare WAF bypass header (`STAGING_SCANNER_HEADER`) and authenticated staging bot citizen session support (`STAGING_BOT_AUTH_JSON`).
3. **Layer 3 — Context-Aware AI Red Team Agent (Gemini):**
   - Uses `gemini-2.5-flash` as primary model with automatic fallback to `gemini-2.5-pro`.
   - Analyzes both `git diff` and related security-critical files (Auth middleware, JWT, RBAC, payment/token handlers) to detect **IDOR**, **Auth Bypass**, **Privilege Escalation**, and **Race Conditions**.
   - **Quota Exhaustion Protocol (`HTTP 429`):** If both primary and fallback models hit rate/quota limits, the gate fails closed (`exit 1`), logs a bilingual issue with labels `security` and `ai-quota-exhausted` (triggering Bale notifications), and supports instant resumption via **Re-run failed jobs**.
4. **Unified Bilingual Issue Reporting & Bale Integration:**
   - Consolidates all findings into a single bilingual Issue (Persian executive summary + English technical details) with the `security` label in the target repository, automatically notifying the MetaRang security group in Bale via existing Cloudflare Workers.
   - Deduplicates updates on subsequent PR commits and auto-closes the issue once all `CRITICAL`, `HIGH`, and `MEDIUM` findings are fixed.
5. **Owner-Only Emergency Kill-Switch:**
   - `@hosseinqadiri` can pause the entire security gate across all repositories at any time by setting `"gate_enabled": false` in `configs/gate-status.json`. All checks immediately report a clean pass (`exit 0`) with an audit notice so urgent merges are never blocked.

### Blocking Policy
- **Blocked:** `CRITICAL`, `HIGH`, and `MEDIUM` findings (zero admin bypass in Branch Rulesets).
- **Permitted with Warning:** `LOW` findings only.
- **False Positives:** Submit a structured report via `.github/ISSUE_TEMPLATE/false-positive-report.yml` in this repository.

### Quick Onboarding (Any `iranpsc` Repository)
1. Copy `templates/security-gate.yml` into `.github/workflows/security-gate.yml` of the target repository.
2. Ensure `GEMINI_API_KEY` is configured as an Organization Secret in `iranpsc`.
3. Optionally configure `STAGING_URL` (Repository Variable) and `STAGING_SCANNER_HEADER` / `STAGING_BOT_AUTH_JSON` (Repository Secrets) for Staging DAST.
4. Before your first push of this repository, fetch the verbatim FSF AGPL-3.0 text:
   ```bash
   curl -sSL https://www.gnu.org/licenses/agpl-3.0.txt -o LICENSE
   ```

---

## مستندات فارسی (خلاصه اجرایی و راهنمای عملیاتی)

### معرفی
مخزن **`Metaverse-Rang-Security-Gate`** دروازه امنیتی مرکزی، یکپارچه و پلاگین‌محور سازمان متن‌باز **متارنگ (`iranpsc`)** است که پیش از هرگونه ادغام کد (Merge) روی شاخه `main` در تمامی مخازن سازمان (میکروسرویس‌های Go/gRPC، فرانت‌اند Next.js/React، پنل Laravel، قراردادهای هوشمند Solidity، یونیتی و سرور MCP)، یک بازرسی سه‌لایه با رویکرد **Pentester / Red Team** اجرا می‌کند.

### ویژگی‌های کلیدی نسخه V1.0
1. **لایه اول — اسکنرهای قطعی با تشخیص خودکار فایل‌محور:**
   - اجرای هم‌زمان **Gitleaks** (جلوگیری از نشت کلیدها)، **Semgrep** (با ثبت خروجی SARIF در تب Security گیت‌هاب) و **Trivy** (وابستگی‌ها و Dockerfile).
   - فعال‌سازی خودکار ابزارهای تخصصی هر استک: `govulncheck` و `gosec` برای Go، `pnpm/npm audit` برای Next.js، `composer audit` برای Laravel و `Slither` + `Foundry Fuzzing` برای قراردادهای هوشمند Solidity.
2. **لایه دوم — تست نفوذ پویا (DAST) روی محیط استیج:**
   - اجرای متن‌باز **Nuclei** روی آدرس `STAGING_URL` با پروفایل ایمن و غیرمخرب، با پشتیبانی از هدر Whitelist فایروال کلودفلر (`STAGING_SCANNER_HEADER`) و احراز هویت با حساب‌های شهروندی رباتی استیج (`STAGING_BOT_AUTH_JSON`).
3. **لایه سوم — ایجنت هوشمند Red Team با درک زمینه (Context-Aware Gemini):**
   - استفاده از مدل رایگان `gemini-2.5-flash` به عنوان مدل اصلی و جابه‌جایی خودکار به `gemini-2.5-pro` در صورت خطای محدودیت.
   - بررسی هم‌زمان `git diff` و فایل‌های حساس مرتبط (احراز هویت، Middleware، کنترل دسترسی و تراکنش‌ها) برای کشف باگ‌های منطقی، IDOR و Auth Bypass.
   - **مدیریت اتمام سهمیه (`429`):** در صورت شکست هر دو مدل به دلیل محدودیت توکن، مرج قفل می‌ماند (Fail-Closed)، یک ایشوی دوزبانه با لیبل‌های `security` و `ai-quota-exhausted` با ذکر دقیق دلیل ثبت می‌شود تا ربات بله اطلاع‌رسانی کند و پس از شارژ مجدد با زدن `Re-run failed jobs` فرایند ادامه می‌یابد.
4. **گزارش‌دهی دوزبانه یکپارچه و اتصال خودکار به پیام‌رسان بله:**
   - تجمیع تمام یافته‌ها در یک Issue واحد (خلاصه مدیریتی به فارسی + جزئیات فنی و کد اصلاحی به انگلیسی) با لیبل الزامی `security` جهت انتشار خودکار توسط ربات‌های وب‌هوک در گروه مخزن و گروه امنیت بله، همراه با آپدیت بدون اسپم و بستن خودکار پس از رفع خطاها.
5. **کلید توقف اضطراری اختصاصی مالک (Owner-Only Emergency Kill-Switch):**
   - در شرایط خاص، مالک مخزن (`@hosseinqadiri`) می‌تواند با تغییر `"gate_enabled": false` در فایل `configs/gate-status.json`، کل فرایند بررسی امنیتی را به‌صورت آنی در سراسر سازمان متوقف کند تا تمامی چک‌ها بدون ایجاد اختلال سبز شوند و مرج‌ها آزادانه انجام گیرند.

### سیاست قفل شدن و خطای کاذب
- **قفل شدن مطلق:** سطوح `CRITICAL`، `HIGH` و `MEDIUM` مانع Merge روی `main` می‌شوند (فقط سطح `LOW` با هشدار مجاز به مرج است).
- **خطای کاذب (False Positive):** بدون Bypass دستی؛ ثبت ایشوی مکتوب با تمپلیت `False Positive` در همین مخزن جهت اصلاح و ارتقای پایدار قوانین مرکزی.

---
**Maintained by:** Hossein Qadiri (`@hosseinqadiri`) — CEO & Co-Founder, MetaRang (`iranpsc`)
