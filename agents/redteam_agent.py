"""
MetaRang Context-Aware AI Red Team Agent (V1.0)
- Primary Model: gemini-2.5-flash | Fallback Model: gemini-2.5-pro
- Handles HTTP 429 / Quota Exhaustion with Fail-Closed + Bilingual Issue Alert (`ai-quota-exhausted`)
- Consolidates findings into a single Bilingual Issue (`security` label) for automatic Bale notification
- Deduplicates issues per PR and auto-closes when CRITICAL/HIGH/MEDIUM findings are resolved
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

from context_collector import collect_sensitive_context, get_pr_diff

BLOCKING_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM"}


class QuotaExhaustedError(Exception):
    """Raised when Gemini API returns HTTP 429 or RESOURCE_EXHAUSTED."""


def load_prompts(engine_path: Path, primary_stack: str) -> str:
    prompts_dir = engine_path / "agents" / "prompts"
    core = (prompts_dir / "core_redteam.md").read_text(encoding="utf-8")
    stack_map = {
        "go": "go_pentester.md",
        "nextjs": "nextjs_pentester.md",
        "laravel": "laravel_pentester.md",
        "solidity": "solidity_pentester.md",
        "unity": "unity_csharp_pentester.md",
    }
    stack_file = stack_map.get(primary_stack)
    if stack_file and (prompts_dir / stack_file).exists():
        stack_prompt = (prompts_dir / stack_file).read_text(encoding="utf-8")
        return f"{core}\n\n{stack_prompt}"
    return core


def call_gemini(api_key: str, model: str, system_prompt: str, user_payload: str) -> dict:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    body = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_payload}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="ignore")
        if exc.code == 429 or "RESOURCE_EXHAUSTED" in err_body or "quota" in err_body.lower():
            raise QuotaExhaustedError(f"Model `{model}` hit HTTP {exc.code}: {err_body[:300]}") from exc
        raise RuntimeError(f"Gemini API error ({model}, HTTP {exc.code}): {err_body[:400]}") from exc

    try:
        text = data["candidates"][0]["content"]["parts"][0]["text"]
        return json.loads(text)
    except (KeyError, IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Unexpected Gemini JSON output from `{model}`: {str(data)[:400]}") from exc


def gh_api(method: str, path: str, token: str, payload: dict | None = None):
    url = f"https://api.github.com{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
        method=method,
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def find_existing_pr_issue(repo: str, pr_number: str, token: str) -> dict | None:
    issues = gh_api("GET", f"/repos/{repo}/issues?state=open&labels=security&per_page=100", token)
    marker = f"[Security Gate] PR #{pr_number}:"
    for issue in issues:
        if "pull_request" not in issue and issue.get("title", "").startswith(marker):
            return issue
    return None


def upsert_security_issue(repo: str, pr_number: str, title: str, body: str, labels: list[str], token: str):
    existing = find_existing_pr_issue(repo, pr_number, token)
    if existing:
        issue_num = existing["number"]
        gh_api("PATCH", f"/repos/{repo}/issues/{issue_num}", token, {
            "title": title,
            "body": body,
            "labels": labels,
        })
        print(f"Updated existing Security Gate Issue #{issue_num}")
    else:
        created = gh_api("POST", f"/repos/{repo}/issues", token, {
            "title": title,
            "body": body,
            "labels": labels,
        })
        print(f"Created new Security Gate Issue #{created.get('number')}")


def close_pr_issue_if_open(repo: str, pr_number: str, token: str, model_used: str):
    existing = find_existing_pr_issue(repo, pr_number, token)
    if existing:
        issue_num = existing["number"]
        gh_api("POST", f"/repos/{repo}/issues/{issue_num}/comments", token, {
            "body": (
                f"✅ **تمامی آسیب‌پذیری‌های مسدودکننده (Critical/High/Medium) برطرف شدند.**\n"
                f"بررسی مجدد توسط ایجنت امنیتی (`{model_used}`) با موفقیت انجام شد و این ایشو به‌صورت خودکار بسته می‌شود.\n\n"
                f"---\nAll blocking findings have been resolved on PR #{pr_number}. Auto-closing issue."
            )
        })
        gh_api("PATCH", f"/repos/{repo}/issues/{issue_num}", token, {"state": "closed"})
        print(f"Auto-closed resolved Security Gate Issue #{issue_num}")


def format_bilingual_report(pr_number: str, pr_title: str, model_used: str, result: dict, blocking: list[dict]) -> str:
    findings = result.get("findings", [])
    summary_fa = result.get("summary_fa", "بررسی امنیتی انجام شد.")
    summary_en = result.get("summary_en", "Security audit completed.")
    status_fa = "⛔ **ادغام قفل شد (Merge Blocked)** — وجود آسیب‌پذیری در سطوح Critical / High / Medium" if blocking else "⚠️ **مجاز به ادغام (هشدار سطح Low)**"

    lines = [
        f"## 🛡️ گزارش دروازه امنیتی متارنگ (PR #{pr_number})",
        f"**عنوان PR:** {pr_title}",
        f"**وضعیت دروازه:** {status_fa}",
        f"**مدل تحلیل‌گر:** `{model_used}`",
        f"**تعداد کل یافته‌ها:** {len(findings)} (تعداد مسدودکننده: {len(blocking)})",
        "",
        "### خلاصه مدیریتی (فارسی)",
        summary_fa,
        "",
        "---",
        "### Technical Audit Summary (English)",
        summary_en,
        "",
        "### Detailed Findings",
    ]

    for idx, f in enumerate(findings, 1):
        sev = str(f.get("severity", "MEDIUM")).upper()
        lines.extend([
            f"#### {idx}. `[{sev}]` {f.get('title', 'Security Finding')} — {f.get('title_fa', '')}",
            f"- **File:** `{f.get('file_path', 'unknown')}` (Line `{f.get('line_number', '-')}`)",
            f"- **Attack Scenario:** {f.get('attack_scenario', 'N/A')}",
            f"- **Remediation:** {f.get('remediation', 'N/A')}",
            "",
        ])

    lines.extend([
        "---",
        "> **خطای کاذب (False Positive)؟** لطفاً با استفاده از تمپلیت استاندارد در مخزن `iranpsc/Metaverse-Rang-Security-Gate` ایشو ثبت کنید."
    ])
    return "\n".join(lines)


def main():
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    gh_token = os.getenv("GITHUB_TOKEN", "").strip()
    repo = os.getenv("REPO", "").strip()
    pr_number = os.getenv("PR_NUMBER", "").strip()
    pr_title = os.getenv("PR_TITLE", "").strip()
    base_ref = os.getenv("BASE_REF", "main").strip()
    primary_stack = os.getenv("PRIMARY_STACK", "generic").strip()
    primary_model = os.getenv("GEMINI_PRIMARY_MODEL", "gemini-2.5-flash").strip()
    fallback_model = os.getenv("GEMINI_FALLBACK_MODEL", "gemini-2.5-pro").strip()
    engine_path = Path(os.getenv("GATE_ENGINE_PATH", "gate-engine"))
    target_path = Path(os.getenv("TARGET_REPO_PATH", "target-repo"))

    if not api_key:
        print("::error::GEMINI_API_KEY secret is missing. Failing closed.")
        sys.exit(1)

    diff_text, changed_files = get_pr_diff(target_path, base_ref)
    if not diff_text.strip():
        print("Empty PR diff detected. Passing AI Red Team check.")
        sys.exit(0)

    context_text = collect_sensitive_context(target_path, changed_files)
    system_prompt = load_prompts(engine_path, primary_stack)
    user_payload = (
        f"## Pull Request #{pr_number}: {pr_title}\n"
        f"Changed Files: {', '.join(changed_files)}\n\n"
        f"## Git Diff\n```diff\n{diff_text}\n```\n\n"
        f"## Related Security-Critical Context Files\n{context_text}"
    )

    result = None
    model_used = primary_model
    quota_errors = []

    for candidate in [primary_model, fallback_model]:
        try:
            print(f"Running Context-Aware Red Team analysis with `{candidate}`...")
            result = call_gemini(api_key, candidate, system_prompt, user_payload)
            model_used = candidate
            break
        except QuotaExhaustedError as qerr:
            print(f"::warning::{qerr}")
            quota_errors.append(str(qerr))

    if result is None:
        reason_detail = "\n".join(f"- {e}" for e in quota_errors)
        issue_title = f"[Security Gate] PR #{pr_number}: AI Quota Exhausted (Merge Locked)"
        issue_body = (
            f"## ⚠️ توقف بررسی امنیتی به دلیل محدودیت سهمیه Gemini API\n\n"
            f"**وضعیت دروازه:** ⛔ **ادغام قفل ماند (Fail-Closed)**\n"
            f"**دلیل توقف:** سهمیه یا محدودیت نرخ (HTTP 429 / Quota Exhausted) هر دو مدل اصلی (`{primary_model}`) و جایگزین (`{fallback_model}`) به اتمام رسیده است.\n\n"
            f"### اقدام مورد نیاز:\n"
            f"1. پس از ریست شدن سهمیه روزانه یا شارژ/جایگزینی `GEMINI_API_KEY` در Secrets سازمان، در صفحه Actions این PR گزینه **Re-run failed jobs** را بزنید تا بررسی بدون تکرار اسکنرهای قبلی ادامه یابد.\n"
            f"2. در شرایط اضطراری، مالک مخزن (`@hosseinqadiri`) می‌تواند از طریق `configs/gate-status.json` کلید توقف اضطراری را فعال کند.\n\n"
            f"---\n### Technical Error Details\n{reason_detail}"
        )
        if gh_token and repo and pr_number:
            upsert_security_issue(repo, pr_number, issue_title, issue_body, ["security", "ai-quota-exhausted"], gh_token)
        print("::error::Both Gemini primary and fallback models exhausted quota. Failing closed.")
        sys.exit(1)

    findings = result.get("findings", [])
    blocking = [f for f in findings if str(f.get("severity", "")).upper() in BLOCKING_SEVERITIES]

    if blocking:
        issue_title = f"[Security Gate] PR #{pr_number}: {len(blocking)} Blocking Security Finding(s)"
        issue_body = format_bilingual_report(pr_number, pr_title, model_used, result, blocking)
        if gh_token and repo and pr_number:
            upsert_security_issue(repo, pr_number, issue_title, issue_body, ["security"], gh_token)
        print(f"::error::AI Red Team found {len(blocking)} blocking findings (Critical/High/Medium). Merge is locked.")
        sys.exit(1)

    if gh_token and repo and pr_number:
        close_pr_issue_if_open(repo, pr_number, gh_token, model_used)
    print(f"AI Red Team Review passed cleanly using `{model_used}` (Total non-blocking LOW findings: {len(findings)}).")
    sys.exit(0)


if __name__ == "__main__":
    main()
