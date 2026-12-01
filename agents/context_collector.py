"""
Context Collector for MetaRang Context-Aware AI Red Team Agent.
Extracts the PR git diff and automatically attaches related security-critical files
(Auth, Middleware, RBAC, Policies, Routers, Smart Contract Access Control).
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

SENSITIVE_KEYWORDS = (
    "auth", "middleware", "jwt", "rbac", "policy", "policies",
    "permission", "guard", "session", "token", "wallet", "payment",
    "admin", "router", "routes", "interceptor", "access"
)
ALLOWED_EXTS = {".go", ".ts", ".tsx", ".js", ".jsx", ".php", ".sol", ".cs", ".py"}
MAX_DIFF_CHARS = 45000
MAX_CONTEXT_FILES = 6
MAX_FILE_CHARS = 4000


def get_pr_diff(repo_path: Path, base_ref: str) -> tuple[str, list[str]]:
    """Returns (diff_text, list_of_changed_files)."""
    diff_cmd = ["git", "diff", f"origin/{base_ref}...HEAD"]
    files_cmd = ["git", "diff", "--name-only", f"origin/{base_ref}...HEAD"]

    diff_res = subprocess.run(
        diff_cmd, cwd=repo_path, capture_output=True, text=True, check=False
    )
    files_res = subprocess.run(
        files_cmd, cwd=repo_path, capture_output=True, text=True, check=False
    )

    diff_text = diff_res.stdout or ""
    if len(diff_text) > MAX_DIFF_CHARS:
        diff_text = diff_text[:MAX_DIFF_CHARS] + "\n\n[... DIFF TRUNCATED FOR TOKEN BUDGET ...]"

    changed_files = [f.strip() for f in (files_res.stdout or "").splitlines() if f.strip()]
    return diff_text, changed_files


def collect_sensitive_context(repo_path: Path, changed_files: list[str]) -> str:
    """Finds and reads security-critical files related to the repository for deeper Red Team context."""
    candidates: list[Path] = []
    changed_set = {str(Path(f)) for f in changed_files}

    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [
            d for d in dirs
            if d not in {".git", "node_modules", "vendor", ".next", "dist", "build", "out", ".metarang-gate"}
        ]
        for fname in files:
            fpath = Path(root) / fname
            if fpath.suffix.lower() not in ALLOWED_EXTS:
                continue
            rel = str(fpath.relative_to(repo_path))
            if rel in changed_set:
                continue
            lower_rel = rel.lower()
            if any(k in lower_rel for k in SENSITIVE_KEYWORDS):
                candidates.append(fpath)

    candidates.sort(key=lambda p: len(str(p)))
    selected = candidates[:MAX_CONTEXT_FILES]

    blocks = []
    for fpath in selected:
        try:
            rel = fpath.relative_to(repo_path)
            content = fpath.read_text(encoding="utf-8", errors="ignore")
            if len(content) > MAX_FILE_CHARS:
                content = content[:MAX_FILE_CHARS] + "\n// [... TRUNCATED ...]"
            blocks.append(f"### Context File: `{rel}`\n```\n{content}\n```")
        except OSError:
            continue

    return "\n\n".join(blocks)
