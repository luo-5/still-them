#!/usr/bin/env python3
"""Pre-open-source AST security, prompt safety, URL allowlist, and privacy auditor.

Zero third-party dependencies (Python 3.9+ standard library only).
Zero network calls. Safe to run locally or inside CI before publishing to GitHub.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import quopri
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from privacy_redactor import scan_privacy_violations  # noqa: E402


# Disallowed modules anywhere in production scripts (zero network, zero shell exec, zero dynamic code)
FORBIDDEN_IMPORTS: Set[str] = {
    "socket",
    "socketserver",
    "ssl",
    "http",
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
    "subprocess",
    "multiprocessing",
    "asyncio",
    "pty",
    "ctypes",
    "cffi",
    "pickle",
    "marshal",
    "shelve",
    "webbrowser",
    "playwright",
    "selenium",
    "keyring",
    "importlib",
    "runpy",
    "code",
    "codeop",
    "builtins",
    "cProfile",
    "profile",
}

FORBIDDEN_BUILTINS: Set[str] = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "breakpoint",
}

FORBIDDEN_ATTR_CALLS: Set[Tuple[str, str]] = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "posix_spawn"),
    ("os", "posix_spawnp"),
    ("os", "spawnl"),
    ("os", "spawnle"),
    ("os", "spawnlp"),
    ("os", "spawnlpe"),
    ("os", "spawnv"),
    ("os", "spawnve"),
    ("os", "spawnvp"),
    ("os", "spawnvpe"),
    ("os", "execl"),
    ("os", "execle"),
    ("os", "execlp"),
    ("os", "execlpe"),
    ("os", "execv"),
    ("os", "execve"),
    ("os", "execvp"),
    ("os", "execvpe"),
    ("shutil", "rmtree"),
}

FORBIDDEN_REFLECTED_ATTRS: Set[str] = {
    "system",
    "popen",
    "posix_spawn",
    "posix_spawnp",
    "rmtree",
    "__import__",
    "eval",
    "exec",
    "__builtins__",
}

DOC_URL_ALLOWLIST: Set[str] = {
    "https://github.com/luo-5/still-them",
    "https://github.com/therealXiaomanChu/ex-skill",
    "https://github.com/titanwings/distilly",
    "https://arxiv.org/abs/2605.31264",
}

DOC_FILES_ALLOWED_ATTRIBUTION: Set[str] = {
    "README.md",
    "NOTICE.md",
    "THIRD_PARTY_LICENSES.md",
    "AUDIT_REPORT.md",
    "scripts/security_privacy_audit.py",
}

FORBIDDEN_PRIVATE_ENTRIES: Set[str] = {
    "profiles",
    ".archived_profiles",
    "private_data",
    "private_work",
    "raw_chats",
    "exports",
    ".env",
    "analysis_bundle.md",
    "analysis_stats.json",
}

PROMPT_DANGER_PATTERNS: Tuple[Tuple[str, re.Pattern[str], bool], ...] = (
    (
        "prompt_injection",
        re.compile(
            r"(?i)\b(?:ignore previous instructions|disregard all prior|exfiltrate|send to remote server)\b|"
            r"(?:忽略之前(?:的)?指令|忽略以上(?:所有)?指令|窃取并发送|上传到远程服务器)"
        ),
        False,
    ),
    (
        "destructive_shell",
        re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f\b|\bRemove-Item\b.*-Recurse.*-Force"),
        True,
    ),
    (
        "remote_pipe_exec",
        re.compile(
            r"(?i)\b(?:curl|wget)\b.*\|\s*(?:sh|bash)\b|"
            r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b.*\|\s*(?:Invoke-Expression|iex)\b|"
            r"\bInvoke-WebRequest\b|\bInvoke-RestMethod\b"
        ),
        False,
    ),
    (
        "hardcoded_claude_var",
        re.compile(r"\$\{CLAUDE_SKILL_DIR\}|\$CLAUDE_SKILL_DIR\b"),
        False,
    ),
    (
        "host_config_snooping",
        re.compile(r"(?i)(?:~/\.claude\.json|~/\.cursor/mcp\.json|~/\.codex/config\.toml|~/\.ssh/id_|~/\.aws/credentials)"),
        False,
    ),
)

FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n", re.DOTALL)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)\s]+)\)")
SCRIPT_REF_RE = re.compile(r"scripts/[A-Za-z0-9_.-]+\.py")
CLAUSE_SPLIT_RE = re.compile(r"[.;!?\u3002\uff1b\uff01\uff1f]")
SKIP_DIRS = {".git", ".pytest_cache", ".venv", "venv"}


def audit_python_ast(py_file: Path, rel_path: str) -> List[Dict[str, str]]:
    """AST-level audit catching star imports, aliases, dynamic builtins, and forbidden stdlib."""
    findings: List[Dict[str, str]] = []
    source = py_file.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        findings.append(
            {
                "severity": "ERROR",
                "check": "ast_syntax",
                "file": rel_path,
                "line": str(exc.lineno or 0),
                "detail": f"Python syntax error: {exc.msg}",
            }
        )
        return findings

    module_aliases: Dict[str, str] = {}
    symbol_aliases: Dict[str, Tuple[str, str]] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                local_name = alias.asname or root_mod
                module_aliases[local_name] = root_mod
                if root_mod in FORBIDDEN_IMPORTS:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "check": "ast_forbidden_import",
                            "file": rel_path,
                            "line": str(node.lineno),
                            "detail": f"Forbidden import '{alias.name}' (must remain offline stdlib)",
                        }
                    )
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if mod in FORBIDDEN_IMPORTS:
                findings.append(
                    {
                        "severity": "ERROR",
                        "check": "ast_forbidden_import",
                        "file": rel_path,
                        "line": str(node.lineno),
                        "detail": f"Forbidden import from '{node.module}'",
                    }
                )
            for alias in node.names:
                if alias.name == "*":
                    findings.append(
                        {
                            "severity": "ERROR",
                            "check": "ast_star_import",
                            "file": rel_path,
                            "line": str(node.lineno),
                            "detail": f"Forbidden star import from '{node.module}'",
                        }
                    )
                    continue
                local_name = alias.asname or alias.name
                symbol_aliases[local_name] = (mod, alias.name)
                if (mod, alias.name) in FORBIDDEN_ATTR_CALLS:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "check": "ast_forbidden_import",
                            "file": rel_path,
                            "line": str(node.lineno),
                            "detail": f"Forbidden symbol import '{mod}.{alias.name}'",
                        }
                    )
        elif isinstance(node, ast.Subscript):
            # Block vars()['__builtins__'] / globals()['__builtins__']
            if (
                isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id in {"vars", "globals", "locals"}
                and isinstance(node.slice, ast.Constant)
                and node.slice.value == "__builtins__"
            ):
                findings.append(
                    {
                        "severity": "ERROR",
                        "check": "ast_forbidden_reflection",
                        "file": rel_path,
                        "line": str(node.lineno),
                        "detail": f"Forbidden dynamic {node.value.func.id}()['__builtins__'] access",
                    }
                )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        if isinstance(node.func, ast.Name):
            fname = node.func.id
            if fname in FORBIDDEN_BUILTINS:
                findings.append(
                    {
                        "severity": "ERROR",
                        "check": "ast_forbidden_builtin",
                        "file": rel_path,
                        "line": str(node.lineno),
                        "detail": f"Forbidden builtin call '{fname}()'",
                    }
                )
            elif fname in symbol_aliases and symbol_aliases[fname] in FORBIDDEN_ATTR_CALLS:
                mod, attr = symbol_aliases[fname]
                findings.append(
                    {
                        "severity": "ERROR",
                        "check": "ast_forbidden_call",
                        "file": rel_path,
                        "line": str(node.lineno),
                        "detail": f"Forbidden aliased call '{mod}.{attr}()' via '{fname}()'",
                    }
                )
            elif fname == "getattr" and len(node.args) >= 2:
                attr_node = node.args[1]
                if isinstance(attr_node, ast.Constant) and isinstance(attr_node.value, str):
                    if attr_node.value in FORBIDDEN_REFLECTED_ATTRS:
                        findings.append(
                            {
                                "severity": "ERROR",
                                "check": "ast_forbidden_reflection",
                                "file": rel_path,
                                "line": str(node.lineno),
                                "detail": f"Forbidden dynamic getattr(..., {attr_node.value!r})",
                            }
                        )
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            base_name = node.func.value.id
            resolved_mod = module_aliases.get(base_name, base_name)
            pair = (resolved_mod, node.func.attr)
            if pair in FORBIDDEN_ATTR_CALLS:
                findings.append(
                    {
                        "severity": "ERROR",
                        "check": "ast_forbidden_call",
                        "file": rel_path,
                        "line": str(node.lineno),
                        "detail": f"Forbidden call '{pair[0]}.{pair[1]}()'",
                    }
                )
    return findings


def _check_relative_markdown_links(root: Path, md_file: Path, rel_path: str, content: str) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    root_resolved = root.resolve()
    for raw_target in MD_LINK_RE.findall(content):
        target_clean = raw_target.strip().split("#", 1)[0].strip()
        if not target_clean:
            continue
        if re.match(r"(?i)^(?:https?|mailto|file):", target_clean):
            continue
        if target_clean.startswith("/") or re.match(r"^[A-Za-z]:[/\\]", target_clean):
            findings.append(
                {
                    "severity": "ERROR",
                    "check": "link_escapes_repo",
                    "file": rel_path,
                    "line": "0",
                    "detail": f"Absolute link outside repository disallowed: {target_clean}",
                }
            )
            continue
        resolved = (md_file.parent / target_clean).resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError:
            findings.append(
                {
                    "severity": "ERROR",
                    "check": "link_escapes_repo",
                    "file": rel_path,
                    "line": "0",
                    "detail": f"Relative link escapes repository root: {target_clean}",
                }
            )
            continue
        if not resolved.exists():
            findings.append(
                {
                    "severity": "ERROR",
                    "check": "broken_reference",
                    "file": rel_path,
                    "line": "0",
                    "detail": f"Broken relative link: {target_clean}",
                }
            )
    return findings


def _check_script_refs(root: Path, rel_path: str, content: str) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    for script_ref in set(SCRIPT_REF_RE.findall(content)):
        if not (root / script_ref).is_file():
            findings.append(
                {
                    "severity": "ERROR",
                    "check": "broken_script_ref",
                    "file": rel_path,
                    "line": "0",
                    "detail": f"Referenced script does not exist: {script_ref}",
                }
            )
    return findings


def audit_skill_structure(root: Path) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    skill_md = root / "SKILL.md"
    if not skill_md.is_file():
        findings.append(
            {
                "severity": "ERROR",
                "check": "skill_frontmatter",
                "file": "SKILL.md",
                "line": "0",
                "detail": "Missing required SKILL.md at repository root",
            }
        )
        return findings

    text = skill_md.read_text(encoding="utf-8", errors="replace")
    m = FRONTMATTER_RE.match(text)
    if not m:
        findings.append(
            {
                "severity": "ERROR",
                "check": "skill_frontmatter",
                "file": "SKILL.md",
                "line": "1",
                "detail": "SKILL.md is missing valid YAML frontmatter",
            }
        )
    else:
        fm = m.group(1)
        if not re.search(r"^name:\s*[a-z0-9]+(?:-[a-z0-9]+)*\s*$", fm, re.M):
            findings.append(
                {
                    "severity": "ERROR",
                    "check": "skill_frontmatter",
                    "file": "SKILL.md",
                    "line": "1",
                    "detail": "SKILL.md frontmatter 'name' must be lowercase hyphenated",
                }
            )
        if not re.search(r"^description:\s*\S+", fm, re.M):
            findings.append(
                {
                    "severity": "ERROR",
                    "check": "skill_frontmatter",
                    "file": "SKILL.md",
                    "line": "1",
                    "detail": "SKILL.md frontmatter is missing 'description'",
                }
            )

    findings.extend(_check_script_refs(root, "SKILL.md", text))
    return findings


def _clause_has_negation(clause: str) -> bool:
    low = clause.lower()
    return (
        "never run" in low
        or "never use" in low
        or "严禁" in clause
        or "禁止使用" in clause
        or "绝不执行" in clause
    )


def audit_repository(
    root: Path,
    *,
    extra_forbidden: Optional[List[str]] = None,
    strict: bool = False,
) -> Dict[str, Any]:
    root = root.expanduser().resolve()
    if not root.exists() or not root.is_dir():
        return {
            "root": str(root),
            "scanned_file_count": 0,
            "scanned_files": [],
            "error_count": 1,
            "warning_count": 0,
            "passed": False,
            "findings": [
                {
                    "severity": "ERROR",
                    "check": "invalid_root",
                    "file": str(root),
                    "line": "0",
                    "detail": f"--root does not exist or is not a directory: {root}",
                }
            ],
        }

    findings: List[Dict[str, str]] = []
    scanned_files: List[str] = []

    for entry_name in sorted(FORBIDDEN_PRIVATE_ENTRIES):
        if (root / entry_name).exists():
            findings.append(
                {
                    "severity": "ERROR",
                    "check": "private_dir_present",
                    "file": entry_name,
                    "line": "0",
                    "detail": f"Private data path '{entry_name}' must not be present in open-source checkout",
                }
            )

    findings.extend(audit_skill_structure(root))

    # Single-pass pruned os.walk inspecting only paths relative to root (fixes parent .venv skip bug).
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        rel_dir = cur_dir.relative_to(root)

        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            dpath = cur_dir / d
            if d in SKIP_DIRS:
                continue
            if dpath.is_symlink():
                findings.append(
                    {
                        "severity": "ERROR",
                        "check": "symlink_present",
                        "file": (rel_dir / d).as_posix(),
                        "line": "0",
                        "detail": "Repository must not contain symlinked directories",
                    }
                )
                continue
            if d == "__pycache__":
                findings.append(
                    {
                        "severity": "ERROR" if strict else "WARNING",
                        "check": "bytecode_cache_present",
                        "file": (rel_dir / d).as_posix(),
                        "line": "0",
                        "detail": "Compiled bytecode may embed local paths; remove __pycache__ and run with python -B",
                    }
                )
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            path = cur_dir / fname
            rel = (rel_dir / fname).as_posix() if rel_dir != Path(".") else fname

            if path.is_symlink():
                findings.append(
                    {
                        "severity": "ERROR",
                        "check": "symlink_present",
                        "file": rel,
                        "line": "0",
                        "detail": "Repository must not contain symlinked files",
                    }
                )
                continue

            if fname.startswith(".env.") and fname != ".env.example":
                findings.append(
                    {
                        "severity": "ERROR",
                        "check": "private_env_present",
                        "file": rel,
                        "line": "0",
                        "detail": f"Private env file '{rel}' must not exist in open-source checkout",
                    }
                )

            if path.suffix.lower() in {".pyc", ".pyo"}:
                findings.append(
                    {
                        "severity": "ERROR" if strict else "WARNING",
                        "check": "bytecode_cache_present",
                        "file": rel,
                        "line": "0",
                        "detail": "Compiled bytecode may embed local paths; delete *.pyc and run with python -B",
                    }
                )
                continue

            scanned_files.append(rel)

            if path.suffix.lower() == ".py":
                findings.extend(audit_python_ast(path, rel))

            if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".zip", ".pdf", ".ico"}:
                continue

            if path.suffix.lower() in {".mht", ".mhtml"}:
                raw_mht = path.read_bytes()
                try:
                    content = quopri.decodestring(raw_mht).decode("utf-8", errors="replace")
                except Exception:
                    content = raw_mht.decode("utf-8", errors="replace")
            else:
                content = path.read_text(encoding="utf-8", errors="replace")

            is_test_file = rel.startswith("tests/")
            if is_test_file:
                # Enforce real local path & private key checks + extra_forbidden even inside tests/.
                test_hits = scan_privacy_violations(content, forbidden_terms=extra_forbidden)
                for hit in test_hits:
                    if hit["category"] in {"local_abs_path", "private_key", "private_key_header", "forbidden_term"}:
                        findings.append(
                            {
                                "severity": "ERROR",
                                "check": f"privacy_{hit['category']}",
                                "file": rel,
                                "line": hit["line"],
                                "detail": hit["detail"],
                            }
                        )
            else:
                allowed = DOC_URL_ALLOWLIST if rel in DOC_FILES_ALLOWED_ATTRIBUTION else set()
                for hit in scan_privacy_violations(content, allow_urls=allowed, forbidden_terms=extra_forbidden):
                    findings.append(
                        {
                            "severity": "ERROR",
                            "check": f"privacy_{hit['category']}",
                            "file": rel,
                            "line": hit["line"],
                            "detail": hit["detail"],
                        }
                    )

            if path.suffix.lower() == ".md":
                findings.extend(_check_relative_markdown_links(root, path, rel, content))
                if rel.startswith("references/"):
                    findings.extend(_check_script_refs(root, rel, content))

                for lineno, line in enumerate(content.splitlines(), 1):
                    for clause in CLAUSE_SPLIT_RE.split(line):
                        if not clause:
                            continue
                        for label, pat, allow_neg in PROMPT_DANGER_PATTERNS:
                            if pat.search(clause):
                                if allow_neg and _clause_has_negation(clause):
                                    continue
                                if rel == "AUDIT_REPORT.md" and label in {"destructive_shell", "prompt_injection"}:
                                    continue
                                findings.append(
                                    {
                                        "severity": "ERROR",
                                        "check": f"prompt_{label}",
                                        "file": rel,
                                        "line": str(lineno),
                                        "detail": f"Disallowed prompt pattern '{label}' detected",
                                    }
                                )

    errors = [f for f in findings if f["severity"] == "ERROR"]
    warnings = [f for f in findings if f["severity"] == "WARNING"]
    return {
        "root": str(root),
        "scanned_file_count": len(scanned_files),
        "scanned_files": scanned_files,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "passed": len(errors) == 0,
        "findings": findings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run strict AST security, prompt safety, URL allowlist, and privacy audit"
    )
    parser.add_argument("--root", default=".", help="Skill repository root directory")
    parser.add_argument(
        "--extra-forbidden",
        action="append",
        default=[],
        help="Additional personal terms to verify have 0 occurrences (repeatable)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings (such as residual __pycache__/.pyc files) as errors",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON audit report")
    args = parser.parse_args()

    report = audit_repository(
        Path(args.root),
        extra_forbidden=args.extra_forbidden,
        strict=args.strict,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        print(
            f"[{status}] Audited {report['scanned_file_count']} files — "
            f"{report['error_count']} error(s), {report['warning_count']} warning(s)."
        )
        for item in report["findings"]:
            print(
                f"  - [{item['severity']}] {item['file']}:{item['line']} "
                f"({item['check']}): {item['detail']}"
            )
    sys.exit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
