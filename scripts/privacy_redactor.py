#!/usr/bin/env python3
"""Zero-dependency local privacy redactor and leak detector.

Uses Python standard library only. Makes zero network calls.
Designed to scrub URLs, secrets, and personal identifiers (PII) from chat logs
before LLM analysis, and to gate generated persona exports against leaks.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from version_manager import atomic_write_text, read_text_auto  # noqa: E402


# Characters that immediately terminate a URL/URI in mixed Chinese/English chat text
_URL_STOP = r"\s\"'<>`\)\uff09\u3002\uff0c\uff1b\uff01\uff1f\u3001\uff1a\u3010\u3011\u300a\u300b\u201c\u201d\u2018\u2019\u4e00-\u9fff"
_URL_BODY = rf"(?:\[[0-9A-Fa-f:]+\]|[^{_URL_STOP}\]])+"

_TLD_LIST = (
    "com|cn|net|org|io|me|tv|cc|co|app|dev|ai|xyz|top|vip|info|biz|site|online|link|icu|shop|club|"
    "gg|ly|be|to|uk|jp|hk|tw|edu|gov|cloud|tech|pro|im|la|sx|bz|store|fun|click|ltd|pub|"
    "xxx|adult|porn|sex"
)

# File extensions that represent local filenames (never flagged as bare domains unless URL syntax present)
SAFE_FILENAME_SUFFIXES = {
    ".md", ".py", ".js", ".ts", ".sh", ".so", ".json", ".txt", ".csv",
    ".html", ".htm", ".mht", ".mhtml", ".jpg", ".jpeg", ".png", ".gif",
    ".webp", ".mp4", ".wav", ".mp3", ".pdf", ".zip", ".yaml", ".yml", ".toml",
}

SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "proxy_or_db_uri",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9])"
            rf"(?:vless|vmess|trojan|tuic|ss|ssr|hysteria2?|wireguard|socks5h?|socks4a?|ssh|sftp|"
            rf"postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|ldaps?)"
            rf"://{_URL_BODY}"
        ),
    ),
    ("bearer_header", re.compile(r"(?i)(?<![A-Za-z0-9])Authorization\s*:\s*(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("openai_like_key", re.compile(r"(?<![A-Za-z0-9])(?:sk-(?:proj-)?|sk_live_)[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9])")),
    ("gitlab_token", re.compile(r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])")),
    ("hf_token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9])")),
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])")),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9])(?:AIza[0-9A-Za-z_-]{30,}|ya29\.[0-9A-Za-z_-]{20,})(?![A-Za-z0-9])")),
    (
        "jwt_token",
        re.compile(
            r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9])"
        ),
    ),
)

URL_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "http_url",
        re.compile(rf"(?i)(?:https?|ftps?|wss?|file|tg)://{_URL_BODY}"),
    ),
    (
        "magnet_or_mailto",
        re.compile(rf"(?i)(?<![A-Za-z0-9])(?:magnet:\?|mailto:){_URL_BODY}"),
    ),
    (
        "proto_relative_url",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9:/])//[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d{{1,5}})?(?:[/?#]{_URL_BODY})?"
        ),
    ),
    (
        "www_url",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9])www\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d{{1,5}})?(?:[/?#]{_URL_BODY})?"
        ),
    ),
    (
        "bare_domain",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9@._/-])"
            rf"(?:[A-Za-z0-9-]+\.)+(?:{_TLD_LIST})"
            rf"(?:\.[a-z]{{2}})?"
            rf"(?::\d{{1,5}})?"
            rf"(?:[/?#]{_URL_BODY})?"
            rf"(?![A-Za-z0-9_-])"
        ),
    ),
)

PII_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    (
        "email",
        re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"),
        "[EMAIL_REDACTED]",
    ),
    (
        "cn_id_card",
        re.compile(
            r"(?<!\d)(?:1[1-5]|2[1-3]|3[1-7]|4[1-6]|5[0-4]|6[1-5]|71|8[12])\d{4}"
            r"(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"
        ),
        "[ID_REDACTED]",
    ),
    (
        "cn_phone",
        re.compile(
            r"(?<!\d)(?:\+?86[-\s]?)?1[3-9]\d(?:[-\s]?\d{4}){2}(?!\d)"
        ),
        "[PHONE_REDACTED]",
    ),
    (
        "cn_landline",
        re.compile(r"(?<!\d)0(?:10|2\d|[3-9]\d{2})[-\s]\d{7,8}(?!\d)"),
        "[PHONE_REDACTED]",
    ),
    (
        "bank_card",
        re.compile(r"(?<!\d)(?:62|4\d|5[1-5])(?:[\s-]?\d){14,17}(?!\d)"),
        "[CARD_REDACTED]",
    ),
    (
        "ipv4",
        re.compile(
            r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?(?!\d)"
        ),
        "[IP_REDACTED]",
    ),
    (
        "ipv6",
        re.compile(
            r"(?i)(?<![A-Fa-f0-9:])"
            r"(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|"
            r"[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5}::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?|"
            r"::[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})"
            r"(?![A-Fa-f0-9:])"
        ),
        "[IP_REDACTED]",
    ),
    (
        "wechat_id",
        re.compile(r"(?i)(?<![A-Za-z0-9_-])wxid_[a-z0-9][a-z0-9_-]{5,}(?![A-Za-z0-9_-])"),
        "[WECHAT_ID_REDACTED]",
    ),
    (
        "local_abs_path",
        re.compile(
            r"(?i)(?:"
            r"[A-Za-z]:[/\\](?:Users|Documents and Settings)[/\\]"
            r"(?:[^\s\"'<>`|/\\\u3002\uff0c\uff1b\uff01\uff1f\u3001\uff1a\u3010\u3011]+(?: [^\s\"'<>`|/\\\u3002\uff0c\uff1b\uff01\uff1f\u3001\uff1a\u3010\u3011]+)?[/\\])+"
            r"[^\s\"'<>`|/\\\u3002\uff0c\uff1b\uff01\uff1f\u3001\uff1a\u3010\u3011]+|"
            r"[A-Za-z]:[/\\](?:Users|Documents and Settings)[/\\][^\s\"'<>`|\u3002\uff0c\uff1b\uff01\uff1f\u3001\uff1a\u3010\u3011]+|"
            r"(?<![A-Za-z0-9_])[A-Za-z]:\\(?:[^\s\"'<>`|/\\\u3002\uff0c\uff1b\uff01\uff1f\u3001\uff1a\u3010\u3011]+\\)+[^\s\"'<>`|/\\\u3002\uff0c\uff1b\uff01\uff1f\u3001\uff1a\u3010\u3011]+|"
            r"(?<![A-Za-z0-9:])/(?:Users|home|root|opt|tmp|mnt/[a-z])/[^\s\"'<>`|\u3002\uff0c\uff1b\uff01\uff1f\u3001\uff1a\u3010\u3011]+"
            r")"
        ),
        "[PATH_REDACTED]",
    ),
)

PLACEHOLDER_SPLIT_RE = re.compile(r"(\[[A-Z_]+_REDACTED\])")
_ALIAS_CACHE: Dict[Tuple[Tuple[str, str], ...], Tuple[re.Pattern[str], Dict[str, str], Dict[str, str]]] = {}

# Narrow safe filename contexts in bare_domain detection
_URL_HOST_PREFIX_RE = re.compile(r"(?i)^(?:https?|ftps?|wss?|file|tg)://|^//|^www\.")


def _normalize_for_detection(text: str) -> str:
    """Fold fullwidth digits and separators via NFKC so fullwidth PII cannot slip through."""
    return unicodedata.normalize("NFKC", text)


def _looks_like_safe_filename(match_text: str) -> bool:
    lower = match_text.lower()
    if any(ch in lower for ch in ("/", "?", "#", ":")) or lower.startswith("www."):
        return False
    return any(lower.endswith(ext) for ext in SAFE_FILENAME_SUFFIXES)


def _is_valid_bank_card(candidate: str) -> bool:
    digits = re.sub(r"\D", "", candidate)
    return 16 <= len(digits) <= 19


def _compile_alias_map(
    alias_map: Mapping[str, str],
) -> Optional[Tuple[re.Pattern[str], Dict[str, str], Dict[str, str]]]:
    entries = tuple(
        sorted(
            ((src, dst) for src, dst in alias_map.items() if src and src != dst),
            key=lambda kv: len(kv[0]),
            reverse=True,
        )
    )
    if not entries:
        return None
    cached = _ALIAS_CACHE.get(entries)
    if cached is not None:
        return cached

    pattern_parts: List[str] = []
    lookup: Dict[str, str] = {}
    ci_lookup: Dict[str, str] = {}
    for src, dst in entries:
        is_ascii = all(ord(ch) < 128 for ch in src)
        if is_ascii:
            ci_lookup[src.lower()] = dst
            pattern_parts.append(rf"(?i:(?<![A-Za-z0-9]){re.escape(src)}(?![A-Za-z0-9]))")
        elif len(src) == 1:
            lookup[src] = dst
            pattern_parts.append(rf"(?<![\u4e00-\u9fff]){re.escape(src)}(?![\u4e00-\u9fff])")
        else:
            lookup[src] = dst
            # Avoid replacing inside longer identical-prefix compound words only when surrounded by CJK
            # while still matching normal Chinese chat mentions (e.g. "树林里张三和小张").
            pattern_parts.append(re.escape(src))

    compiled = (re.compile("|".join(pattern_parts)), lookup, ci_lookup)
    if len(_ALIAS_CACHE) >= 32:
        _ALIAS_CACHE.clear()
    _ALIAS_CACHE[entries] = compiled
    return compiled


def _apply_alias_map_single_pass(text: str, alias_map: Mapping[str, str]) -> Tuple[str, int]:
    """Replace aliases in one pass while never mutating [A-Z_]+_REDACTED placeholders."""
    compiled = _compile_alias_map(alias_map)
    if compiled is None:
        return text, 0
    combined, lookup, ci_lookup = compiled
    replaced_count = 0

    def _sub(match: re.Match[str]) -> str:
        nonlocal replaced_count
        tok = match.group(0)
        if tok in lookup:
            replaced_count += 1
            return lookup[tok]
        low = tok.lower()
        if low in ci_lookup:
            replaced_count += 1
            return ci_lookup[low]
        return tok

    segments = PLACEHOLDER_SPLIT_RE.split(text)
    for idx in range(0, len(segments), 2):
        segments[idx] = combined.sub(_sub, segments[idx])
    return "".join(segments), replaced_count


def _safe_url_summary(token: str) -> str:
    """Return scheme://host/... without ever echoing userinfo, query tokens, or credentials."""
    m = re.match(r"(?i)^([a-z][a-z0-9+.-]*://)(?:[^/@?#]+@)?(\[[0-9a-f:]+\]|[^/?#:]+)", token)
    if m:
        return f"{m.group(1)}{m.group(2)}/..."
    if token.startswith("//"):
        m2 = re.match(r"^//(?:[^/@?#]+@)?(\[[0-9a-f:]+\]|[^/?#:]+)", token)
        if m2:
            return f"//{m2.group(1)}/..."
    return "[domain/url]"


def redact_text(
    text: str,
    *,
    alias_map: Optional[Mapping[str, str]] = None,
    redact_urls: bool = True,
    redact_pii: bool = True,
    redact_secrets: bool = True,
) -> Tuple[str, Dict[str, int]]:
    """Redact full URLs, secrets, PII (with NFKC folding for fullwidth digits), and aliases."""
    if not text:
        return "", {}

    counts: Dict[str, int] = {}
    result = text

    def _bump(key: str, n: int = 1) -> None:
        if n > 0:
            counts[key] = counts.get(key, 0) + n

    # 1. Fold fullwidth phone/bank/landline digits/separators on lines that may contain obfuscated PII
    if redact_pii:
        folded_lines: List[str] = []
        for ln in result.splitlines(keepends=True):
            if any("\uff01" <= ch <= "\uff5e" for ch in ln):
                nln = _normalize_for_detection(ln)
                if any(lbl in {"cn_phone", "cn_landline", "bank_card", "cn_id_card"} and pat.search(nln)
                       for lbl, pat, _ in PII_PATTERNS):
                    ln = nln
            folded_lines.append(ln)
        result = "".join(folded_lines)

    # 2. Redact full protocol URLs BEFORE secrets/email so embedded '@' or tokens never split a URL.
    if redact_secrets:
        # Private key blocks & proxy/DB URIs run first so credentials don't leave fragments.
        for label, pattern in SECRET_PATTERNS:
            if label in {"private_key", "private_key_header", "proxy_or_db_uri"}:
                result, n = pattern.subn("[SECRET_REDACTED]", result)
                _bump(label, n)

    if redact_urls:
        for label, pattern in URL_PATTERNS:
            if label in {"http_url", "magnet_or_mailto", "proto_relative_url", "www_url"}:
                result, n = pattern.subn("[URL_REDACTED]", result)
                _bump(label, n)

    if redact_secrets:
        for label, pattern in SECRET_PATTERNS:
            if label not in {"private_key", "private_key_header", "proxy_or_db_uri"}:
                result, n = pattern.subn("[SECRET_REDACTED]", result)
                _bump(label, n)

    if redact_pii:
        email_label, email_pat, email_rep = PII_PATTERNS[0]
        result, n = email_pat.subn(email_rep, result)
        _bump(email_label, n)

    if redact_urls:
        bare_label, bare_pat = URL_PATTERNS[-1]

        def _replace_domain(match: re.Match[str]) -> str:
            token = match.group(0)
            if _looks_like_safe_filename(token):
                return token
            _bump(bare_label, 1)
            return "[URL_REDACTED]"

        result = bare_pat.sub(_replace_domain, result)

    if redact_pii:
        for label, pattern, replacement in PII_PATTERNS[1:]:
            if label == "bank_card":
                def _replace_card(match: re.Match[str]) -> str:
                    if not _is_valid_bank_card(match.group(0)):
                        return match.group(0)
                    _bump(label, 1)
                    return replacement

                result = pattern.sub(_replace_card, result)
            else:
                result, n = pattern.subn(replacement, result)
                _bump(label, n)

    if alias_map:
        result, alias_n = _apply_alias_map_single_pass(result, alias_map)
        _bump("alias_replaced", alias_n)

    return result, counts


def _span_covered(span: Tuple[int, int], covered: List[Tuple[int, int]]) -> bool:
    s, e = span
    return any(cs <= s and e <= ce for cs, ce in covered)


def scan_privacy_violations(
    text: str,
    *,
    allow_urls: Optional[Set[str]] = None,
    forbidden_terms: Optional[List[str]] = None,
) -> List[Dict[str, str]]:
    """Detect unredacted secrets, URLs, PII, local paths, or forbidden terms.

    Never echoes raw credentials, userinfo, or query parameters in violation details.
    """
    violations: List[Dict[str, str]] = []
    allowed = {u.rstrip("/") for u in (allow_urls or set())}

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = _normalize_for_detection(raw_line) if any("\uff01" <= ch <= "\uff5e" for ch in raw_line) else raw_line
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                violations.append(
                    {
                        "category": label,
                        "line": str(lineno),
                        "detail": "Detected potential secret or credential pattern",
                    }
                )

        allowed_spans: List[Tuple[int, int]] = []
        reported_url_spans: List[Tuple[int, int]] = []
        for label, pattern in URL_PATTERNS:
            for match in pattern.finditer(line):
                span = match.span()
                if _span_covered(span, allowed_spans) or _span_covered(span, reported_url_spans):
                    continue
                token = match.group(0).rstrip(".,);:\uff09\u3002\uff0c\uff01\uff1f")
                if label == "bare_domain" and _looks_like_safe_filename(token):
                    continue
                if token.rstrip("/") in allowed:
                    allowed_spans.append(span)
                    continue
                reported_url_spans.append(span)
                violations.append(
                    {
                        "category": label,
                        "line": str(lineno),
                        "detail": f"Detected unredacted link/domain ({_safe_url_summary(token)})",
                    }
                )

        for label, pattern, _ in PII_PATTERNS:
            for match in pattern.finditer(line):
                if _span_covered(match.span(), allowed_spans):
                    continue
                sample = match.group(0)
                if label == "bank_card" and not _is_valid_bank_card(sample):
                    continue
                masked = sample[:2] + "***" + sample[-2:] if len(sample) > 5 else "***"
                violations.append(
                    {
                        "category": label,
                        "line": str(lineno),
                        "detail": f"Detected potential PII ({masked})",
                    }
                )

        if forbidden_terms:
            for term in forbidden_terms:
                if term and term in raw_line:
                    violations.append(
                        {
                            "category": "forbidden_term",
                            "line": str(lineno),
                            "detail": "Matched user-configured forbidden personal term",
                        }
                    )

    return violations


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Local-only privacy redaction and leak-scanning utility"
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_redact = sub.add_parser("redact", help="Redact sensitive data from a text file")
    p_redact.add_argument("--input", required=True, help="Input file path")
    p_redact.add_argument("--output", required=True, help="Output file path")
    p_redact.add_argument(
        "--replace",
        action="append",
        default=[],
        help="Optional name mapping in OLD=NEW form (can be repeated)",
    )

    p_scan = sub.add_parser("scan", help="Scan a file for unredacted secrets, PII, or URLs")
    p_scan.add_argument("--input", required=True, help="File path to scan")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")
    p_scan.add_argument(
        "--allow-url",
        action="append",
        default=[],
        help="Optional explicitly allowlisted URL (repeatable)",
    )

    args = parser.parse_args()

    try:
        if args.action == "redact":
            alias_map: Dict[str, str] = {}
            for item in args.replace:
                if "=" not in item:
                    parser.error(f"invalid --replace mapping (expected OLD=NEW): {item}")
                old, new = item.split("=", 1)
                alias_map[old] = new
            src = Path(args.input).expanduser()
            dst = Path(args.output).expanduser()
            if src.resolve() == dst.resolve():
                raise ValueError("--output must not overwrite --input")
            raw = read_text_auto(src, reject_symlink=True)
            cleaned, counts = redact_text(raw, alias_map=alias_map)
            atomic_write_text(dst.parent.resolve(), dst.resolve() if not dst.is_symlink() else dst, cleaned, private_mode=True)
            print(json.dumps({"output": str(dst), "redactions": counts}, ensure_ascii=False, indent=2))
            return

        target = Path(args.input).expanduser()
        content = read_text_auto(target, reject_symlink=True)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    findings = scan_privacy_violations(content, allow_urls=set(args.allow_url))
    if args.json:
        print(json.dumps({"file": str(target), "violations": findings}, ensure_ascii=False, indent=2))
    else:
        if not findings:
            print(f"OK: no privacy violations detected in {target}")
        else:
            print(f"FAIL: {len(findings)} potential privacy violation(s) in {target}:")
            for item in findings:
                print(f"  - L{item['line']} [{item['category']}] {item['detail']}")
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
