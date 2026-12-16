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
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Set, Tuple


# Characters that immediately terminate a URL/URI in mixed Chinese/English chat text
_URL_STOP = r"\s\"'<>`\]\)\uff09\u3002\uff0c\uff1b\uff01\uff1f\u3001\uff1a\u3010\u3011\u300a\u300b\u201c\u201d\u2018\u2019\u4e00-\u9fff"

_TLD_LIST = (
    "com|cn|net|org|io|me|tv|cc|co|app|dev|ai|xyz|top|vip|info|biz|site|online|link|icu|shop|club|"
    "gg|ly|be|to|uk|jp|hk|tw|edu|gov|cloud|so|sh|tech|pro|im|la|sx|bz|store|fun|click|ltd|pub|"
    "xxx|adult|porn|sex"
)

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
            rf"(?:vless|vmess|trojan|tuic|ss|ssr|hysteria2?|wireguard|socks5h?|socks4a?|ssh|sftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)"
            rf"://[^{_URL_STOP}]+"
        ),
    ),
    ("bearer_header", re.compile(r"(?i)(?<![A-Za-z0-9])Authorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/-]{12,}=*")),
    ("openai_like_key", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9])")),
    ("hf_token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9])")),
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])")),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{30,}(?![A-Za-z0-9])")),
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
        re.compile(rf"(?i)(?:https?|ftps?|wss?|file|tg)://[^{_URL_STOP}]+"),
    ),
    (
        "magnet_or_mailto",
        re.compile(rf"(?i)(?<![A-Za-z0-9])(?:magnet:\?|mailto:)[^{_URL_STOP}]+"),
    ),
    (
        "proto_relative_url",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9:/])//[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d{{1,5}})?(?:[/?#][^{_URL_STOP}]*)?"
        ),
    ),
    (
        "www_url",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9])www\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d{{1,5}})?(?:[/?#][^{_URL_STOP}]*)?"
        ),
    ),
    (
        "bare_domain",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9@._/-])"
            rf"(?:[A-Za-z0-9-]+\.)+(?:{_TLD_LIST})"
            rf"(?:\.[a-z]{{2}})?"
            rf"(?::\d{{1,5}})?"
            rf"(?:[/?#][^{_URL_STOP}]*)?"
            rf"(?![A-Za-z0-9_(-])"
        ),
    ),
)

# Fullwidth digits \uff10-\uff19 are also matched for Chinese phone numbers
_D = r"[0-9\uff10-\uff19]"
_D39 = r"[3-9\uff13-\uff19]"
_D1 = r"[1\uff11]"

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
            rf"(?<![0-9\uff10-\uff19])(?:\+?86[-\s]?)?{_D1}{_D39}{_D}(?:[-\s]?{_D}{{4}}){{2}}(?![0-9\uff10-\uff19])"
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
        re.compile(r"(?<![A-Za-z0-9_-])wxid_[a-z0-9][a-z0-9_-]{5,}(?![A-Za-z0-9_-])"),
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
            r"(?<![A-Za-z0-9:])/(?:Users|home)/[^\s\"'<>`|\u3002\uff0c\uff1b\uff01\uff1f\u3001\uff1a\u3010\u3011]+"
            r")"
        ),
        "[PATH_REDACTED]",
    ),
)

# Common safe filenames/extensions that should not be falsely treated as domains.
SAFE_FILENAME_SUFFIXES = {
    ".md",
    ".py",
    ".json",
    ".txt",
    ".csv",
    ".html",
    ".htm",
    ".mht",
    ".mhtml",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".mp4",
    ".wav",
    ".mp3",
    ".pdf",
    ".zip",
    ".yaml",
    ".yml",
    ".toml",
}


def _looks_like_safe_filename(match_text: str) -> bool:
    lower = match_text.lower()
    if any(ch in lower for ch in ("/", "?", "#", ":")) or lower.startswith("www."):
        return False
    for ext in SAFE_FILENAME_SUFFIXES:
        if lower.endswith(ext):
            return True
    return False


def _is_valid_bank_card(candidate: str) -> bool:
    digits = re.sub(r"\D", "", candidate)
    return 16 <= len(digits) <= 19


def _apply_alias_map_single_pass(text: str, alias_map: Mapping[str, str]) -> Tuple[str, int]:
    """Replace all aliases in a single regex pass to avoid chained pollution."""
    entries = sorted(
        ((src, dst) for src, dst in alias_map.items() if src and src != dst),
        key=lambda kv: len(kv[0]),
        reverse=True,
    )
    if not entries:
        return text, 0

    pattern_parts: List[str] = []
    lookup: Dict[str, str] = {}
    ci_lookup: Dict[str, str] = {}

    for src, dst in entries:
        is_ascii = all(ord(ch) < 128 for ch in src)
        if is_ascii:
            ci_lookup[src.lower()] = dst
            pattern_parts.append(rf"(?i:(?<![A-Za-z0-9]){re.escape(src)}(?![A-Za-z0-9]))")
        elif len(src) == 1:
            # Guard single-character CJK names against breaking ordinary words (e.g., 树林)
            lookup[src] = dst
            pattern_parts.append(rf"(?<![\u4e00-\u9fff]){re.escape(src)}(?![\u4e00-\u9fff])")
        else:
            lookup[src] = dst
            pattern_parts.append(re.escape(src))

    combined = re.compile("|".join(pattern_parts))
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

    return combined.sub(_sub, text), replaced_count


def redact_text(
    text: str,
    *,
    alias_map: Optional[Mapping[str, str]] = None,
    redact_urls: bool = True,
    redact_pii: bool = True,
    redact_secrets: bool = True,
) -> Tuple[str, Dict[str, int]]:
    """Redact secrets, URLs, PII, and optional custom names from text.

    Returns ``(redacted_text, replacement_counts)``.
    """
    if not text:
        return "", {}

    counts: Dict[str, int] = {}
    result = text

    def _bump(key: str, n: int = 1) -> None:
        if n > 0:
            counts[key] = counts.get(key, 0) + n

    if redact_secrets:
        for label, pattern in SECRET_PATTERNS:
            result, n = pattern.subn("[SECRET_REDACTED]", result)
            _bump(label, n)

    if redact_pii:
        # Redact email addresses before bare domains so addresses map cleanly to [EMAIL_REDACTED].
        email_label, email_pat, email_rep = PII_PATTERNS[0]
        result, n = email_pat.subn(email_rep, result)
        _bump(email_label, n)

    if redact_urls:
        for label, pattern in URL_PATTERNS:
            if label == "bare_domain":
                def _replace_domain(match: re.Match[str]) -> str:
                    token = match.group(0)
                    if _looks_like_safe_filename(token):
                        return token
                    _bump(label, 1)
                    return "[URL_REDACTED]"

                result = pattern.sub(_replace_domain, result)
            else:
                result, n = pattern.subn("[URL_REDACTED]", result)
                _bump(label, n)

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

    Never returns raw secret values in the snippet beyond safe masked context.
    """
    violations: List[Dict[str, str]] = []
    allowed = {u.rstrip("/") for u in (allow_urls or set())}

    for lineno, line in enumerate(text.splitlines(), 1):
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                violations.append(
                    {
                        "category": label,
                        "line": str(lineno),
                        "detail": "Detected potential secret or credential pattern",
                    }
                )

        for label, pattern, _ in PII_PATTERNS:
            for match in pattern.finditer(line):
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
                break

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
                        "detail": f"Detected unredacted link/domain ({token[:48]})",
                    }
                )

        if forbidden_terms:
            for term in forbidden_terms:
                if term and term in line:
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
            raw = src.read_text(encoding="utf-8", errors="replace")
            cleaned, counts = redact_text(raw, alias_map=alias_map)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(cleaned, encoding="utf-8")
            print(json.dumps({"output": str(dst), "redactions": counts}, ensure_ascii=False, indent=2))
            return

        target = Path(args.input).expanduser()
        content = target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    findings = scan_privacy_violations(content)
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
