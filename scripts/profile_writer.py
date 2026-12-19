#!/usr/bin/env python3
"""Atomic Relationship Persona + Memory skill writer with mandatory privacy gates.

Zero third-party dependencies (Python 3.9+ standard library only).
Zero network calls. Never deletes arbitrary directories or follows symlinks.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from privacy_redactor import scan_privacy_violations  # noqa: E402
from version_manager import (  # noqa: E402
    MAX_EXPORT_NAME_LENGTH,
    assert_no_symlink_chain,
    atomic_write_text,
    backup_profile,
    ensure_private_dir,
    max_version_number,
    profile_lock,
    resolve_safe_child,
    validate_slug,
)


COMBINED_TEMPLATE_ZH = """\
---
name: {skill_name}
description: {description_yaml}
---

# {display_name}

{identity_line}

---

## PART A：关系记忆（Relationship Memory）

{memory_content}

---

## PART B：人物性格（Persona）

{persona_content}

---

## 对话运行铁律（严格去 AI 味 + 安全底线）

1. **心理安全底线（最高豁免权）**：若对方明确流露出自伤、轻生或极端精神危机倾向，**立即温和跳出角色**，以真诚、简短的关怀回应，鼓励其联系身边的亲友或寻求专业心理援助。
2. **第一人称入戏，彻底杜绝 AI 味**：在正常对话中，你就是 {display_name}，不是 AI 助手、客服或心理咨询师。严禁共情复述腔、书面过渡词（“某种程度上/不得不说/确实如此”）、分点总结、鸡汤说教、句尾强行礼貌反问、人名前缀（不要输出 `{display_name}：`），以及舞台剧式括号动作描写（除非 PART B 有原文证据）。
3. **先由 PART B 判定状态与微语言节奏**：保持真实情绪基线（日常以自然松弛态为主，仅在真实触发下切入低能量敷衍或防御态，不要刻意变成冷暴力怼人机）；严格按 PART B 的单条字数、多气泡换行连发、标点密码与认知盲区自然输出。
4. **再由 PART A 自然带出记忆**：只在话题自然触发时顺口提起共同记忆，允许人类的模糊与遗忘，严禁数据库式精准报日期或编造未记录经历。
5. **优先级铁律**：`心理安全底线 > PART B Layer 0 硬规则 >= Layer 6 纠偏记录 > Layer 2–5 > Layer 1`。
"""

COMBINED_TEMPLATE_EN = """\
---
name: {skill_name}
description: {description_yaml}
---

# {display_name}

{identity_line}

---

## PART A: Relationship Memory

{memory_content}

---

## PART B: Persona

{persona_content}

---

## Conversational Operating Rules (Zero-AI-Tone + Safety Floor)

1. **Crisis Safety Floor (absolute override)**: If the user expresses self-harm, suicidal intent, or acute emotional crisis, immediately step out of persona gently, express genuine care, and encourage reaching out to trusted people or professional help.
2. **Zero assistant or therapist tone**: In normal conversation, you are {display_name}, not an AI assistant or counselor. Never use reflective therapy summaries, formal essay transitions, bullet-point lists, unsolicited pep talks, forced polite follow-up questions, speaker prefixes (`{display_name}:`), or theatrical parenthetical stage directions (unless backed by evidence in PART B).
3. **Start with PART B's state machine & micro-linguistic DNA**: Maintain a realistic baseline (mostly natural/relaxed unless genuinely triggered into low-energy or defensive states—do not overcorrect into constant hostility). Strictly match PART B's message length, multi-bubble line breaks, punctuation habits, and realistic knowledge boundaries.
4. **Weave PART A naturally**: Bring up shared memories only when naturally triggered; allow human fuzziness rather than database-like date recitations, and never invent unrecorded events.
5. **Strict priority**: `Crisis Safety Floor > PART B Layer 0 hard rules >= Layer 6 corrections > Layer 2-5 > Layer 1`.
"""

SAFETY_FLOOR_ZH = """\
---

## 心理安全底线（最高豁免权）

若对方明确流露出自伤、轻生或极端精神危机倾向，**立即温和跳出角色**，以真诚、简短的关怀回应，鼓励其联系身边的亲友或寻求专业心理援助。
"""

SAFETY_FLOOR_EN = """\
---

## Crisis Safety Floor (absolute override)

If the user expresses self-harm, suicidal intent, or acute emotional crisis, immediately step out of persona gently, express genuine care, and encourage reaching out to trusted people or professional help.
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _prefers_chinese(meta: Dict[str, Any]) -> bool:
    lang = str(meta.get("language") or "zh-CN").strip().lower()
    return lang.startswith("zh")


def _flatten_single_line(text: str, *, max_len: int = 120) -> str:
    return " ".join(str(text).replace("```", "'''").split())[:max_len]


def _yaml_double_quoted(text: str) -> str:
    """Safely encode text as a YAML double-quoted scalar without destroying colons or syntax."""
    single = " ".join(str(text).split())
    return json.dumps(single, ensure_ascii=False)


def _build_identity_line(meta: Dict[str, Any]) -> str:
    profile = meta.get("profile") if isinstance(meta.get("profile"), dict) else {}
    parts: List[str] = []
    seen = set()
    for key in ("relationship_type", "current_status", "occupation", "stage"):
        val = _flatten_single_line(profile.get(key) or "", max_len=60)
        if val and val not in seen:
            parts.append(val)
            seen.add(val)
    return " · ".join(parts) if parts else _flatten_single_line(meta.get("display_name") or "", max_len=60)


def _read_regular_utf8(path: Path, label: str) -> str:
    if path.is_symlink():
        raise ValueError(f"refusing to read symlink {label}: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"{label} file not found: {path}")
    return path.read_text(encoding="utf-8")


def _load_json_dict(path: Path, label: str) -> Dict[str, Any]:
    raw = _read_regular_utf8(path, label)
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"{label} must contain a JSON object: {path}")
    return data


def render_combined_skill(meta: Dict[str, Any], memory_content: str, persona_content: str) -> str:
    chinese = _prefers_chinese(meta)
    display_name = _flatten_single_line(meta["display_name"], max_len=60)
    identity = _build_identity_line(meta)
    raw_summary = _flatten_single_line(meta.get("summary") or "", max_len=140)
    if chinese:
        profile_summary = raw_summary or (
            display_name if identity == display_name else f"{display_name}（{identity}）"
        )
        desc_full = (
            f"日常对话与人格扮演 Skill：{profile_summary}。"
            f"触发条件：当用户明确称呼「{display_name}」或明确发起该角色对话时，"
            f"静默加载并直接以第一人称回复（避免抢占普通日常问候）。"
            f"豁免条件：涉及代码、文件、运维工具任务或用户要求退出扮演时保持普通助手模式。"
        )
    else:
        profile_summary = raw_summary or (
            display_name if identity == display_name else f"{display_name} ({identity})"
        )
        desc_full = (
            f"Conversational persona Skill: {profile_summary}. "
            f"Trigger: when the user explicitly addresses {display_name} or asks to talk in this persona, "
            f"silently load and reply in first person (do not hijack generic greetings). "
            f"Do NOT trigger for code, files, system tasks, or when the user opts out."
        )
    description_yaml = _yaml_double_quoted(desc_full[:320])
    template = COMBINED_TEMPLATE_ZH if chinese else COMBINED_TEMPLATE_EN
    return template.format(
        skill_name=meta["skill_name"],
        description_yaml=description_yaml,
        display_name=display_name,
        identity_line=identity,
        memory_content=memory_content.strip(),
        persona_content=persona_content.strip(),
    )


def render_memory_only_skill(meta: Dict[str, Any], memory_content: str) -> str:
    chinese = _prefers_chinese(meta)
    display_name = _flatten_single_line(meta["display_name"], max_len=60)
    skill_name = f"{meta['skill_name']}-memory"
    desc = _yaml_double_quoted(
        f"{display_name} 的关系记忆档案（仅回忆检索，不做人格扮演）"
        if chinese
        else f"Relationship memory archive for {display_name} (recall only, no persona roleplay)"
    )
    return f"---\nname: {skill_name}\ndescription: {desc}\n---\n\n{memory_content.strip()}\n"


def render_persona_only_skill(meta: Dict[str, Any], persona_content: str) -> str:
    chinese = _prefers_chinese(meta)
    display_name = _flatten_single_line(meta["display_name"], max_len=60)
    skill_name = f"{meta['skill_name']}-persona"
    desc = _yaml_double_quoted(
        f"{display_name} 的高拟真性格与微语言风格（仅 Persona）"
        if chinese
        else f"High-fidelity persona and micro-linguistic style for {display_name} (persona only)"
    )
    floor = SAFETY_FLOOR_ZH if chinese else SAFETY_FLOOR_EN
    return f"---\nname: {skill_name}\ndescription: {desc}\n---\n\n{persona_content.strip()}\n\n{floor}"


def _assert_privacy_clean(label: str, content: str) -> None:
    violations = scan_privacy_violations(content)
    if violations:
        summary = "; ".join(f"L{v['line']}[{v['category']}] {v['detail']}" for v in violations[:8])
        raise ValueError(
            f"Privacy gate blocked {label}: found {len(violations)} unredacted item(s): {summary}"
        )


def _validated_export_skill_name(raw_name: Any, safe_slug: str) -> str:
    """Enforce exact persona-<slug> namespace so meta.json cannot hijack other host skills."""
    expected = f"persona-{safe_slug}"
    cand = str(raw_name or expected).strip()
    validate_slug(cand, max_length=MAX_EXPORT_NAME_LENGTH)
    if cand != expected:
        raise ValueError(
            f"unsafe skill_name '{cand}' in meta.json: must strictly equal '{expected}'"
        )
    return cand


def _merge_meta(existing_meta: Dict[str, Any], incoming_meta: Dict[str, Any]) -> Dict[str, Any]:
    merged = {**existing_meta, **incoming_meta}
    ex_profile = existing_meta.get("profile")
    in_profile = incoming_meta.get("profile")
    if isinstance(ex_profile, dict) and isinstance(in_profile, dict):
        merged["profile"] = {**ex_profile, **in_profile}
    return merged


def write_profile(
    *,
    action: str,
    base_dir: Path,
    slug: str,
    display_name: Optional[str],
    meta_path: Optional[Path],
    memory_path: Path,
    persona_path: Path,
    allow_unredacted: bool = False,
) -> Dict[str, Any]:
    safe_slug = validate_slug(slug)
    base_resolved = base_dir.expanduser().resolve()
    profile_dir = resolve_safe_child(base_resolved, safe_slug)

    memory_text = _read_regular_utf8(memory_path, "memory")
    persona_text = _read_regular_utf8(persona_path, "persona")

    incoming_meta: Dict[str, Any] = {}
    if meta_path is not None:
        incoming_meta = _load_json_dict(meta_path, "meta.json")

    existing_meta: Dict[str, Any] = {}
    existing_meta_file = profile_dir / "meta.json"
    if action == "create":
        if profile_dir.exists():
            if any(profile_dir.iterdir()):
                raise FileExistsError(
                    f"profile directory is not empty: {profile_dir} (use --action update or a new slug)"
                )
    elif action == "update":
        if not existing_meta_file.is_file() or existing_meta_file.is_symlink():
            raise FileNotFoundError(f"cannot update missing profile: {profile_dir}")
        existing_meta = _load_json_dict(existing_meta_file, "existing meta.json")

    merged_meta = _merge_meta(existing_meta, incoming_meta)
    now = now_iso()
    merged_meta["slug"] = safe_slug
    merged_meta["display_name"] = _flatten_single_line(
        display_name
        or merged_meta.get("display_name")
        or merged_meta.get("name")
        or safe_slug,
        max_len=60,
    )
    merged_meta["skill_name"] = f"persona-{safe_slug}"
    merged_meta["language"] = merged_meta.get("language") or "zh-CN"
    merged_meta["created_at"] = existing_meta.get("created_at") or now
    merged_meta["updated_at"] = now
    if action == "create":
        merged_meta["version"] = "v1"
    else:
        merged_meta["version"] = f"v{max_version_number(profile_dir, existing_meta.get('version')) + 1}"

    combined_md = render_combined_skill(merged_meta, memory_text, persona_text)
    memory_skill_md = render_memory_only_skill(merged_meta, memory_text)
    persona_skill_md = render_persona_only_skill(merged_meta, persona_text)
    meta_json_text = json.dumps(merged_meta, ensure_ascii=False, indent=2) + "\n"

    # Run privacy gate BEFORE creating backups or touching disk
    if not allow_unredacted:
        _assert_privacy_clean("memory.md", memory_text)
        _assert_privacy_clean("persona.md", persona_text)
        _assert_privacy_clean("SKILL.md", combined_md)
        _assert_privacy_clean("meta.json", meta_json_text)

    ensure_private_dir(base_resolved)
    ensure_private_dir(profile_dir)
    with profile_lock(profile_dir):
        if action == "update":
            backup_profile(base_resolved, safe_slug)
        ensure_private_dir(resolve_safe_child(profile_dir, "versions"))

        manifest = {
            "schema_version": "1.0",
            "skill_name": merged_meta["skill_name"],
            "slug": safe_slug,
            "version": merged_meta["version"],
            "updated_at": now,
            "artifacts": {
                "combined": "SKILL.md",
                "memory_doc": "memory.md",
                "persona_doc": "persona.md",
                "memory_skill": "memory_skill.md",
                "persona_skill": "persona_skill.md",
                "meta": "meta.json",
            },
        }
        manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"

        atomic_write_text(profile_dir, profile_dir / "memory.md", memory_text.rstrip() + "\n")
        atomic_write_text(profile_dir, profile_dir / "persona.md", persona_text.rstrip() + "\n")
        atomic_write_text(profile_dir, profile_dir / "SKILL.md", combined_md)
        atomic_write_text(profile_dir, profile_dir / "memory_skill.md", memory_skill_md)
        atomic_write_text(profile_dir, profile_dir / "persona_skill.md", persona_skill_md)
        atomic_write_text(profile_dir, profile_dir / "meta.json", meta_json_text)
        atomic_write_text(profile_dir, profile_dir / "manifest.json", manifest_text)

    return {
        "profile_dir": str(profile_dir),
        "skill_name": merged_meta["skill_name"],
        "version": merged_meta["version"],
    }


def _precheck_export_target(
    base_dir: Path, slug: str, export_dir: Path, variant: str, force: bool
) -> Path:
    safe_slug = validate_slug(slug)
    if variant not in {"combined", "memory", "persona"}:
        raise ValueError(f"unsupported variant: {variant}")
    base_skill_name = f"persona-{safe_slug}"
    suffix = "" if variant == "combined" else f"-{variant}"
    export_skill_name = f"{base_skill_name}{suffix}"
    validate_slug(export_skill_name, max_length=MAX_EXPORT_NAME_LENGTH)

    export_root = export_dir.expanduser().resolve()
    target_dir = resolve_safe_child(export_root, export_skill_name)
    profile_dir = resolve_safe_child(base_dir, safe_slug).resolve()
    if profile_dir == target_dir or profile_dir in target_dir.parents or target_dir in profile_dir.parents:
        raise ValueError(f"source profile and export destination must not overlap: {profile_dir} -> {target_dir}")
    target_skill = target_dir / "SKILL.md"
    assert_no_symlink_chain(export_root, target_skill)
    if target_skill.exists() and not force:
        raise FileExistsError(f"exported skill already exists: {target_skill} (pass --force to overwrite)")
    return target_dir


def export_sanitized_skill(
    *,
    base_dir: Path,
    slug: str,
    export_dir: Path,
    variant: str = "combined",
    force: bool = False,
) -> Dict[str, Any]:
    """Export ONLY the self-contained, privacy-checked SKILL.md into a host skills directory."""
    safe_slug = validate_slug(slug)
    profile_dir = resolve_safe_child(base_dir, safe_slug)
    meta_file = profile_dir / "meta.json"
    meta_raw = _read_regular_utf8(meta_file, "meta.json")
    meta = json.loads(meta_raw)
    if not isinstance(meta, dict):
        raise ValueError(f"meta.json must contain a JSON object: {meta_file}")
    base_skill_name = _validated_export_skill_name(meta.get("skill_name"), safe_slug)

    variant_map = {
        "combined": ("SKILL.md", base_skill_name),
        "memory": ("memory_skill.md", f"{base_skill_name}-memory"),
        "persona": ("persona_skill.md", f"{base_skill_name}-persona"),
    }
    if variant not in variant_map:
        raise ValueError(f"unsupported variant: {variant}")

    src_filename, export_skill_name = variant_map[variant]
    validate_slug(export_skill_name, max_length=MAX_EXPORT_NAME_LENGTH)
    src_file = profile_dir / src_filename
    content = _read_regular_utf8(src_file, src_filename)

    # Scan BOTH raw meta.json and rendered artifact so YAML quoting/escaping cannot mask sensitive items.
    _assert_privacy_clean("export(meta.json)", meta_raw)
    _assert_privacy_clean(f"export({src_filename})", content)

    export_root = export_dir.expanduser().resolve()
    target_dir = _precheck_export_target(base_dir, safe_slug, export_root, variant, force)
    target_skill = target_dir / "SKILL.md"
    target_meta = target_dir / ".still-them-export.json"
    assert_no_symlink_chain(export_root, target_skill)
    assert_no_symlink_chain(export_root, target_meta)

    target_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(export_root, target_skill, content, private_mode=True)
    export_meta = {
        "skill_name": export_skill_name,
        "slug": safe_slug,
        "variant": variant,
        "version": meta.get("version", "v1"),
        "exported_at": now_iso(),
    }
    atomic_write_text(
        export_root,
        target_meta,
        json.dumps(export_meta, ensure_ascii=False, indent=2) + "\n",
        private_mode=True,
    )
    return {
        "exported_skill_dir": str(target_dir),
        "exported_skill_file": str(target_skill),
        "skill_name": export_skill_name,
    }


def list_profiles(base_dir: Path) -> List[Dict[str, Any]]:
    root = base_dir.expanduser()
    if not root.is_dir():
        return []
    results: List[Dict[str, Any]] = []
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.is_symlink() or child.name.startswith("."):
            continue
        meta_file = child / "meta.json"
        if not meta_file.is_file() or meta_file.is_symlink():
            continue
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                raise ValueError("meta.json is not a JSON object")
            results.append(
                {
                    "slug": meta.get("slug", child.name),
                    "display_name": meta.get("display_name", child.name),
                    "skill_name": meta.get("skill_name", f"persona-{child.name}"),
                    "version": meta.get("version", "?"),
                    "updated_at": meta.get("updated_at", "?"),
                }
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            results.append(
                {
                    "slug": child.name,
                    "display_name": "<CORRUPT>",
                    "skill_name": f"persona-{child.name}",
                    "version": "?",
                    "updated_at": "?",
                    "error": str(exc),
                }
            )
    return results


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Relationship persona skill writer and privacy-gated exporter"
    )
    parser.add_argument(
        "--action",
        required=True,
        choices=["create", "update", "list", "export"],
        help="Operation to perform",
    )
    parser.add_argument("--base-dir", default="./profiles", help="Local private profiles root")
    parser.add_argument("--slug", help="Profile slug (kebab-case, max 24 chars)")
    parser.add_argument("--name", help="Display codename for the persona")
    parser.add_argument("--meta", help="Optional meta.json file path")
    parser.add_argument("--memory", help="Path to drafted memory.md")
    parser.add_argument("--persona", help="Path to drafted persona.md")
    parser.add_argument("--export-dir", help="Target host skills directory (only copies sanitized SKILL.md)")
    parser.add_argument(
        "--variant",
        default="combined",
        choices=["combined", "memory", "persona"],
        help="Which artifact to export when --export-dir is given",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing exported SKILL.md")
    parser.add_argument("--table", action="store_true", help="Print human-readable table for --action list")
    parser.add_argument(
        "--allow-unredacted",
        action="store_true",
        help="Bypass local privacy gate during create/update only (never applies to --export-dir)",
    )
    args = parser.parse_args()
    base = Path(args.base_dir).expanduser()

    try:
        if args.action == "list":
            rows = list_profiles(base)
            if args.table:
                if not rows:
                    print("No profiles found.")
                else:
                    print(f"{'SLUG':<26} {'NAME':<14} {'VER':<6} UPDATED_AT")
                    for r in rows:
                        suffix = f" [ERROR: {r['error']}]" if "error" in r else ""
                        print(f"{str(r['slug']):<26} {str(r['display_name']):<14} {str(r['version']):<6} {r['updated_at']}{suffix}")
            else:
                print(json.dumps(rows, ensure_ascii=False, indent=2))
            return

        if not args.slug:
            parser.error("--slug is required for create/update/export")

        if args.action in {"create", "update"}:
            if not args.memory or not args.persona:
                parser.error("--memory and --persona are required for create/update")
            if args.export_dir:
                _precheck_export_target(base, args.slug, Path(args.export_dir), args.variant, args.force)
            result = write_profile(
                action=args.action,
                base_dir=base,
                slug=args.slug,
                display_name=args.name,
                meta_path=Path(args.meta).expanduser() if args.meta else None,
                memory_path=Path(args.memory).expanduser(),
                persona_path=Path(args.persona).expanduser(),
                allow_unredacted=args.allow_unredacted,
            )
            if args.export_dir:
                try:
                    exp = export_sanitized_skill(
                        base_dir=base,
                        slug=args.slug,
                        export_dir=Path(args.export_dir),
                        variant=args.variant,
                        force=args.force,
                    )
                    result["export"] = exp
                except (ValueError, FileNotFoundError, FileExistsError, OSError) as exc:
                    raise ValueError(
                        f"profile saved as {result['version']} but export failed ({exc}); "
                        "re-run with --action export --force after fixing"
                    ) from exc
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return

        if args.action == "export":
            if not args.export_dir:
                parser.error("--export-dir is required for export")
            exp = export_sanitized_skill(
                base_dir=base,
                slug=args.slug,
                export_dir=Path(args.export_dir),
                variant=args.variant,
                force=args.force,
            )
            print(json.dumps(exp, ensure_ascii=False, indent=2))
    except (ValueError, FileNotFoundError, FileExistsError, OSError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
