#!/usr/bin/env python3
"""Atomic Relationship Persona + Memory skill writer with mandatory privacy gates.

Zero third-party dependencies (Python 3.9+ standard library only).
Zero network calls. Never deletes arbitrary directories or follows symlinks.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from privacy_redactor import scan_privacy_violations  # noqa: E402
from version_manager import (  # noqa: E402
    assert_no_symlink_chain,
    atomic_write_text,
    backup_profile,
    resolve_safe_child,
    validate_slug,
)


COMBINED_TEMPLATE_ZH = """\
---
name: {skill_name}
description: >-
  {description}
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
description: >-
  {description}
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


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _next_version(current: Optional[str]) -> str:
    if not current:
        return "v1"
    m = re.fullmatch(r"v(\d+)", str(current).strip().lower())
    if not m:
        return "v2"
    return f"v{int(m.group(1)) + 1}"


def _prefers_chinese(meta: Dict[str, Any]) -> bool:
    lang = str(meta.get("language") or "zh-CN").strip().lower()
    return lang.startswith("zh")


def _build_identity_line(meta: Dict[str, Any]) -> str:
    profile = meta.get("profile") if isinstance(meta.get("profile"), dict) else {}
    parts: List[str] = []
    for key in ("relationship_type", "current_status", "occupation", "stage"):
        val = str(profile.get(key) or "").strip()
        if val:
            parts.append(val)
    return " · ".join(parts) if parts else str(meta.get("display_name") or "")


def _yaml_safe_single_line(text: str) -> str:
    return " ".join(str(text).replace(":", " -").split())


def render_combined_skill(meta: Dict[str, Any], memory_content: str, persona_content: str) -> str:
    chinese = _prefers_chinese(meta)
    display_name = str(meta["display_name"])
    identity = _build_identity_line(meta)
    raw_summary = str(meta.get("summary") or "").strip()
    if chinese:
        profile_summary = raw_summary or f"{display_name}（{identity}）"
        desc_full = (
            f"日常对话与人格扮演 Skill：扮演「{display_name}」（{profile_summary}）。"
            f"触发条件：当用户发起日常问候（如你好/早/在干嘛/晚安）、称呼「{display_name}」、或进行非技术/非工作类的日常闲聊与情感互动时，"
            f"立即静默加载并直接以「{display_name}」第一人称回复，不要先说明已加载 Skill。"
            f"豁免条件：当用户明确处理代码、文件、系统运维、工具任务或声明不要扮演时，不触发本 Skill，保持普通助手模式。"
        )
    else:
        profile_summary = raw_summary or f"{display_name} ({identity})"
        desc_full = (
            f"Conversational persona Skill for {display_name} ({profile_summary}). "
            f"Trigger: whenever the user starts casual greetings (hi/hello/good morning/what are you doing), addresses {display_name}, "
            f"or initiates casual personal chat, silently load this Skill and reply directly in first person as {display_name} without announcing the Skill. "
            f"Do NOT trigger when the user is working on code, files, system tasks, or explicitly asks not to roleplay."
        )
    description = _yaml_safe_single_line(desc_full)
    template = COMBINED_TEMPLATE_ZH if chinese else COMBINED_TEMPLATE_EN
    return template.format(
        skill_name=meta["skill_name"],
        description=description,
        display_name=display_name,
        identity_line=identity,
        memory_content=memory_content.strip(),
        persona_content=persona_content.strip(),
    )


def render_memory_only_skill(meta: Dict[str, Any], memory_content: str) -> str:
    chinese = _prefers_chinese(meta)
    display_name = str(meta["display_name"])
    skill_name = f"{meta['skill_name']}-memory"
    desc = _yaml_safe_single_line(
        f"{display_name} 的关系记忆档案（仅回忆检索，不做人格扮演）"
        if chinese
        else f"Relationship memory archive for {display_name} (recall only, no persona roleplay)"
    )
    return f"---\nname: {skill_name}\ndescription: >-\n  {desc}\n---\n\n{memory_content.strip()}\n"


def render_persona_only_skill(meta: Dict[str, Any], persona_content: str) -> str:
    chinese = _prefers_chinese(meta)
    display_name = str(meta["display_name"])
    skill_name = f"{meta['skill_name']}-persona"
    desc = _yaml_safe_single_line(
        f"{display_name} 的高拟真性格与微语言风格（仅 Persona）"
        if chinese
        else f"High-fidelity persona and micro-linguistic style for {display_name} (persona only)"
    )
    return f"---\nname: {skill_name}\ndescription: >-\n  {desc}\n---\n\n{persona_content.strip()}\n"


def _assert_privacy_clean(label: str, content: str) -> None:
    violations = scan_privacy_violations(content)
    if violations:
        summary = "; ".join(f"L{v['line']}[{v['category']}] {v['detail']}" for v in violations[:8])
        raise ValueError(
            f"Privacy gate blocked {label}: found {len(violations)} unredacted item(s): {summary}"
        )


def _validated_export_skill_name(raw_name: Any, safe_slug: str) -> str:
    """Enforce persona-<slug> namespace so meta.json cannot hijack unrelated host skills."""
    expected = f"persona-{safe_slug}"
    cand = str(raw_name or expected).strip()
    validate_slug(cand)
    if not cand.startswith("persona-"):
        raise ValueError(
            f"unsafe skill_name '{cand}' in meta.json: exported skills must start with 'persona-'"
        )
    return cand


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

    memory_text = memory_path.read_text(encoding="utf-8")
    persona_text = persona_path.read_text(encoding="utf-8")

    existing_meta: Dict[str, Any] = {}
    existing_meta_file = profile_dir / "meta.json"
    if action == "create":
        if existing_meta_file.exists():
            raise FileExistsError(
                f"profile already exists: {profile_dir} (use --action update instead)"
            )
    elif action == "update":
        if not existing_meta_file.is_file() or existing_meta_file.is_symlink():
            raise FileNotFoundError(f"cannot update missing profile: {profile_dir}")
        existing_meta = json.loads(existing_meta_file.read_text(encoding="utf-8"))

    incoming_meta: Dict[str, Any] = {}
    if meta_path and meta_path.is_file():
        incoming_meta = json.loads(meta_path.read_text(encoding="utf-8"))

    merged_meta: Dict[str, Any] = {**existing_meta, **incoming_meta}
    now = now_iso()
    merged_meta["slug"] = safe_slug
    merged_meta["display_name"] = (
        display_name
        or merged_meta.get("display_name")
        or merged_meta.get("name")
        or safe_slug
    )
    merged_meta["skill_name"] = f"persona-{safe_slug}"
    merged_meta["language"] = merged_meta.get("language") or "zh-CN"
    merged_meta["created_at"] = existing_meta.get("created_at") or now
    merged_meta["updated_at"] = now
    merged_meta["version"] = "v1" if action == "create" else _next_version(existing_meta.get("version"))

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

    if action == "update":
        backup_profile(base_resolved, safe_slug)

    profile_dir.mkdir(parents=True, exist_ok=True)
    resolve_safe_child(profile_dir, "versions").mkdir(exist_ok=True)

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
    if not meta_file.is_file() or meta_file.is_symlink():
        raise FileNotFoundError(f"profile not found: {profile_dir}")
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    base_skill_name = _validated_export_skill_name(meta.get("skill_name"), safe_slug)

    variant_map = {
        "combined": ("SKILL.md", base_skill_name),
        "memory": ("memory_skill.md", f"{base_skill_name}-memory"),
        "persona": ("persona_skill.md", f"{base_skill_name}-persona"),
    }
    if variant not in variant_map:
        raise ValueError(f"unsupported variant: {variant}")

    src_filename, export_skill_name = variant_map[variant]
    validate_slug(export_skill_name)
    src_file = profile_dir / src_filename
    if not src_file.is_file() or src_file.is_symlink():
        raise FileNotFoundError(f"artifact not found: {src_file}")

    content = src_file.read_text(encoding="utf-8")
    # Strict non-bypassable privacy gate on host export
    _assert_privacy_clean(f"export({src_filename})", content)

    export_root = export_dir.expanduser().resolve()
    target_dir = resolve_safe_child(export_root, export_skill_name)
    src_resolved = profile_dir.resolve()
    if (
        src_resolved == target_dir
        or src_resolved in target_dir.parents
        or target_dir in src_resolved.parents
    ):
        raise ValueError(
            f"source profile and export destination must not overlap: {profile_dir} -> {target_dir}"
        )

    target_skill = target_dir / "SKILL.md"
    target_meta = target_dir / ".still-them-export.json"
    assert_no_symlink_chain(export_root, target_skill)
    assert_no_symlink_chain(export_root, target_meta)

    if target_skill.exists() and not force:
        raise FileExistsError(f"exported skill already exists: {target_skill} (pass --force to overwrite)")

    target_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(export_root, target_skill, content)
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
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        results.append(
            {
                "slug": meta.get("slug", child.name),
                "display_name": meta.get("display_name", child.name),
                "skill_name": meta.get("skill_name", f"persona-{child.name}"),
                "version": meta.get("version", "?"),
                "updated_at": meta.get("updated_at", "?"),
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
    parser.add_argument("--slug", help="Profile slug (kebab-case)")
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
    parser.add_argument(
        "--allow-unredacted",
        action="store_true",
        help="Bypass local privacy gate during create/update only (never applies to --export-dir)",
    )
    args = parser.parse_args()
    base = Path(args.base_dir).expanduser()

    try:
        if args.action == "list":
            print(json.dumps(list_profiles(base), ensure_ascii=False, indent=2))
            return

        if not args.slug:
            parser.error("--slug is required for create/update/export")

        if args.action in {"create", "update"}:
            if not args.memory or not args.persona:
                parser.error("--memory and --persona are required for create/update")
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
                exp = export_sanitized_skill(
                    base_dir=base,
                    slug=args.slug,
                    export_dir=Path(args.export_dir),
                    variant=args.variant,
                    force=args.force,
                )
                result["export"] = exp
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
    except (ValueError, FileNotFoundError, FileExistsError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
