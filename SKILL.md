---
name: still-them
description: >-
  Distill intimate or close-relationship chat history (WeChat, QQ, unified JSON,
  or plain text) into a high-fidelity, zero-AI-tone Relationship Memory + Persona
  Agent Skill. Runs 100% locally with zero network calls, built-in PII/URL redaction,
  stratified dialogue sampling, anti-AI voice calibration, and versioned rollback.
  Use when the user asks to distill a partner, ex, close friend, or family member
  into a realistic conversational persona skill, update/correct an existing persona,
  or audit a local skill workspace for privacy before sharing.
---

# StillThem（还是你.skill）— Relationship Persona & Memory Distiller

> **Language / 语言**: Detect the user's language from their first message and reply in that same language throughout.
>
> **Path Resolution**: Treat `{skill_root}` as the exact directory containing this `SKILL.md`. Resolve every `references/...` and `scripts/...` path relative to `{skill_root}`. Keep all private working drafts (`./private_work/`) and generated user profiles (`./profiles/{slug}/`) inside the user's local private workspace — **never** write private chat data or generated profiles inside `{skill_root}`.
>
> **Cross-Platform Python**: Run bundled scripts using the local Python 3.9+ interpreter (`python -B` on Windows, `python3 -B` on macOS/Linux; prefer the workspace virtual environment if present; `-B` avoids creating `.pyc` caches). All scripts use Python standard library only and make **zero network calls**.

---

## Core Safety & Privacy Invariants

1. **100% Local & Offline**: Never fetch external URLs, never visit links found inside chat logs, never scan unrelated host configs, credentials, or download folders.
2. **Mandatory Redaction First**: Always process raw chat exports through `scripts/chat_analyzer.py` (which scrubs URLs, proxy/DB URIs, phone numbers, IDs, emails, IPs, local paths, and secrets by default) before feeding excerpts into analysis.
3. **Zero-Leak Export**: Never copy raw chat archives into any global skill directory. Use `scripts/profile_writer.py` (which runs automated privacy & secret blocking gates on all artifacts and enforces the `persona-<slug>` export namespace) for all writes and host exports.
4. **Healthy Boundaries**: Follow [references/privacy_and_ethics.md](./references/privacy_and_ethics.md) at all times.

---

## Request Routing (Progressive Disclosure)

Read **only** the reference document needed for the active phase:

| Intent | Action / Reference to Load |
| :--- | :--- |
| Create a new relationship persona skill | Run Steps 1–6 below |
| Append new chat logs or memories to an existing profile | Read [references/evolve_and_correct.md](./references/evolve_and_correct.md) (Append Flow) |
| Correct tone or memory ("不对 / 她不会这样说 / she wouldn't say that") | Read [references/evolve_and_correct.md](./references/evolve_and_correct.md) (Correction Flow) |
| List profiles, roll back versions, or archive a profile | Run `scripts/profile_writer.py --action list` or `scripts/version_manager.py` |
| Run pre-open-source security & privacy audit | Run `python -B "{skill_root}/scripts/security_privacy_audit.py" --root "{skill_root}" --strict` |

---

## Main Creation Workflow (6 Steps)

### Step 1: Lightweight Context Intake
Read [references/intake.md](./references/intake.md) and collect minimal context (codename, relationship background, subjective impression, local chat file paths, and both parties' sender names). Everything except the codename is optional.

### Step 2: Offline Chat Analysis, Redaction & Lossless Full-Corpus Chunking
If the user supplies local chat exports (structured JSON, WeChat TXT/CSV/HTML, QQ TXT/MHT, or Markdown/plain text), run the zero-dependency analyzer first (single-line command works in Windows PowerShell 5.1, bash, and zsh):

```bash
python -B "{skill_root}/scripts/chat_analyzer.py" --input "<chat_file_path>" --target "<target_sender_name>" --self-name "<your_sender_name>" --alias-target "<codename>" --alias-self "我" --output "./private_work/analysis_bundle.md" --json-out "./private_work/analysis_stats.json" --full-chunks-dir "./private_work/full_chunks"
```

- Repeat `--input` to merge multiple files; repeat `--target` / `--self-name` for multiple nicknames; pass `--extra-redact "OLD=NEW"` to mask any additional names or places.
- Outputs quantitative micro-linguistic DNA (true <=3-minute burst patterns, typed-only punctuation/period rate, laughter/particle fingerprints, active hours, initiator ratio, multimedia habits), stratified slices, **and 100% lossless chronological redacted chunks (`./private_work/full_chunks/chunk_01.md ...` + `chunks_manifest.json` with verified `coverage_pct: 100.0`)**.
- **Adaptive Full-Corpus Routing**:
  - `<= 1,500` content messages (`direct_full`): read `analysis_bundle.md` plus every chunk in `./private_work/full_chunks/` directly.
  - `> 1,500` content messages (`map_reduce_full`): **never** substitute a tiny sample for the full history — run the **Full-Corpus Map-Reduce** procedure in Step 3 so **100%** of chunks are read chronologically (via parallel local read-only subagents or sequential passes) before synthesizing `memory.md` and `persona.md`.

### Step 3: Micro-Linguistic DNA & Relational Pattern Analysis (Full-Corpus Map-Reduce)
Read [references/linguistic_dna_analyzer.md](./references/linguistic_dna_analyzer.md). For long histories (`> 1,500` messages), execute its Map-Reduce protocol across **all** chunks in `chunks_manifest.json` so zero time periods are skipped and late-stage recency bias is avoided. Extract evidence-grounded observations along two tracks:
- **Track A (Relationship Memory)**: timeline phases, shared routines, inside jokes, conflict scripts, warm moments, turning points.
- **Track B (High-Fidelity Persona)**: micro-linguistic fingerprint, multi-bubble pacing, emotional state machine with realistic baseline ratio, authentic edges & contradictions, real dialogue anchors.

### Step 4: Draft Memory + 6-Layer Anti-AI Persona
Read both builders:
- [references/memory_builder.md](./references/memory_builder.md) → draft `./private_work/memory.md`
- [references/persona_builder.md](./references/persona_builder.md) → draft `./private_work/persona.md`

Also draft `./private_work/meta.json` using this minimal schema (all fields optional except `display_name`):
```json
{
  "display_name": "<codename>",
  "language": "zh-CN",
  "summary": "<one-line privacy-clean description>",
  "profile": {
    "relationship_type": "<e.g. 伴侣/前任/挚友>",
    "current_status": "<current status>",
    "occupation": "<general role>",
    "stage": "<general life stage>"
  }
}
```

### Step 5: Anti-AI Voice Calibration (Mandatory Quality Gate)
Read [references/anti_ai_calibration.md](./references/anti_ai_calibration.md). Audit the draft against the 16 AI-tone anti-patterns (including subtle formal transitions, overcorrection into hostility, omniscience, and formatting leaks) and run the 7-scenario blind fidelity check. Revise until every response reads like genuine phone messages from this person, then show a concise summary for user confirmation.

### Step 6: Atomic Write & Sanitized Export
After user confirmation, persist strictly via `scripts/profile_writer.py`:

```bash
python -B "{skill_root}/scripts/profile_writer.py" --action create --base-dir "./profiles" --slug "<kebab-case-slug>" --name "<display-codename>" --meta "./private_work/meta.json" --memory "./private_work/memory.md" --persona "./private_work/persona.md"
```

- Atomically generates `SKILL.md` (with built-in Crisis Safety Floor + Zero-AI rules), `memory.md`, `persona.md`, `memory_skill.md`, `persona_skill.md`, `meta.json`, and `manifest.json` under `./profiles/<slug>/`.
- To export **only** the self-contained, privacy-checked `SKILL.md` into a host skills folder (such as `.agents/skills/`), append `--export-dir "<target_skills_dir>"`. Export enforces the `persona-<slug>` namespace, rejects symlinks, and blocks any unredacted secrets, PII, or raw URLs.
