# Evolution & Real-Time Correction Flows

Use this reference when updating an existing profile under `./profiles/{slug}/`.

---

## Flow A: Append New Chat Logs or Memories

Triggered when the user says: "追加聊天记录" / "我找到了更多聊天记录" / "补一段回忆" / "append new files".

1. **Analyze new materials offline** with `scripts/chat_analyzer.py` (with mandatory redaction enabled).
2. **Read existing files**: Read `./profiles/{slug}/memory.md`, `persona.md`, and `meta.json`.
3. **Delta Merge Rules**:
   - **Preserve confirmed evidence**: Never delete existing high-confidence facts or user corrections unless directly contradicted by stronger primary chat evidence (in which case note the update explicitly).
   - **Update quantitative baselines**: Refresh burst length, punctuation, catchphrase, or timeline phase notes if the new material spans a new period.
   - **Enrich Layer 5 anchors**: Replace weak or generic dialogue anchors with sharper, more representative redacted exchanges from the expanded corpus.
4. **Re-run Anti-AI Calibration**: Check `references/anti_ai_calibration.md` on changed sections.
5. **Write updated artifacts** through `scripts/profile_writer.py --action update` (which automatically passes the privacy gate first, snapshots the previous version once into `versions/`, increments the version cleanly, and atomically rebuilds `SKILL.md`, `memory_skill.md`, `persona_skill.md`, `manifest.json`, and `meta.json`):
   ```bash
   python -B "{skill_root}/scripts/profile_writer.py" --action update --base-dir "./profiles" --slug "{slug}" --meta "./private_work/meta.json" --memory "./private_work/memory.md" --persona "./private_work/persona.md"
   ```
6. **Refresh exported host skill (if previously exported)**: Append `--export-dir "<target_skills_dir>" --force` to the update command (or run `--action export --force`) so the installed copy stays in sync.

---

## Flow B: Real-Time Dialogue Correction ("不对 / 她不会这么说")

Triggered when the user says during chat:
- "不对，她不会这样说" / "太像 AI 了" / "她才不会这么温柔" / "这里记错了" / "she wouldn't say that"

1. **Classify the correction**:
   - **Memory correction** (factual detail, timeline, preference, inside joke) → update `memory.md` under `## Correction 记录`.
   - **Persona / Voice correction** (tone, punctuation, length, emotional reaction, AI-ish phrasing) → update `persona.md` under `## Layer 6：Correction 纠偏记录`.
2. **Write a crisp, concrete behavioral rule** (not vague adjectives):
   ```markdown
   - [{YYYY-MM-DD}] **纠偏**：遇到「{触发情境}」时，不要「{错误/像AI的反应}」，而是「{真实反应与示例}」。
   ```
3. **Rebuild atomically** via `scripts/profile_writer.py --action update` (automatically validates privacy and backs up the prior snapshot before writing; add `--export-dir "<target_skills_dir>" --force` if exported to a host).
4. **Immediate retry**: Briefly confirm the update and immediately re-answer the previous turn in the corrected voice.

---

## Rollback & Safe Archiving

- **List versions**:
  ```bash
  python -B "{skill_root}/scripts/version_manager.py" --action list --base-dir "./profiles" --slug "{slug}"
  ```
- **Roll back to a prior snapshot** (automatically backs up current state first and verifies `snapshot_manifest.json` SHA-256 integrity; matches exact snapshot name or version tag such as `v1`):
  ```bash
  python -B "{skill_root}/scripts/version_manager.py" --action rollback --base-dir "./profiles" --slug "{slug}" --version "{version_or_snapshot}"
  ```
- **Safe removal / letting go**:
  - Never use destructive recursive deletion commands.
  - After explicit user confirmation, run:
    ```bash
    python -B "{skill_root}/scripts/version_manager.py" --action archive --base-dir "./profiles" --slug "{slug}"
    ```
    which safely moves `./profiles/{slug}/` into `./profiles/.archived_profiles/` without destructive deletion. If the user later wants permanent removal, they can delete the archived folder manually in their file manager.
