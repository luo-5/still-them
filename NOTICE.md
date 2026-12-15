# Upstream Attribution, Provenance & Legal Notice

This document transparently records the conceptual lineage, attribution, academic citation, and clean-room boundaries of **`still-them`** (`还是你.skill`).

---

## 1. Own License & Runtime Dependencies

- **Project License**: MIT License — see [LICENSE](./LICENSE).
- **Runtime Dependencies**: **None** (Python 3.9+ standard library only). No third-party packages, binaries, fonts, icons, or proprietary datasets are bundled in this repository.

---

## 2. Upstream Projects & Exact Scope of Inspiration

`still-them` is a clean-room implementation whose code, parsers, privacy redactors, AST auditor, and anti-AI persona prompts were newly written from scratch. Its conceptual workflow and architectural patterns draw inspiration from two MIT-licensed open-source projects (full original copyright notices and MIT license texts are preserved in [THIRD_PARTY_LICENSES.md](./THIRD_PARTY_LICENSES.md)):

### A. `ex-skill` (`therealXiaomanChu/ex-skill`, MIT License)
- **Repository**: https://github.com/therealXiaomanChu/ex-skill
- **Copyright**: `Copyright (c) 2026 therealXiaomanChu`
- **Inspired concepts**:
  - Dual-part intimate-relationship architecture: **Part A (Relationship Memory)** + **Part B (Multi-layer Persona)**.
  - **Layer 0 hard rules** that preserve authentic personality edges and prevent out-of-character romanticization.
  - Incremental memory evolution, real-time dialogue `Correction` logs, versioned rollback, and local-only ethical/mental-health boundaries.
- **Independent rework in `still-them`**:
  - Newly built multi-format stdlib parsers (multimodal JSON, WeChat CSV numeric types & `IsSender`, MIME QQ MHT, GB18030), quantitative micro-linguistic DNA & `<=3min` burst statistics, stratified two-way dialogue sampling, 6-layer anti-AI persona framework, and 16-item anti-AI calibration gate.

### B. `Distilly` / formerly `colleague-skill` (`titanwings/distilly`, MIT License)
- **Repository**: https://github.com/titanwings/distilly
- **Copyright**: `Copyright (c) 2026 titanwings`
- **Inspired concepts**:
  - Concise `SKILL.md` entrypoint with **progressive-disclosure** routing to modular flow/reference prompts.
  - Host-agnostic `{skill_root}` resolution (avoiding hard-coded single-host variables).
  - Evidence-vs-inference rigor and relationship analysis axes (expression DNA, emotional triggers, conflict/silence/repair patterns).
  - Dedicated script-driven artifact writer generating combined + split artifacts (`SKILL.md`, `memory_skill.md`, `persona_skill.md`) and **sanitized host export** that copies only the self-contained `SKILL.md` without leaking private raw materials into global skill directories.
- **Independent rework in `still-them`**:
  - Removed all workplace (`Work Skill`) framing for relationship personas; removed all networked platform collectors (Lark/DingTalk/Slack/X/Whisper) and local host-config discovery; added built-in PII/URL/secret redaction gates, atomic symlink-safe writes, non-destructive archiving, and an AST-based pre-open-source security auditor.

---

## 3. Academic Technical Report Citation

In accordance with `Distilly`'s `CITATION.cff`, we gratefully acknowledge the technical report behind its foundational dual-layer distillation paradigm:

> Tianyi Zhou, Dongrui Liu, Leitao Yuan, Jing Shao, and Xia Hu (2026).  
> *COLLEAGUE.SKILL: Automated AI Skill Generation via Expert Knowledge Distillation*.  
> arXiv:2605.31264 — https://arxiv.org/abs/2605.31264

---

## 4. Non-Affiliation & Trademark Disclaimer

- `still-them` is an independent open-source project and is **not** officially affiliated with, endorsed by, or sponsored by the authors of `ex-skill` or `Distilly`.
- Any product or platform names mentioned solely to describe local file compatibility or host skill directories (such as WeChat, QQ, Antigravity, Claude Code, Codex, or AgentSkills) are the property of their respective trademark owners.
- Users are solely responsible for ensuring that any local chat logs they process comply with applicable local privacy laws and personal consent obligations.
