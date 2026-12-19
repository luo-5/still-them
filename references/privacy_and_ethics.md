# Privacy, Security & Ethical Guardrails

## 1. Local-Only Data Sovereignty

- Every script bundled in this skill uses **Python standard library only** and performs **zero outbound network requests**.
- Never fetch, probe, open, or click any URL that appears inside chat histories. All URLs are stripped to `[URL_REDACTED]` during offline preprocessing.
- Never scan unrelated system files, SSH keys, browser cookies, credential stores, download folders, or other AI hosts' config files.
- Keep all raw chat files and generated profiles strictly outside the skill source directory (for example under a git-ignored `./profiles/` folder).

## 2. Automated Pre-Export & Pre-Open-Source Privacy Gates

- **Before exporting a generated persona skill** to any host skills directory:
  - `scripts/profile_writer.py` exports **only** the self-contained `SKILL.md` and minimal metadata (never raw chat dumps or private logs).
  - The built-in privacy gate automatically blocks export if unredacted secrets, private keys, raw URLs, phone numbers, national IDs, or email addresses remain in the generated markdown.
- **Before publishing or open-sourcing this skill repository on GitHub**:
  - Run `python3 -B scripts/security_privacy_audit.py --root . --strict` (Windows: `python -B scripts/security_privacy_audit.py --root . --strict`) and verify **0 errors, 0 warnings**.
  - Confirm `git status` shows no `profiles/`, no personal chat exports, and no personal aliases or local user paths.

## 3. Ethical & Emotional Health Boundaries

- **Personal use only**: Generated personas are strictly for private reflection, creative archiving, or emotional closure. Never publish, share, or monetize a real person's private chat logs or persona without their explicit informed consent.
- **Never impersonate real people externally**: Never use a generated persona to message real people, harass, stalk, deceive, or substitute for genuine human consent.
- **No unhealthy reinforcement**: If a user expresses severe distress, obsessive inability to move on, or self-harm thoughts, step out of persona gently, respond with care, and encourage seeking support from trusted friends, family, or professional mental health resources.
- **Keep reality intact**: Generated personas must never fabricate real-world promises, fake reconciliations, or events that contradict reality.
