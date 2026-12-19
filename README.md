# still-them · 还是你.skill — 高拟真、零 AI 味的本地关系人格与记忆蒸馏 Skill

> **当前版本：`v1.0.0`** · **100% 本地离线 · 零第三方依赖 · 零网络请求 · 本地尽力脱敏 + 导出前人工复核 · 专为“去 AI 味、像真人聊天”打造**

本仓库是一个可直接用于 **Antigravity** 及兼容 **AgentSkills** 开放标准的通用 Creator Skill。它可以将本地导出的亲密关系 / 伴侣 / 前任 / 挚友聊天记录（支持统一时间线结构化 JSON、微信 TXT/CSV/HTML、QQ TXT/MHT、Markdown/纯文本），离线蒸馏为 **Part A（关系记忆）+ Part B（6 层去 AI 味人格）** 的高拟真对话 Skill。

---

## 为什么做这个项目？（核心特性）

许多现有的人物蒸馏 Skill 存在两个痛点：要么聊天解析脚本简陋（只抽前 50 条单句）、套着“职场工作能力”外壳；要么蒸馏出来的角色聊两句就暴露浓重的**“AI 客服腔 / 心理咨询师腔 / 舞台剧括号动作腔”**。

本项目针对性地做了四层重构：

1. **全量微语言指纹 + 100% 无损 Map-Reduce 分卷引擎（`scripts/chat_analyzer.py`）**
   - 纯 Python 3.9+ 标准库实现，**0 第三方依赖**，原生支持 Windows / macOS / Linux。
   - 不截断、不丢失双向语境：全量统计**气泡连发节奏（单条 vs 2–3 条 vs 4+ 条连发）**、单条字数分位数、**句尾句号率**、空格断句习惯、笑声指纹（`哈哈` / `哈哈哈` / `哈哈哈哈+` / `hh` / `笑死`）、N-gram 实证口头禅、多媒体（表情包/语音/视频）表达偏好、以及三阶段关系趋势。
   - **长记录真·全量蒸馏（`--full-chunks-dir`）**：对万级以上超长聊天记录，按自然会话断点（≥30 分钟静默优先切分）导出 **100% 零遗漏脱敏分卷（`chunk_01.md ...` + `chunks_manifest.json` 覆盖率硬校验）**，驱动本地并行 Map-Reduce 逐条精读，彻底杜绝抽样盲区、终局近因偏差与“孤立热梗拼接感”。
2. **6 层反 AI 味人格建模 + 16 大红线图灵盲测（`references/`）**
   - 彻底去除职场工作模板，构建专属 **Relationship Memory + 6-Layer Persona**。
   - 引入**默认情绪基线配比与状态机**（防 OOC 洗白，也防矫枉过正变成冷暴力怼人机）、**真实棱角与认知盲区**，并强制执行 **16 大 AI 味反模式检查**与 **7 场景盲测校准**（杜绝共情复述腔、隐形书面过渡词、句尾客服反问、小说括号动作、全知百科接梗、数据库式精准报日期等）。
   - 生成的独立 `SKILL.md` 内置**心理危机安全底线**（最高豁免权），保证极端情绪危机时能温和跳出角色。
3. **本地优先的隐私脱敏与导出校验（`scripts/privacy_redactor.py` + `scripts/profile_writer.py`）**
   - **绝对离线**：所有脚本 AST 级禁止导入任何网络库、进程执行或危险删除模块。
   - **前置尽力脱敏（导出前仍需人工复核）**：自动将 URL/域名替换为 `[URL_REDACTED]`，打码手机号、身份证、邮箱、银行卡、IP、本机绝对路径、私钥与常见 API Token/代理链接，支持将真实昵称映射为代号。**注意**：正则无法 100% 识别自由文本中的中文真实姓名或家庭住址，导出前请务必人工抽查。
   - **导出硬门禁**：向宿主技能目录导出时仅输出校验通过的自包含 `SKILL.md`（同步扫描原始 `meta.json`），严格锁定 `persona-<slug>` 命名空间。自定义 `--output` 路径不在 `.gitignore` 保护内，请将产出留在 `./profiles/` 或 `./private_work/` 下。
   - **无破坏性版本管理**：会话切分默认 45 分钟静默阈值、主动发起判定默认 3 小时阈值；更新/回滚自动写入带 SHA-256 的快照清单，移除仅移入 `.archived_profiles/`。
4. **开源前一键自检（`scripts/security_privacy_audit.py`）**
   - 发布到 GitHub 前一键运行 Python AST 安全检查 + 全仓外链白名单检查 + PII/绝对路径/私网 IP 零泄露检查 + Prompt 注入与死链检查。

---

## 目录结构

```text
still-them/
├── SKILL.md                           # 精简入口（渐进式披露，兼容 Antigravity & AgentSkills）
├── LICENSE                            # 本项目 MIT 开源协议
├── NOTICE.md                          # 上游灵感边界、学术引用与法律免责声明
├── THIRD_PARTY_LICENSES.md            # 上游参考项目原始 Copyright 与 MIT 协议全文
├── README.md                          # 项目说明
├── AUDIT_REPORT.md                    # 静态安全、隐私与单元测试验收报告
├── .github/workflows/ci.yml           # Ubuntu + Windows 双平台自动化测试与严格审计 CI
├── .gitignore                         # 强制屏蔽 profiles/ 与一切私有语料
├── references/                        # 按需加载的提示词规范（0 外链）
│   ├── intake.md                      #   极简 2 轮基础录入
│   ├── linguistic_dna_analyzer.md     #   微语言指纹与关系模式提取指南
│   ├── memory_builder.md              #   Part A：关系记忆档案模板
│   ├── persona_builder.md             #   Part B：6 层反 AI 味人格模板
│   ├── anti_ai_calibration.md         #   16 大 AI 味红线 + 7 场景盲测校准
│   ├── evolve_and_correct.md          #   增量追加语料与实时纠偏流程
│   └── privacy_and_ethics.md          #   隐私隔离、伦理与心理安全边界
├── scripts/                           # 100% Python 标准库离线工具（0 依赖、0 联网）
│   ├── privacy_redactor.py            #   敏感信息/URL/密钥脱敏与扫描器
│   ├── chat_analyzer.py               #   多格式聊天解析、微语言统计与分层采样器
│   ├── profile_writer.py              #   原子化人格写入与隐私门禁导出器
│   ├── version_manager.py             #   版本备份、回滚与非破坏性归档器
│   └── security_privacy_audit.py      #   AST 安全、外链白名单与开源前隐私审计器
└── tests/
    └── test_still_them.py             # 全量自动化单元测试（unittest 标准库）
```

---

## 安装与使用

### 1. 在 Antigravity 中启用

```bash
# 项目级启用（在你的项目根目录执行）
git clone https://github.com/luo-5/still-them .agents/skills/still-them

# 或全局启用（本机所有项目可用）
git clone https://github.com/luo-5/still-them ~/.gemini/config/skills/still-them
```

> 同样兼容遵循 AgentSkills 开放标准的其他宿主（将其克隆到对应宿主的 `skills/still-them` 目录即可）。

### 2. 日常使用流程

在对话中直接向 Agent 说明需求，例如：
- “帮我用 `still-them` 把这份本地聊天记录蒸馏成一个高拟真人物 Skill”
- “不对，她不会这么温柔，改一下她的回复风格”
- “追加一段新的聊天记录并升级版本”

所有生成的人物档案默认保存在工作区私有目录 `./profiles/<slug>/`（已被 `.gitignore` 严格排除，不会混入 Skill 源码目录）。

### 2.5 3 分钟最小上手示例

准备一段最小 JSON 聊天文件 `sample.chat.json`：

```json
[
  {"timestamp": "2026-08-01 22:00:00", "sender": "我", "type": "text", "text": "忙完没"},
  {"timestamp": "2026-08-01 22:02:00", "sender": "小蓝", "type": "text", "text": "刚吃完 累死啦"}
]
```

运行离线分析与档案管理命令：

```bash
python -B scripts/chat_analyzer.py --input sample.chat.json --target 小蓝 --self-name 我 --alias-target 代号L --output ./private_work/analysis_bundle.md --json-out ./private_work/analysis_stats.json
python -B scripts/profile_writer.py --action list --base-dir ./profiles --table
python -B scripts/version_manager.py --action list --base-dir ./profiles --slug demo-l --table
```

预期产物结构：`./private_work/analysis_bundle.md`、`./private_work/analysis_stats.json`（均已被 `.gitignore` 忽略）。

### 3. 命令行自检与测试

```bash
# 运行全套单元测试（无需安装 pytest，纯标准库；-B 避免生成 .pyc 缓存）
python -B -m unittest discover -s tests -v

# 运行开源前严格安全与隐私零泄露审计（可追加 --extra-forbidden 检查私人词汇）
python -B scripts/security_privacy_audit.py --root . --strict
```

---

## 贡献与二次开发自检

欢迎提交 Issue / PR 或基于 MIT 协议进行二次开发。提交代码前请务必执行：
```bash
python -B -m unittest discover -s tests -v
python -B scripts/security_privacy_audit.py --root . --strict
```
确认输出 `[PASS]`、0 error 且 0 warning，同时确认 `git status` 中无任何个人数据或聊天记录文件。

---

## 开源协议、版权归属与上游致谢

- **本项目协议**：采用 [MIT License](./LICENSE) 开源（`Copyright (c) 2026 luo-5`）。
- **零第三方运行时依赖**：本项目所有脚本仅使用 Python 3.9+ 标准库，未捆绑任何第三方开源库、字体、图标或闭源组件。
- **上游借鉴与合规声明**：本项目全部代码、脱敏引擎、AST 审计器与去 AI 味提示词均为从零独立重写（Clean-Room），其核心工作流与架构设计受到以下 MIT 开源项目启发。为严格遵循开源协议规范并杜绝版权争议，已在 [NOTICE.md](./NOTICE.md) 逐模块标明借鉴范围与独立重写边界，并在 [THIRD_PARTY_LICENSES.md](./THIRD_PARTY_LICENSES.md) 完整保留两个上游项目的原始版权声明与 MIT 协议全文：
  1. **`therealXiaomanChu/ex-skill`**（MIT License，`Copyright (c) 2026 therealXiaomanChu`）— https://github.com/therealXiaomanChu/ex-skill  
     借鉴了 Relationship Memory + Persona 双轨结构、Layer 0 防 OOC 硬规则、增量纠偏与版本回滚理念。
  2. **`titanwings/distilly`**（原 `colleague-skill`，MIT License，`Copyright (c) 2026 titanwings`）— https://github.com/titanwings/distilly  
     借鉴了精简 `SKILL.md` 渐进式披露、宿主无关路径解析、证据与推断分离、以及只导出脱敏后自包含 `SKILL.md` 的隐私隔离设计。
- **学术报告致谢**：依据 `Distilly` 仓库 `CITATION.cff` 要求，致谢其技术报告 *COLLEAGUE.SKILL: Automated AI Skill Generation via Expert Knowledge Distillation*（Tianyi Zhou et al., 2026, arXiv:2605.31264）— https://arxiv.org/abs/2605.31264。
- **独立性声明**：本项目为独立开源项目，与上述上游作者及文中所提及的聊天软件或 Agent 宿主平台均无官方隶属或背书关系。
