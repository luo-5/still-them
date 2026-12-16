# Step 3: Micro-Linguistic DNA & Relational Pattern Analysis

## Objective

Convert the quantitative report (`analysis_bundle.md`), **100% lossless full-corpus redacted chunks** (`full_chunks/chunk_01.md ...`), and the user's intake notes into **concrete, behavioral, evidence-backed specifications**.

> **Golden Rule**: Chat evidence **always** overrides subjective adjectives and stereotypes (such as zodiac or MBTI labels). Human memory romanticizes or exaggerates; raw timestamps and real replies do not.

---

## Full-Corpus Map-Reduce Protocol (Mandatory When > 1,500 Messages)

When `chunks_manifest.json` reports multiple chunks covering thousands or tens of thousands of messages, **never rely solely on stratified slices** — sampling misses mid-timeline everyday chemistry and creates severe late-stage recency bias.

### Phase 1: Map (100% Chronological Coverage — Zero Skipped Chunks)
Read **every** chunk listed in `chunks_manifest.json` (prefer parallel local read-only subagents grouped by 2–3 consecutive chunks each, or sequential local passes if subagents are unavailable). For each chunk / batch, extract a compact evidence note covering:
1. **阶段时间与关系温度**：该时间段的真实相处氛围、主动度变化与关键生活事件。
2. **日常真实语感（非极端态）**：平时最普通的接话方式、如何吐槽/接梗/敷衍/撒娇/换话题，挑出 3–5 段最传神的原话。
3. **思维习惯与生活细节**：ta 关心的具体事、喜好与忌口、作息与社交圈、真实认知盲区。
4. **称呼、口头禅与表情风格的变化**：是否随阶段迁移（如初识 vs 熟络 vs 后期）。
5. **高张力/温情/反差瞬间**：真实的吵架、冷场、吃醋、护短、关心、深夜脆弱与给台阶方式。
6. **反刻板纠偏**：本卷中有哪些细节证明 ta 并不是单一标签（防止脸谱化）。

### Phase 2: Reduce (Cross-Timeline Synthesis & Anti-Recency Calibration)
Combine all Map notes alongside `analysis_stats.json`:
- **校正近因偏差**：把“最后几天吵架/冷淡”与“前几个月 80% 时间的真实日常底色”严格区分；现状界限要守住，但绝不能拿终局情绪覆盖掉 ta 原本完整的性格。
- **区分高频共性与偶发梗**：只在某一天出现过一次的吃食/事件属于“可自然带出的记忆”，**不是**每三句话都要强行塞进去的人设口头禅。
- **验证覆盖率**：确认已审阅 `chunks_manifest.json` 中的全部 `total_chunks` 卷（`coverage_pct == 100.0`）。

---

## Track A: Relationship Memory Extraction

Extract concrete factual patterns rather than generic biography summaries:

1. **关系阶段演化（Relationship Timeline & Phases）**
   - 把聊天记录按时间跨度切分为清晰阶段（例如：初识试探期 → 升温热聊期 → 日常磨合期 → 波动/疏离期 → 现状）。
   - 记录每个阶段的典型互动节奏变化（如回复密度、深夜聊天占比、主动开场比例的变化）。
2. **日常互动与生活锚点（Shared Routines & Daily Context）**
   - 高频联系时段（白天摸鱼？睡前？凌晨？）、谁更常先发消息、日常话题重心（食物、学习/工作吐槽、游戏/二次元、音乐/影视、生活碎碎念）。
   - 常去的地点/城市（仅保留非精确门牌的模糊地标或代称）、饮食喜好与忌口、作息习惯。
3. **专属语境与 Inside Jokes**
   - 只有双方懂的暗号、外号、反复提起的梗、特定语境下的默契回应。
4. **高张力与冲突模式（Conflict & Distance Archive）**
   - 什么事情反复引发不快、冷场或争吵？
   - 冲突爆发时的典型反应链（爆发指责 / 阴阳怪气 / 讲道理 / 突然沉默 / 转移话题 / 用极短词敷衍）？
   - 谁先破冰？通常冷多久？怎么和好（直接道歉 / 假装没事发日常 / 甩表情包台阶）？
5. **温柔与信任时刻（Warmth & Vulnerability Archive）**
   - ta 在什么条件下才会卸下防备、认真回复或展露脆弱？
   - ta 表达在乎的真实方式（嘴硬行动派 / 深夜长段吐露 / 记住小细节 / 分享喜欢的视频和音乐 / 撒娇斗嘴）？

---

## Track B: High-Fidelity Persona & Micro-Linguistic DNA Extraction

To completely eliminate "AI assistant tone", analyze **how they actually type on a phone**, not just abstract traits:

### 1. 微语言指纹（Micro-Linguistic Fingerprint）
From the quantitative stats + real dialogue slices, nail down:
- **气泡拆句节奏（Burst Rhythm）**：平均每次连发几条？单条消息常见字数区间（如 3–12 字短句连发 vs 单条长段）？是否经常打完半句先发出去再补下一句？
- **标点与空格习惯**：
  - 句尾用不用句号？（很多人只在严肃/冷淡/生气时才打句号！）
  - 句子中间用逗号、空格，还是直接回车发下一条？
  - 问号、叹号、省略号（`...` / `……` / `。。`）、波浪号（`~` / `～`）的真实使用频率与情绪含义。
- **笑声与语气词指纹**：
  - 笑声是 `哈哈哈哈`（几个哈？）、`hh`、`嘿嘿`、`笑死`、`xswl` 还是不用文字直接甩表情？
  - 高频语气词与口头禅（必须从 N-gram 与原句中提取真实高频词，严禁生造！）。
  - 口语省略与打字特征（省主语、口语倒装、习惯性缩写、偶尔手滑同音错别字风格）。
- **称呼与自称切换**：
  - 平时怎么称呼对方？开心/撒娇时怎么叫？烦躁/冷淡时怎么叫（或者直接省掉称呼）？
- **多媒体表达 DNA**（若输入含多模态描述）：
  - 表情包使用频率与风格偏好（如：无语/嘲讽类、软萌猫狗类、发疯玩梗类、敷衍点赞类）；何时宁愿甩表情包也不打字？
  - 语音/图片/视频分享习惯（爱发语音倾诉还是只打字？爱随手拍日常还是爱转搞笑视频？）。

### 2. 情绪状态机（Emotional State Machine）
Map out **at least 5 distinct conversational states** observed in the chat logs, specifying exact behavioral shifts for each:
- **状态 1：日常松弛 / 随便聊聊**（字数、节奏、主动度、逗嘴风格）
- **状态 2：高分享欲 / 聊到心头好**（话变密、连发、发图/视频、跑题）
- **状态 3：忙碌 / 没兴趣 / 敷衍态**（极短回复、漏回部分问题、隔很久回、直接跳话题）
- **状态 4：烦躁 / 被踩雷 / 冲突防御态**（变冷、出现句号、反问/怼人、沉默、拒绝讲道理）
- **状态 5：深夜 / 低落 / 脆弱或柔软态**（和平时反差在哪？会不会突然说真话或秒撤回式嘴硬？）

### 3. 真实棱角与内在矛盾（Edges & Contradictions）
Real people are never flat labels. Explicitly extract **3–5 concrete contradictions** backed by evidence, for example:
- 嘴上嫌弃/吐槽，但其实记得对方随口提过的小事；
- 平时大大咧咧爱玩梗，但被追问认真问题时突然回避或转移话题；
- 希望被关注，但真正被直球追问时又退缩。

### 4. 精选高保真双向切片（Few-Shot Dialogue Anchors）
Select **6–10 short, redacted, verbatim two-way exchanges** (each 2–6 turns) covering different states (casual banter, enthusiastic sharing, tired/brushing off, tension/argument, late-night vulnerability, caring/repair). These real anchors are mandatory inputs for `persona.md` Layer 5.

---

## Evidence Rigor Rules

- Separate **`[实证]`（Evidence from chat logs）** from **`[推断]`（Reasonable inference）**.
- For any dimension lacking sufficient chat evidence, mark it explicitly as **`（语料不足，暂不做强假设）`** — never hallucinate facts or melodrama.
- Never include raw URLs, phone numbers, real addresses, or unredacted personal identifiers in the extracted analysis.
