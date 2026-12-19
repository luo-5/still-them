# Step 1: Lightweight Context Intake

## Objective

Collect just enough human context in **at most 2–3 concise turns** so that statistical chat analysis can be grounded in real relational context. Never interrogate the user; every field except the codename is skippable.

## Strict Privacy Rules During Intake

- **Never** ask for real full names, phone numbers, exact home addresses, ID numbers, account passwords, or API keys.
- Encourage the user to use a **nickname or codename** (alias).
- If the user mentions an external link, do **not** open or fetch it.

---

## Turn 1: Core Identity & Impression (Ask Together)

Ask in the user's language:

1. **代号 / 昵称（必填）**：希望在 Skill 里怎么称呼对方？（不需要真名）
   - 对应的档案 `slug` 规则：仅限小写字母、数字与连字符（kebab-case），最长 **24 个字符**（预留 `persona-<slug>-persona` 导出命名空间），不得使用 Windows 保留设备名（如 `con`/`nul`/`com1`）。
2. **关系背景（一句话，可跳过）**：你们是什么关系、认识/相处了多久、目前处于什么状态？
3. **最鲜明的性格棱角（可跳过）**：用大白话说说 ta 最像自己的地方——比如嘴硬心软、爱深夜突然话多、烦了就回一个“哦”、喜欢连发短句、从不用句号、爱甩某类表情包、特别讨厌被说教等。
4. **最让你忘不掉的一个真实瞬间（可跳过）**：不需要修饰，一句大白话就行（发生了什么、ta 当时怎么说/怎么做）。

## Turn 2: Local Source Materials

Ask what local materials the user wants to provide (all processed 100% offline):

- **结构化聊天 JSON**（如统一时间线 JSON、微信/QQ 结构化导出 JSON，含文本/引用/图片描述/表情包语义/语音转写/视频摘要）
- **微信导出文件**（`.txt` / `.csv` / `.html`）
- **QQ 导出文件**（`.txt` / `.mht`）
- **Markdown / 纯文本聊天片段、备忘录或直接粘贴**
- **跳过文件**：仅靠口述记忆构建初版（后续随时可追加）

If chat files are provided, confirm:
- **对方在聊天记录中的发送者名称**（可提供多个，如换过昵称或跨 QQ/微信不同备注名）
- **自己在聊天记录中的发送者名称**（如 `我`、`Me`）
- **是否将真实昵称脱敏替换为代号**（默认推荐开启）

## Confirmation Summary

Before proceeding to analysis, show a brief 5–6 line confirmation:

```text
已确认基础设定：
- 代号：{display_name}（slug: {slug}）
- 关系与现状：{relationship_status}
- 主观印象锚点：{impression_summary}
- 待分析本地语料：{file_list_or_none}（自动脱敏外链与敏感信息）

确认开始离线分析吗？
```
