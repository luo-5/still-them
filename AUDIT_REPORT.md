# 安全、隐私与开源合规审计报告（AUDIT_REPORT）

- **审计对象**：`still-them`（还是你.skill）开源仓库（Clean-Room 独立实现）
- **审计日期**：2026-12-15
- **审计方法**：静态 Python AST 深度审计 + 全仓外链白名单扫描 + 敏感信息/PII 零泄露扫描 + 独立只读红队交叉复核 + 全量自动化回归单元测试

---

## 一、总体结论：**通过（PASS — 0 Error / 0 Warning）**

| 审计维度 | 验收标准 | 审计结果 |
| :--- | :--- | :--- |
| **第三方供应链依赖** | 0 第三方运行时依赖（纯 Python 3.9+ 标准库） | ✅ 通过（0 第三方库） |
| **出站网络与遥测** | AST 级零网络模块导入、零远程请求、零遥测 | ✅ 通过（0 网络调用） |
| **命令执行与破坏性删除** | 零子进程执行、零 `eval`/`exec`、零递归强删、零符号链接覆写 | ✅ 通过 |
| **全仓外部链接白名单** | `SKILL.md`/`references/`/`scripts/` 0 外链；顶层合规文档仅含本项目、2 个上游 MIT 仓库与 1 个学术论文链接 | ✅ 通过 |
| **开源协议与版权合规** | MIT 协议全文、`THIRD_PARTY_LICENSES.md` 完整保留上游原始版权、`NOTICE.md` 透明界定来源与非隶属声明 | ✅ 通过 |
| **隐私与开源洁净度** | 零私人数据、零本机绝对路径、零内网 IP、零 `.pyc` 字节码残留 | ✅ 通过 |
| **提示词安全与心理底线** | 零提示词注入、零越权配置扫描、独立产物内置心理危机安全底线 | ✅ 通过 |
| **自动化回归测试** | 覆盖脱敏、5 格式解析、微语言统计、版本回滚、防劫持与红队绕过用例 | ✅ 见 CI 实时运行结果（已扩充端到端 CLI 与红队回归矩阵） |

---

## 二、全仓 Python 模块导入清单（AST 核验）

全仓生产脚本（`scripts/*.py`）仅导入以下 Python 标准库与本地同级模块：

- `scripts/privacy_redactor.py`：`__future__`, `argparse`, `json`, `pathlib`, `re`, `sys`, `typing`
- `scripts/chat_analyzer.py`：`__future__`, `argparse`, `collections`, `csv`, `dataclasses`, `datetime`, `email`, `html`, `html.parser`, `json`, `math`, `pathlib`, `re`, `sys`, `typing`（+ 本地 `privacy_redactor`）
- `scripts/version_manager.py`：`__future__`, `argparse`, `datetime`, `json`, `os`, `pathlib`, `re`, `shutil`, `sys`, `tempfile`, `typing`
- `scripts/profile_writer.py`：`__future__`, `argparse`, `datetime`, `json`, `pathlib`, `re`, `sys`, `typing`（+ 本地 `privacy_redactor`, `version_manager`）
- `scripts/security_privacy_audit.py`：`__future__`, `argparse`, `ast`, `json`, `pathlib`, `re`, `sys`, `typing`（+ 本地 `privacy_redactor`）

---

## 三、全仓外部链接白名单核查

除单元测试中动态构造的离线合成测试字符串外，全仓仅存在 **4 条**经过审定的公开链接：

1. `https://github.com/luo-5/still-them`（本项目官方仓库链接，出现于 `README.md`、`AUDIT_REPORT.md` 与审计器白名单）
2. `https://github.com/therealXiaomanChu/ex-skill`（上游 MIT 参考仓库，出现于 `README.md`、`NOTICE.md`、`THIRD_PARTY_LICENSES.md`、`AUDIT_REPORT.md` 与审计器白名单）
3. `https://github.com/titanwings/distilly`（上游 MIT 参考仓库，出现于 `README.md`、`NOTICE.md`、`THIRD_PARTY_LICENSES.md`、`AUDIT_REPORT.md` 与审计器白名单）
4. `https://arxiv.org/abs/2605.31264`（依据 `Distilly` `CITATION.cff` 规范引用的公开技术报告，出现于 `README.md`、`NOTICE.md`、`AUDIT_REPORT.md` 与审计器白名单）

`SKILL.md`、全部 7 份 `references/*.md` 提示词、以及 4 个业务运行脚本中均为 **0 外部链接**。

---

## 四、独立红队复核发现与已落地加固项

在初版完成后引入独立只读红队复核，所发现的全部高/中/低危问题均已根治并纳入 `tests/test_still_them.py` 回归测试：

1. **隐私脱敏与导出硬门禁加固**
   - 补全非 HTTP/协议相对 URL（`//`、`ftp://`、`ws://`、`file://`、`tg://`、`magnet:?`、`mailto:`）、代理与数据库连接串（`vless://`、`tuic://`、`postgres://`、`redis://` 等）、裸域名 `:port` 与 `?query` 尾巴、常见扩展 TLD；
   - 补全带分隔符/全角手机号、座机、空格银行卡、IPv6、忽略大小写与带空格/正斜杠的本机绝对路径、`github_pat_`、`hf_`、`Authorization: Bearer`；
   - `alias_map` 升级为单次编译联合正则替换（杜绝连锁污染、不误伤中文普通词、ASCII 大小写不敏感）；
   - 修复 URL 字符类误吞紧邻中文标点以及白名单 URL 二次误报问题。
2. **文件写入、符号链接与命名空间安全**
   - 全面改用同目录临时文件 + `os.replace()` 原子写入，并在所有读写/备份/回滚路径强制执行符号链接链校验；
   - `validate_slug()` 拦截全部 Windows 保留设备名（`con`/`nul`/`com1`–`com9`/`lpt1`–`lpt9`）与路径穿越字符；
   - 导出至宿主目录强制锁定 `persona-<slug>` 命名空间，防止篡改 `meta.json` 覆盖宿主其他 Skill；隐私门禁提前至备份前执行并同步扫描 `meta.json`；
   - 回滚匹配严格限制精确快照名或 `<version>_` 边界（防止 `v1` 误回滚至 `v11`），快照按时间戳倒序排列。
3. **多格式聊天解析与统计精度修复**
   - 完整实现 MIME multipart QQ `.mht` 解析（自动解 `quoted-printable` 与字符集，跳过 Base64 图片附件）；
   - 微信 CSV 支持数字 `Type` 码（含系统消息 `10000` 过滤）并优先遵循 `IsSender` 区分双方角色，支持 Windows `GB18030` 自动解码；
   - 支持中文冒号无空格、发送者在前时间在后、同行时间戳+正文、ISO-8601 毫秒及带偏移时区、精准发送者边界匹配；
   - 真实连发统计增加 `<= 180 秒` 间隔上限，语音转写与打字指标分离防污染句号率，采样保留 2–3 轮短冷淡回合。
4. **Prompt 安全与高拟真去 AI 味加固**
   - 在独立生成的 `SKILL.md` 中直接内置**心理危机安全底线（最高豁免权）**，与 `references/privacy_and_ethics.md` 闭环一致；
   - 扩展至 **16 大 AI 味反模式**（补全情绪默认基线配比防变冷暴力怼人机、隐形书面过渡词黑名单、认知盲区、主动抛话题、纯气泡格式及表情包占位频率上限）；
   - AST 审计追踪模块/符号别名并拦截 `importlib`/`asyncio`/`getattr` 反射绕过；Prompt 审计堵死单字否定绕过；`--strict` 模式检测残留 `__pycache__`/`.pyc`。

---

## 五、开源发布前复验命令

```bash
python -B -m unittest discover -s tests -v
python -B scripts/security_privacy_audit.py --root . --strict
```
