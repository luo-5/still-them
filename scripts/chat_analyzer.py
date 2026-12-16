#!/usr/bin/env python3
"""Offline multi-format chat analyzer, redactor, and stratified dialogue sampler.

Zero third-party dependencies (Python 3.9+ standard library only).
Zero network calls. Never opens or fetches any link inside chat history.

Supported local input formats:
  1. Structured chat JSON (supports multimodal fields such as sticker/image
     descriptions, voice transcripts, video summaries, and quoted replies)
  2. WeChat exported TXT / CSV (including numeric Type codes & IsSender) / HTML
  3. QQ exported TXT / MIME MHT (decodes quoted-printable, skips Base64 binaries)
  4. Generic Markdown / plain-text dialogue transcripts (both "Name: text" and
     Chinese "Name：text" without spaces)
"""

from __future__ import annotations

import argparse
import csv
import email
import html
import json
import math
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from privacy_redactor import redact_text  # noqa: E402


# ─── Normalized Message Model ──────────────────────────────────────────────────

@dataclass
class ChatMessage:
    index: int
    timestamp: Optional[datetime]  # Naive wall-clock time for local hour-of-day stats
    epoch_sec: Optional[float]     # Monotonic timestamp for accurate gap computation
    timestamp_str: str
    sender: str
    role: str  # "target" | "self" | "system" | "other"
    msg_type: str  # "text" | "sticker" | "image" | "voice" | "video" | "link" | "system" | "other"
    text: str
    quote_text: str = ""
    media_note: str = ""
    platform: str = ""


# ─── Encoding & Date/Time Helpers ──────────────────────────────────────────────

def _read_text_auto(path: Path) -> str:
    """Read UTF-8 (with or without BOM) or Windows GB18030 cleanly."""
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


DATETIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y/%m/%d %H:%M:%S",
    "%Y/%m/%d %H:%M",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M",
    "%Y年%m月%d日 %H:%M:%S",
    "%Y年%m月%d日 %H:%M",
)

DT_REGEX = re.compile(
    r"(\d{4}[-/年]\d{1,2}[-/月]\d{1,2}日?\s+\d{1,2}:\d{2}(?::\d{2})?)"
)


def parse_timestamp(raw: Any) -> Tuple[Optional[datetime], Optional[float], str]:
    """Parse timestamps including ISO-8601 with fractional seconds & offsets."""
    if raw is None:
        return None, None, ""
    if isinstance(raw, (int, float)) and raw > 1_000_000_000:
        val = float(raw) / 1000.0 if raw > 10_000_000_000 else float(raw)
        try:
            dt_local = datetime.fromtimestamp(val)
            return dt_local, val, dt_local.strftime("%Y-%m-%d %H:%M:%S")
        except (OSError, OverflowError, ValueError):
            return None, None, str(raw)

    s = str(raw).strip()
    if not s:
        return None, None, ""

    # 1. Try standard ISO-8601 (handles milliseconds, Z, +08:00, -05:00)
    iso_cand = s
    if iso_cand.endswith(("Z", "z")):
        iso_cand = iso_cand[:-1] + "+00:00"
    try:
        dt_iso = datetime.fromisoformat(iso_cand)
        if dt_iso.tzinfo is not None:
            epoch = dt_iso.timestamp()
            # Keep wall-clock local time for accurate hour-of-day behavior
            wall = dt_iso.astimezone().replace(tzinfo=None)
            return wall, epoch, wall.strftime("%Y-%m-%d %H:%M")
        return dt_iso, dt_iso.timestamp(), dt_iso.strftime("%Y-%m-%d %H:%M")
    except ValueError:
        pass

    # 2. Try common explicit chat export formats
    for fmt in DATETIME_FORMATS:
        try:
            dt = datetime.strptime(s, fmt)
            return dt, dt.timestamp(), dt.strftime("%Y-%m-%d %H:%M")
        except ValueError:
            continue

    # 3. Extract embedded YYYY-MM-DD HH:MM(:SS)
    m = DT_REGEX.search(s)
    if m:
        snippet = m.group(1)
        normalized = snippet.replace("年", "-").replace("月", "-").replace("日", "")
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M"):
            try:
                dt = datetime.strptime(normalized, fmt)
                return dt, dt.timestamp(), dt.strftime("%Y-%m-%d %H:%M")
            except ValueError:
                continue
    return None, None, s


# ─── Format Parsers ────────────────────────────────────────────────────────────

class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self.lines: List[str] = []
        self._buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in {"script", "style", "noscript"}:
            self._skip_depth += 1
        elif t in {"br", "p", "div", "tr", "li", "h1", "h2", "h3", "h4"}:
            self._flush()

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in {"script", "style", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif t in {"p", "div", "tr", "li", "td", "th"}:
            self._flush()

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._buf.append(data)

    def _flush(self) -> None:
        text = html.unescape("".join(self._buf)).strip()
        if text:
            self.lines.append(text)
        self._buf = []

    def get_lines(self) -> List[str]:
        self._flush()
        return self.lines


def detect_format(path: Path) -> str:
    ext = path.suffix.lower()
    if ext == ".json":
        return "json"
    if ext == ".csv":
        return "csv"
    if ext in {".html", ".htm"}:
        return "html"
    if ext in {".mht", ".mhtml"}:
        return "mht"
    return "text"


def _matches_sender(sender: str, candidates: Sequence[str]) -> bool:
    """Exact match or clean remark/ID suffix match (avoids 'Me' matching 'Meggie')."""
    s = (sender or "").strip()
    if not s:
        return False
    s_low = s.lower()
    # Strip trailing parenthesized QQ/ID such as "Name(123456)"
    s_bare = re.sub(r"\s*[\(\uff08][^\)\uff09]+[\)\uff09]\s*$", "", s).strip().lower()
    for cand in candidates:
        c = (cand or "").strip().lower()
        if not c:
            continue
        if s_low == c or s_bare == c:
            return True
    return False


def _classify_role(
    sender: str,
    msg_type: str,
    target_names: Sequence[str],
    self_names: Sequence[str],
    *,
    is_sender_flag: Optional[bool] = None,
) -> str:
    s = (sender or "").strip()
    s_low = s.lower()
    if msg_type in {"system", "timestamp"} or s_low in {"system", "系统", "时间"}:
        return "system"
    if is_sender_flag is True:
        return "self"
    if is_sender_flag is False and target_names:
        # In WeChat CSV exports where IsSender=0 unambiguously denotes the chat partner
        if not s or _matches_sender(s, target_names) or not _matches_sender(s, self_names):
            return "target"
    if not s:
        return "system"
    if _matches_sender(s, target_names):
        return "target"
    if _matches_sender(s, self_names):
        return "self"
    return "other"


WECHAT_NUMERIC_TYPES = {
    "1": "text",
    "3": "image",
    "34": "voice",
    "42": "other",
    "43": "video",
    "47": "sticker",
    "48": "other",
    "49": "link",
    "10000": "system",
    "10002": "system",
}


def _normalize_msg_type(raw_type: Any, has_voice: bool, has_video: bool) -> str:
    t = str(raw_type if raw_type is not None else "text").strip().lower()
    if t in WECHAT_NUMERIC_TYPES:
        return WECHAT_NUMERIC_TYPES[t]
    if t in {"timestamp", "time", "date"}:
        return "timestamp"
    if t in {"system", "sys", "notice", "recall", "系统", "撤回"}:
        return "system"
    if "sticker" in t or "emoji" in t or "表情" in t:
        return "sticker"
    if "voice" in t or "audio" in t or "语音" in t or has_voice:
        return "voice"
    if "video" in t or "视频" in t or has_video:
        return "video"
    if "image" in t or "img" in t or "photo" in t or "图片" in t:
        return "image"
    if "link" in t or "card" in t or "share" in t or "链接" in t:
        return "link"
    if t in {"text", "quote", "reply", "文本", ""}:
        return "text"
    return "other"


def _extract_voice_fields(rec: Dict[str, Any]) -> Tuple[str, str]:
    """Cleanly extract spoken transcript and brief tone without leaking metadata dicts."""
    raw_ai = rec.get("ai_transcript")
    transcript = ""
    tone = ""
    if isinstance(raw_ai, dict):
        transcript = str(raw_ai.get("ai_transcript") or raw_ai.get("transcript") or raw_ai.get("text") or "").strip()
        tone = str(raw_ai.get("tone_and_emotion") or raw_ai.get("tone") or "").strip()
    elif raw_ai is not None:
        transcript = str(raw_ai).strip()

    if not transcript:
        for key in ("wechat_stt", "qq_stt", "native_stt", "stt"):
            val = rec.get(key)
            if isinstance(val, str) and val.strip():
                transcript = val.strip()
                break
    return transcript, tone[:48]


def _extract_video_summary(rec: Dict[str, Any]) -> str:
    """Cleanly extract video takeaway/title without leaking usage/model metadata dicts."""
    raw_vs = rec.get("video_summary")
    if isinstance(raw_vs, dict):
        parts: List[str] = []
        title = str(raw_vs.get("title_or_author") or raw_vs.get("title") or "").strip()
        takeaway = str(raw_vs.get("one_line_takeaway") or raw_vs.get("summary") or raw_vs.get("visual_summary") or "").strip()
        if title and not title.startswith("无"):
            parts.append(title[:60])
        if takeaway:
            parts.append(takeaway[:110])
        if parts:
            return " | ".join(parts)
    elif isinstance(raw_vs, str) and raw_vs.strip():
        return raw_vs.strip()[:160]
    return str(rec.get("description") or "").strip()[:140]


def _escape_fences(text: str) -> str:
    """Prevent accidental or adversarial closing of Markdown code fences in transcripts."""
    return text.replace("```", "'''")


def parse_json_chat(
    path: Path, target_names: Sequence[str], self_names: Sequence[str]
) -> List[ChatMessage]:
    data = json.loads(_read_text_auto(path))
    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        records = (
            data.get("messages")
            or data.get("records")
            or data.get("data")
            or data.get("items")
            or []
        )
    else:
        records = []

    out: List[ChatMessage] = []
    last_dt: Optional[datetime] = None
    last_epoch: Optional[float] = None
    last_ts_str = ""

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            continue
        raw_ts = (
            rec.get("timestamp_iso")
            or rec.get("datetime_norm")
            or rec.get("datetime")
            or rec.get("timestamp")
            or rec.get("timestamp_group")
            or rec.get("time")
            or rec.get("StrTime")
            or ""
        )
        dt, epoch, ts_str = parse_timestamp(raw_ts)
        if dt is not None:
            last_dt, last_epoch, last_ts_str = dt, epoch, ts_str
        else:
            dt, epoch = last_dt, last_epoch
            ts_str = ts_str or last_ts_str

        sender = str(
            rec.get("sender")
            or rec.get("nickname")
            or rec.get("from")
            or rec.get("NickName")
            or ""
        ).strip()

        voice_transcript, voice_tone = _extract_voice_fields(rec)
        video_summary = _extract_video_summary(rec)
        description = str(rec.get("description") or "").strip()

        raw_type = rec.get("type") or rec.get("msg_type") or "text"
        mtype = _normalize_msg_type(
            raw_type,
            has_voice=bool(voice_transcript),
            has_video=bool(rec.get("video_summary")),
        )
        if mtype == "timestamp":
            continue

        text = str(
            rec.get("text")
            or rec.get("content")
            or rec.get("message")
            or rec.get("StrContent")
            or ""
        ).strip()
        quote_text = str(rec.get("quote_text") or rec.get("quote") or "").strip()

        media_note = ""
        if mtype == "voice":
            # Keep spoken transcript inside media_note so STT punctuation never pollutes typing stats
            transcript = voice_transcript or text
            text = ""
            if transcript and voice_tone:
                media_note = f"[语音] {transcript}（语气：{voice_tone}）"
            elif transcript:
                media_note = f"[语音] {transcript}"
            else:
                media_note = "[语音消息]"
        elif mtype == "video":
            summary = video_summary or description
            media_note = f"[视频] {summary}" if summary else "[视频消息]"
        elif mtype == "sticker":
            media_note = f"[表情包] {description}" if description else "[表情包]"
        elif mtype == "image":
            media_note = f"[图片] {description}" if description else "[图片]"
        elif description and not text:
            media_note = f"[{mtype}] {description}"

        role = _classify_role(sender, mtype, target_names, self_names)
        platform = str(rec.get("platform") or rec.get("source") or "").strip()
        out.append(
            ChatMessage(
                index=idx,
                timestamp=dt,
                epoch_sec=epoch,
                timestamp_str=ts_str,
                sender=sender,
                role=role,
                msg_type=mtype,
                text=text,
                quote_text=quote_text,
                media_note=media_note,
                platform=platform,
            )
        )
    return out


def _parse_bool_flag(raw: Any) -> Optional[bool]:
    if raw is None:
        return None
    s = str(raw).strip().lower()
    if s in {"1", "true", "yes", "是"}:
        return True
    if s in {"0", "false", "no", "否"}:
        return False
    return None


def parse_csv_chat(
    path: Path, target_names: Sequence[str], self_names: Sequence[str]
) -> List[ChatMessage]:
    out: List[ChatMessage] = []
    content = _read_text_auto(path)
    reader = csv.DictReader(content.splitlines())
    for idx, row in enumerate(reader):
        ts_raw = (
            row.get("StrTime")
            or row.get("timestamp")
            or row.get("time")
            or row.get("date")
            or row.get("时间")
            or ""
        )
        is_sender_flag = _parse_bool_flag(
            row.get("IsSender") if "IsSender" in row else row.get("is_sender")
        )
        sender = (
            row.get("NickName")
            or row.get("Remark")
            or row.get("sender")
            or row.get("from")
            or row.get("发送者")
            or row.get("昵称")
            or ""
        ).strip()
        text = (
            row.get("StrContent")
            or row.get("content")
            or row.get("text")
            or row.get("message")
            or row.get("内容")
            or ""
        ).strip()
        raw_type = row.get("Type") or row.get("type") or row.get("类型") or "text"
        mtype = _normalize_msg_type(raw_type, has_voice=False, has_video=False)
        dt, epoch, ts_str = parse_timestamp(ts_raw)
        role = _classify_role(
            sender,
            mtype,
            target_names,
            self_names,
            is_sender_flag=is_sender_flag,
        )
        if role == "system":
            continue
        if text or mtype != "text":
            out.append(
                ChatMessage(
                    index=idx,
                    timestamp=dt,
                    epoch_sec=epoch,
                    timestamp_str=ts_str,
                    sender=sender,
                    role=role,
                    msg_type=mtype,
                    text=text,
                )
            )
    return out


# 1) "2026-08-01 10:00:00 Name(123)" or "2026-08-01 10:00:00 Name: inline text"
_LINE_TS_FIRST = re.compile(
    r"^(\d{4}[-/年]\d{1,2}[-/月]\d{1,2}日?\s+\d{1,2}:\d{2}(?::\d{2})?)\s+(.+)$"
)
# 2) "Name 2026-08-01 10:00:00"
_LINE_SENDER_FIRST_TS = re.compile(
    r"^(.+?)\s+(\d{4}[-/年]\d{1,2}[-/月]\d{1,2}日?\s+\d{1,2}:\d{2}(?::\d{2})?)\s*$"
)
# 3) "Name: text" or "Name：text" (spaces optional after colon)
_LINE_SENDER_COLON = re.compile(r"^(?:\*\*)?([^:\uff1a\n]{1,30})(?:\*\*)?[:\uff1a]\s*(.+)$")


def parse_text_lines(
    lines: Iterable[str], target_names: Sequence[str], self_names: Sequence[str]
) -> List[ChatMessage]:
    out: List[ChatMessage] = []
    current: Optional[ChatMessage] = None
    last_dt: Optional[datetime] = None
    last_epoch: Optional[float] = None
    last_ts_str = ""
    idx = 0

    def _flush_current() -> None:
        nonlocal current
        if current is not None:
            out.append(current)
            current = None

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        stripped = line.strip()
        if not stripped or stripped.startswith("===="):
            continue

        # Case A: Timestamp first ("2026-08-01 10:00:00 Name" or "2026-08-01 10:00:00 Name: msg")
        m_ts = _LINE_TS_FIRST.match(stripped)
        if m_ts:
            _flush_current()
            ts_raw, rest = m_ts.groups()
            dt, epoch, ts_str = parse_timestamp(ts_raw)
            if dt:
                last_dt, last_epoch, last_ts_str = dt, epoch, ts_str

            inline_body = ""
            sender_part = rest.strip()
            m_rc = _LINE_SENDER_COLON.match(sender_part)
            if m_rc:
                cand_sender, cand_body = m_rc.groups()
                if _classify_role(cand_sender, "text", target_names, self_names) in {"target", "self"}:
                    sender_part = cand_sender.strip()
                    inline_body = cand_body.strip()

            role = _classify_role(sender_part, "text", target_names, self_names)
            current = ChatMessage(
                index=idx,
                timestamp=dt or last_dt,
                epoch_sec=epoch if epoch is not None else last_epoch,
                timestamp_str=ts_str or last_ts_str,
                sender=sender_part,
                role=role,
                msg_type="text",
                text=inline_body,
            )
            idx += 1
            continue

        # Case B: Sender first, timestamp second ("Name 2026-08-01 10:00:00")
        m_sf = _LINE_SENDER_FIRST_TS.match(stripped)
        if m_sf:
            cand_sender, ts_raw = m_sf.groups()
            role = _classify_role(cand_sender, "text", target_names, self_names)
            if role in {"target", "self"}:
                _flush_current()
                dt, epoch, ts_str = parse_timestamp(ts_raw)
                if dt:
                    last_dt, last_epoch, last_ts_str = dt, epoch, ts_str
                current = ChatMessage(
                    index=idx,
                    timestamp=dt or last_dt,
                    epoch_sec=epoch if epoch is not None else last_epoch,
                    timestamp_str=ts_str or last_ts_str,
                    sender=cand_sender.strip(),
                    role=role,
                    msg_type="text",
                    text="",
                )
                idx += 1
                continue

        # Case C: Standalone date/time heading (common in Markdown transcripts)
        if len(stripped) <= 32 and re.fullmatch(r"[#\s\d:/\-年月的日星期周]+", stripped):
            dt_only, epoch_only, ts_only = parse_timestamp(stripped.lstrip("# ").strip())
            if dt_only is not None:
                _flush_current()
                last_dt, last_epoch, last_ts_str = dt_only, epoch_only, ts_only
                continue

        # Case D: Inline "Sender: message" or "Sender：message" (supports multi-line continuation)
        m_inline = _LINE_SENDER_COLON.match(stripped)
        if m_inline:
            sender_cand, body = m_inline.groups()
            role = _classify_role(sender_cand, "text", target_names, self_names)
            if role in {"target", "self"}:
                _flush_current()
                current = ChatMessage(
                    index=idx,
                    timestamp=last_dt,
                    epoch_sec=last_epoch,
                    timestamp_str=last_ts_str,
                    sender=sender_cand.strip(),
                    role=role,
                    msg_type="text",
                    text=body.strip(),
                )
                idx += 1
                continue

        # Continuation line for active message
        if current is not None:
            current.text = f"{current.text}\n{stripped}" if current.text else stripped

    _flush_current()
    return out


def parse_html_chat(
    path: Path, target_names: Sequence[str], self_names: Sequence[str]
) -> List[ChatMessage]:
    raw = _read_text_auto(path)
    extractor = _HTMLTextExtractor()
    extractor.feed(raw)
    return parse_text_lines(extractor.get_lines(), target_names, self_names)


def parse_mht_chat(
    path: Path, target_names: Sequence[str], self_names: Sequence[str]
) -> List[ChatMessage]:
    """Decode MIME multipart QQ MHT archives cleanly, skipping Base64 image blobs."""
    raw_bytes = path.read_bytes()
    msg = email.message_from_bytes(raw_bytes)
    text_chunks: List[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = (part.get_content_type() or "").lower()
            if ctype not in {"text/html", "text/plain"}:
                continue
            payload = part.get_payload(decode=True)
            if not payload:
                continue
            charset = part.get_content_charset()
            decoded = None
            for enc in ([charset] if charset else []) + ["utf-8", "gb18030"]:
                try:
                    decoded = payload.decode(enc)
                    break
                except (LookupError, UnicodeDecodeError):
                    continue
            if decoded is None:
                decoded = payload.decode("utf-8", errors="replace")
            if ctype == "text/html":
                extractor = _HTMLTextExtractor()
                extractor.feed(decoded)
                text_chunks.extend(extractor.get_lines())
            else:
                text_chunks.extend(decoded.splitlines())
    else:
        payload = msg.get_payload(decode=True)
        decoded = (payload or raw_bytes).decode("utf-8", errors="replace")
        extractor = _HTMLTextExtractor()
        extractor.feed(decoded)
        text_chunks.extend(extractor.get_lines())

    return parse_text_lines(text_chunks, target_names, self_names)


def load_chat_file(
    path: Path, target_names: Sequence[str], self_names: Sequence[str]
) -> List[ChatMessage]:
    fmt = detect_format(path)
    if fmt == "json":
        return parse_json_chat(path, target_names, self_names)
    if fmt == "csv":
        return parse_csv_chat(path, target_names, self_names)
    if fmt == "html":
        return parse_html_chat(path, target_names, self_names)
    if fmt == "mht":
        return parse_mht_chat(path, target_names, self_names)
    lines = _read_text_auto(path).splitlines()
    return parse_text_lines(lines, target_names, self_names)


# ─── Micro-Linguistic DNA Analytics ────────────────────────────────────────────

CJK_SEQ_RE = re.compile(r"[\u4e00-\u9fff]{2,}")
EN_WORD_RE = re.compile(r"[A-Za-z][A-Za-z']{1,}")
PLACEHOLDER_RE = re.compile(r"\[[A-Z_]+_REDACTED\]")
EMOJI_RE = re.compile(
    r"[\U0001F300-\U0001F9FF\U00002600-\U000027BF\U0001FA70-\U0001FAFF]+"
)
LAUGHTER_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("哈哈(2字)", re.compile(r"(?<!哈)哈哈(?!哈)")),
    ("哈哈哈(3字)", re.compile(r"(?<!哈)哈哈哈(?!哈)")),
    ("哈哈哈哈+(4字+)", re.compile(r"哈{4,}")),
    ("hh/hhh", re.compile(r"(?i)(?<![a-z])h{2,}(?![a-z])")),
    ("嘿嘿", re.compile(r"嘿{2,}")),
    ("笑死/xswl", re.compile(r"(?i)(?:笑死|xswl)")),
    ("呵呵", re.compile(r"呵{2,}")),
    ("lol/lmao/haha", re.compile(r"(?i)(?<![a-z])(?:lol|lmao|haha+)(?![a-z])")),
)

SINGLE_CHAR_PARTICLES = ("嗯", "哦", "噢", "啊", "呀", "吧", "呢", "嘛", "啦", "咯", "唉")
MULTI_CHAR_PARTICLES = (
    "嗯嗯", "哦哦", "呜呜", "卧槽", "天哪", "真的", "其实", "感觉",
    "好吧", "行吧", "算了", "没事", "随便", "不知道", "无语", "离谱",
)

STOP_NGRAMS = {
    "就是", "不是", "还是", "但是", "因为", "所以", "如果", "虽然", "然后",
    "一个", "这个", "那个", "什么", "怎么", "为什么", "可以", "没有", "已经",
    "现在", "今天", "明天", "昨天", "时候", "觉得", "应该", "可能", "一样",
    "一下", "一点", "有点", "真的", "自己", "我们", "你们", "他们",
    "不会", "不能", "不要", "知道", "看看", "这么", "那么", "这里", "那里",
    "的话", "东西", "地方", "问题", "意思", "一直", "比较", "非常", "特别",
}

TENSION_KEYWORDS = (
    "算了", "随便", "不想聊", "无语", "烦死了", "生气", "别说了", "懒得",
    "为什么不回", "你总是", "吵架", "道歉", "对不起", "失望", "委屈", "冷战",
    "不回消息", "分手", "别找我", "有病", "滚", "烦不烦", "好吧。", "哦。",
    "whatever", "leave me alone", "forget it", "don't care", "annoying", "tired of",
)

WARM_KEYWORDS = (
    "想你", "喜欢", "抱抱", "晚安", "早安", "辛苦", "小心", "照顾好", "开心",
    "心动", "可爱", "乖", "宝贝", "谢谢", "陪你", "一起", "好吃", "等你",
    "舍不得", "还好有你", "太好了", "miss you", "good night", "take care", "love",
)

BURST_MAX_GAP_SECONDS = 180.0


def _clean_for_length(text: str) -> str:
    return PLACEHOLDER_RE.sub("", text).strip()


def _percentile(sorted_vals: Sequence[int], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * p
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def _mine_catchphrases(texts: Sequence[str], top_k: int = 18) -> List[Tuple[str, int]]:
    """Pure-stdlib Chinese 2-4 char & English bigram phrase miner."""
    ngram_counts: Counter[str] = Counter()
    for text in texts:
        cleaned = re.sub(r"\[[^\]]+\]", " ", text)
        seen_in_msg = set()
        for seg in CJK_SEQ_RE.findall(cleaned):
            seg_len = len(seg)
            for n in (2, 3, 4):
                if seg_len < n:
                    continue
                for i in range(seg_len - n + 1):
                    gram = seg[i : i + n]
                    if gram in STOP_NGRAMS or len(set(gram)) == 1:
                        continue
                    if gram not in seen_in_msg:
                        ngram_counts[gram] += 1
                        seen_in_msg.add(gram)

        # Also mine English bigrams when English words are present
        en_words = [w.lower() for w in EN_WORD_RE.findall(cleaned)]
        for a, b in zip(en_words, en_words[1:]):
            gram = f"{a} {b}"
            if gram not in seen_in_msg:
                ngram_counts[gram] += 1
                seen_in_msg.add(gram)

    min_freq = max(3, len(texts) // 250)
    candidates = [(g, c) for g, c in ngram_counts.items() if c >= min_freq]
    candidates.sort(key=lambda item: (-item[1], -len(item[0])))

    selected: List[Tuple[str, int]] = []
    for gram, count in candidates:
        redundant = False
        for kept, kept_count in selected:
            if gram in kept and count <= kept_count * 1.35:
                redundant = True
                break
        if not redundant:
            selected.append((gram, count))
        if len(selected) >= top_k:
            break
    return selected


def compute_linguistic_dna(messages: Sequence[ChatMessage]) -> Dict[str, Any]:
    content_msgs = [m for m in messages if m.role in {"target", "self"}]
    target_msgs = [m for m in content_msgs if m.role == "target"]
    self_msgs = [m for m in content_msgs if m.role == "self"]

    # Pure typed text messages only (excludes voice STT transcripts so punctuation/length stay faithful)
    typed_texts = [_clean_for_length(m.text) for m in target_msgs if m.msg_type == "text" and _clean_for_length(m.text)]
    lengths = sorted(len(t) for t in typed_texts)

    # Burst analysis: consecutive target messages within BURST_MAX_GAP_SECONDS
    bursts: List[int] = []
    run = 0
    last_target_epoch: Optional[float] = None
    for m in content_msgs:
        if m.role == "target":
            if (
                run > 0
                and last_target_epoch is not None
                and m.epoch_sec is not None
                and (m.epoch_sec - last_target_epoch) > BURST_MAX_GAP_SECONDS
            ):
                bursts.append(run)
                run = 1
            else:
                run += 1
            last_target_epoch = m.epoch_sec
        else:
            if run > 0:
                bursts.append(run)
                run = 0
            last_target_epoch = None
    if run > 0:
        bursts.append(run)

    burst_dist = {
        "single_1": sum(1 for b in bursts if b == 1),
        "short_2_3": sum(1 for b in bursts if 2 <= b <= 3),
        "multi_4_plus": sum(1 for b in bursts if b >= 4),
    }

    total_text_n = max(1, len(typed_texts))
    ends_with_period = sum(1 for t in typed_texts if t.endswith("。"))
    has_internal_space = sum(
        1 for t in typed_texts if re.search(r"[\u4e00-\u9fff]\s+[\u4e00-\u9fff]", t)
    )
    short_1_3_chars = sum(1 for t in typed_texts if 1 <= len(t) <= 3)

    joined_text = "\n".join(typed_texts)
    punct_counts = {
        "句号(。)": joined_text.count("。"),
        "逗号(，)": joined_text.count("，"),
        "问号(？/?)": joined_text.count("？") + joined_text.count("?"),
        "叹号(！/!)": joined_text.count("！") + joined_text.count("!"),
        "省略号(…/...)": joined_text.count("…") + joined_text.count("..."),
        "波浪号(～/~)": joined_text.count("～") + joined_text.count("~"),
    }

    laughter_counts = {
        label: len(pat.findall(joined_text)) for label, pat in LAUGHTER_PATTERNS
    }

    # Count particles cleanly: single-char particles only when standalone or clause-final
    particle_counts: Dict[str, int] = {}
    for ch in SINGLE_CHAR_PARTICLES:
        pat = re.compile(rf"(?:^{ch}+$|{ch}(?:[\s\uff0c\u3002\uff01\uff1f!?~～…]|$))")
        cnt = sum(1 for t in typed_texts if pat.search(t))
        if cnt > 0:
            particle_counts[ch] = cnt
    for tok in MULTI_CHAR_PARTICLES:
        cnt = sum(1 for t in typed_texts if tok in t)
        if cnt > 0:
            particle_counts[tok] = cnt
    top_particles = sorted(particle_counts.items(), key=lambda x: -x[1])[:15]

    emojis = Counter(EMOJI_RE.findall(joined_text)).most_common(12)

    # Time-of-day distribution & conversation initiator stats
    hour_buckets = {"late_night_00_05": 0, "morning_06_11": 0, "afternoon_12_17": 0, "evening_18_23": 0}
    target_initiations = 0
    self_initiations = 0
    prev_epoch: Optional[float] = None

    for m in content_msgs:
        if m.timestamp is not None:
            if m.role == "target":
                h = m.timestamp.hour
                if 0 <= h <= 5:
                    hour_buckets["late_night_00_05"] += 1
                elif 6 <= h <= 11:
                    hour_buckets["morning_06_11"] += 1
                elif 12 <= h <= 17:
                    hour_buckets["afternoon_12_17"] += 1
                else:
                    hour_buckets["evening_18_23"] += 1

        if m.epoch_sec is not None:
            if prev_epoch is None or (m.epoch_sec - prev_epoch) >= 180 * 60:
                if m.role == "target":
                    target_initiations += 1
                elif m.role == "self":
                    self_initiations += 1
            prev_epoch = m.epoch_sec

    type_counts = Counter(m.msg_type for m in target_msgs)
    quote_count = sum(1 for m in target_msgs if m.quote_text)
    sticker_notes = [m.media_note for m in target_msgs if m.msg_type == "sticker" and m.media_note]
    sticker_keywords = _mine_catchphrases(sticker_notes, top_k=10) if sticker_notes else []

    # Include voice transcripts (text only, excluding tone annotation) in spoken catchphrase mining
    spoken_texts = list(typed_texts)
    for m in target_msgs:
        if m.msg_type == "voice" and m.media_note.startswith("[语音] "):
            spoken = m.media_note[5:].split("（语气：", 1)[0].strip()
            if spoken:
                spoken_texts.append(spoken)

    # Phase evolution (split chronologically into 3 buckets)
    dated_content = [m for m in content_msgs if m.timestamp is not None]
    phases: List[Dict[str, Any]] = []
    if len(dated_content) >= 30:
        chunk_size = len(dated_content) // 3
        labels = ("前期", "中期", "后期")
        for i, label in enumerate(labels):
            part = dated_content[i * chunk_size : (i + 1) * chunk_size if i < 2 else len(dated_content)]
            p_target = [m for m in part if m.role == "target"]
            p_texts = [_clean_for_length(m.text) for m in p_target if m.msg_type == "text" and _clean_for_length(m.text)]
            p_night = sum(1 for m in p_target if m.timestamp and 0 <= m.timestamp.hour <= 5)
            phases.append(
                {
                    "phase": label,
                    "start": part[0].timestamp_str,
                    "end": part[-1].timestamp_str,
                    "total_msgs": len(part),
                    "target_msgs": len(p_target),
                    "target_ratio_pct": round(100.0 * len(p_target) / max(1, len(part)), 1),
                    "avg_chars": round(sum(len(t) for t in p_texts) / max(1, len(p_texts)), 1),
                    "late_night_pct": round(100.0 * p_night / max(1, len(p_target)), 1),
                }
            )

    dated_all = [m.timestamp_str for m in content_msgs if m.timestamp_str]
    total_init = target_initiations + self_initiations

    return {
        "overview": {
            "total_content_messages": len(content_msgs),
            "target_messages": len(target_msgs),
            "self_messages": len(self_msgs),
            "target_share_pct": round(100.0 * len(target_msgs) / max(1, len(content_msgs)), 1),
            "first_timestamp": dated_all[0] if dated_all else "",
            "last_timestamp": dated_all[-1] if dated_all else "",
            "target_initiations": target_initiations,
            "self_initiations": self_initiations,
            "target_initiation_pct": round(100.0 * target_initiations / max(1, total_init), 1),
            "recommended_distillation_mode": "map_reduce_full" if len(content_msgs) > 1500 else "direct_full",
        },
        "burst_and_length": {
            "total_turns": len(bursts),
            "avg_msgs_per_turn": round(sum(bursts) / max(1, len(bursts)), 2),
            "max_burst": max(bursts) if bursts else 0,
            "burst_distribution": burst_dist,
            "char_median": round(_percentile(lengths, 0.5), 1),
            "char_p25": round(_percentile(lengths, 0.25), 1),
            "char_p75": round(_percentile(lengths, 0.75), 1),
            "char_p90": round(_percentile(lengths, 0.90), 1),
            "short_1_3_char_pct": round(100.0 * short_1_3_chars / total_text_n, 1),
        },
        "punctuation_and_style": {
            "ends_with_period_pct": round(100.0 * ends_with_period / total_text_n, 1),
            "space_separated_pct": round(100.0 * has_internal_space / total_text_n, 1),
            "punctuation_counts": punct_counts,
            "laughter_counts": {k: v for k, v in laughter_counts.items() if v > 0},
            "top_particles": top_particles,
            "top_catchphrases": _mine_catchphrases(spoken_texts, top_k=18),
            "top_emojis": emojis,
        },
        "multimedia_and_time": {
            "message_types": dict(type_counts),
            "quote_reply_count": quote_count,
            "sticker_style_keywords": sticker_keywords,
            "hour_buckets": hour_buckets,
        },
        "phases": phases,
    }


# ─── Stratified Two-Way Dialogue Sampling ──────────────────────────────────────

def _split_sessions(messages: Sequence[ChatMessage], gap_minutes: int = 45) -> List[List[ChatMessage]]:
    content = [m for m in messages if m.role in {"target", "self"}]
    if not content:
        return []
    sessions: List[List[ChatMessage]] = []
    cur: List[ChatMessage] = [content[0]]
    for prev, nxt in zip(content, content[1:]):
        split = False
        if prev.epoch_sec is not None and nxt.epoch_sec is not None:
            if (nxt.epoch_sec - prev.epoch_sec) >= gap_minutes * 60:
                split = True
        if len(cur) >= 60:
            split = True
        if split:
            sessions.append(cur)
            cur = [nxt]
        else:
            cur.append(nxt)
    if cur:
        sessions.append(cur)
    return sessions


def _extract_window(session: Sequence[ChatMessage], center_idx: int, radius: int = 4) -> List[ChatMessage]:
    start = max(0, center_idx - radius)
    end = min(len(session), center_idx + radius + 1)
    return list(session[start:end])


def _window_has_both_sides(win: Sequence[ChatMessage]) -> bool:
    roles = {m.role for m in win}
    return "target" in roles and "self" in roles


def sample_stratified_dialogues(
    messages: Sequence[ChatMessage],
    max_per_category: int = 3,
) -> Dict[str, List[List[ChatMessage]]]:
    sessions = _split_sessions(messages)
    if not sessions:
        return {}

    used_ranges: List[Tuple[int, int]] = []

    def _overlaps(win: Sequence[ChatMessage]) -> bool:
        lo, hi = win[0].index, win[-1].index
        for a, b in used_ranges:
            if not (hi < a or lo > b):
                return True
        return False

    def _claim(win: Sequence[ChatMessage]) -> bool:
        if not win or _overlaps(win):
            return False
        used_ranges.append((win[0].index, win[-1].index))
        return True

    tension_cands: List[Tuple[float, List[ChatMessage]]] = []
    warm_cands: List[Tuple[float, List[ChatMessage]]] = []
    night_cands: List[Tuple[float, List[ChatMessage]]] = []
    burst_cands: List[Tuple[float, List[ChatMessage]]] = []
    media_cands: List[Tuple[float, List[ChatMessage]]] = []
    casual_by_phase: List[List[List[ChatMessage]]] = [[], [], []]

    total_sessions = len(sessions)
    for s_idx, sess in enumerate(sessions):
        # Allow 2-3 message sessions so short cold/brush-off exchanges are preserved
        if len(sess) < 2:
            continue
        phase_bucket = min(2, (s_idx * 3) // max(1, total_sessions))

        if len(sess) >= 4:
            mid_win = _extract_window(sess, len(sess) // 2, radius=4)
            if _window_has_both_sides(mid_win) and sum(1 for m in mid_win if m.role == "target" and (m.text or m.media_note)) >= 2:
                casual_by_phase[phase_bucket].append(mid_win)

        run = 0
        last_target_epoch: Optional[float] = None
        for i, m in enumerate(sess):
            semantic_text = m.text or m.media_note
            sem_low = semantic_text.lower()
            if m.role == "target":
                if (
                    run > 0
                    and last_target_epoch is not None
                    and m.epoch_sec is not None
                    and (m.epoch_sec - last_target_epoch) > BURST_MAX_GAP_SECONDS
                ):
                    run = 1
                else:
                    run += 1
                last_target_epoch = m.epoch_sec
            else:
                run = 0
                last_target_epoch = None

            # High-tension / conflict / cold short reply
            t_score = 0.0
            if m.role == "target" and semantic_text:
                for kw in TENSION_KEYWORDS:
                    if kw in sem_low:
                        t_score += 2.0
                if m.msg_type == "text" and m.text.endswith("。") and len(m.text) <= 12:
                    t_score += 1.2
                if len(sess) <= 3 and m.msg_type == "text" and m.text in {"哦", "哦。", "嗯。", "行吧", "随便"}:
                    t_score += 2.0
            if t_score >= 2.0:
                win = _extract_window(sess, i, radius=4)
                if _window_has_both_sides(win):
                    tension_cands.append((t_score, win))

            # Warmth / affection / vulnerability
            w_score = 0.0
            if m.role == "target" and semantic_text:
                for kw in WARM_KEYWORDS:
                    if kw in sem_low:
                        w_score += 1.5
                if len(semantic_text) >= 25:
                    w_score += 0.5
            if w_score >= 2.0:
                win = _extract_window(sess, i, radius=4)
                if _window_has_both_sides(win):
                    warm_cands.append((w_score, win))

            # Late-night conversations (23:00 - 05:00)
            if m.timestamp and (m.timestamp.hour >= 23 or m.timestamp.hour <= 5) and m.role == "target" and len(semantic_text) >= 6:
                win = _extract_window(sess, i, radius=4)
                if _window_has_both_sides(win):
                    night_score = sum(len(x.text or x.media_note) for x in win if x.role == "target") / 10.0
                    night_cands.append((night_score, win))

            # True rapid burst sharing (4+ messages within 3 min each)
            if run >= 4:
                win = _extract_window(sess, i, radius=4)
                if _window_has_both_sides(win):
                    burst_cands.append((float(run), win))

            # Sticker / voice / video rich exchange
            if m.role == "target" and m.msg_type in {"sticker", "voice", "video"} and m.media_note:
                win = _extract_window(sess, i, radius=3)
                if _window_has_both_sides(win):
                    m_score = sum(1.0 for x in win if x.role == "target" and x.media_note)
                    media_cands.append((m_score, win))

    def _pick_top(cands: List[Tuple[float, List[ChatMessage]]], k: int) -> List[List[ChatMessage]]:
        picked: List[List[ChatMessage]] = []
        for _, win in sorted(cands, key=lambda x: -x[0]):
            if _claim(win):
                picked.append(win)
            if len(picked) >= k:
                break
        return picked

    sampled: Dict[str, List[List[ChatMessage]]] = {}
    sampled["conflict_and_tension"] = _pick_top(tension_cands, max_per_category)
    sampled["late_night"] = _pick_top(night_cands, max_per_category)
    sampled["warmth_and_care"] = _pick_top(warm_cands, max_per_category)
    sampled["high_burst_sharing"] = _pick_top(burst_cands, max_per_category)
    sampled["multimedia_and_stickers"] = _pick_top(media_cands, max(2, max_per_category - 1))

    phase_names = ("phase_early_casual", "phase_mid_casual", "phase_late_casual")
    for p_name, bucket in zip(phase_names, casual_by_phase):
        picked: List[List[ChatMessage]] = []
        step = max(1, len(bucket) // max(1, max_per_category))
        for win in bucket[::step]:
            if _claim(win):
                picked.append(win)
            if len(picked) >= max(2, max_per_category - 1):
                break
        sampled[p_name] = picked

    return {k: v for k, v in sampled.items() if v}


# ─── Report Rendering ──────────────────────────────────────────────────────────

CATEGORY_LABELS = {
    "phase_early_casual": "前期日常互动切片",
    "phase_mid_casual": "中期日常互动切片",
    "phase_late_casual": "后期日常互动切片",
    "late_night": "深夜对话切片（23:00–05:00）",
    "conflict_and_tension": "分歧 / 烦躁 / 冷淡切片",
    "warmth_and_care": "温柔 / 关心 / 积极互动切片",
    "high_burst_sharing": "高分享欲 / 连发气泡切片",
    "multimedia_and_stickers": "表情包 / 语音 / 视频互动切片",
}


def render_analysis_markdown(
    stats: Dict[str, Any],
    sampled: Dict[str, List[List[ChatMessage]]],
    *,
    target_alias: str,
    self_alias: str,
    redaction_summary: Dict[str, int],
) -> str:
    ov = stats["overview"]
    bl = stats["burst_and_length"]
    ps = stats["punctuation_and_style"]
    mt = stats["multimedia_and_time"]

    lines: List[str] = [
        f"# 离线微语言指纹与分层对话采样包 — {target_alias}",
        "",
        "> 本文件由纯本地零网络脚本生成，已自动执行 URL 与敏感隐私脱敏。",
        "",
        "## 1. 全量盘面概览",
        f"- 有效双向消息总数：{ov['total_content_messages']} 条（{target_alias}：{ov['target_messages']} 条 [{ov['target_share_pct']}%] / {self_alias}：{ov['self_messages']} 条）",
        f"- 时间跨度：`{ov['first_timestamp'] or '未知'}` — `{ov['last_timestamp'] or '未知'}`",
        f"- 主动开启新话题（间隔≥3小时）：{target_alias} {ov['target_initiations']} 次（{ov['target_initiation_pct']}%） / {self_alias} {ov['self_initiations']} 次",
        f"- 推荐蒸馏模式：`{ov.get('recommended_distillation_mode', 'direct_full')}`（>1500 条强烈建议使用 `--full-chunks-dir` 启用 100% 全量无缝分卷 Map-Reduce 精读）",
        f"- 隐私脱敏统计：{json.dumps(redaction_summary, ensure_ascii=False) if redaction_summary else '未检出需打码项'}",
        "",
        "## 2. 气泡拆句与微语言 DNA（去 AI 味核心参数，仅统计纯打字消息）",
        f"- **真实连发节奏（间隔≤3分钟）**：共 {bl['total_turns']} 轮发言，平均每轮连发 **{bl['avg_msgs_per_turn']} 条**（最高连发 {bl['max_burst']} 条）",
        f"  - 单条即止：{bl['burst_distribution']['single_1']} 轮｜2–3 条连发：{bl['burst_distribution']['short_2_3']} 轮｜4+ 条连发：{bl['burst_distribution']['multi_4_plus']} 轮",
        f"- **单条字数分布**：P25={bl['char_p25']} 字｜中位数={bl['char_median']} 字｜P75={bl['char_p75']} 字｜P90={bl['char_p90']} 字｜极短句(1–3字)占比 **{bl['short_1_3_char_pct']}%**",
        f"- **句尾句号率**：**{ps['ends_with_period_pct']}%**（若极低，则平时绝不要用句号，句号仅用于冷淡/严肃）",
        f"- **空格断句率**：{ps['space_separated_pct']}%",
        f"- **标点计数**：{json.dumps(ps['punctuation_counts'], ensure_ascii=False)}",
        f"- **笑声指纹**：{json.dumps(ps['laughter_counts'], ensure_ascii=False) if ps['laughter_counts'] else '极少文字笑声'}",
        "",
    ]

    if ps["top_particles"]:
        parts = "、".join(f"`{w}`({c})" for w, c in ps["top_particles"])
        lines.append(f"- **高频语气词**：{parts}")
    if ps["top_catchphrases"]:
        phrases = "、".join(f"`{w}`({c})" for w, c in ps["top_catchphrases"])
        lines.append(f"- **实证高频短语 / 疑似口头禅**：{phrases}")
    if ps["top_emojis"]:
        emjs = "、".join(f"{e}({c})" for e, c in ps["top_emojis"])
        lines.append(f"- **高频 Emoji**：{emjs}")

    lines.extend(
        [
            "",
            "## 3. 多媒体表达与活跃时段",
            f"- 消息类型分布：{json.dumps(mt['message_types'], ensure_ascii=False)}",
            f"- 引用回复次数：{mt['quote_reply_count']}",
            f"- 活跃时段分布（{target_alias}）：{json.dumps(mt['hour_buckets'], ensure_ascii=False)}",
        ]
    )
    if mt["sticker_style_keywords"]:
        sk = "、".join(f"`{w}`({c})" for w, c in mt["sticker_style_keywords"])
        lines.append(f"- 表情包常见语义风格词：{sk}")

    if stats["phases"]:
        lines.extend(
            [
                "",
                "## 4. 关系三阶段趋势演变",
                "| 阶段 | 时间范围 | 总条数 | 对方占比 | 对方平均字数 | 深夜占比 |",
                "| :--- | :--- | ---: | ---: | ---: | ---: |",
            ]
        )
        for ph in stats["phases"]:
            lines.append(
                f"| {ph['phase']} | {ph['start']} ~ {ph['end']} | {ph['total_msgs']} "
                f"| {ph['target_ratio_pct']}% | {ph['avg_chars']} | {ph['late_night_pct']}% |"
            )

    lines.extend(["", "## 5. 脱敏分层双向对话切片（用于提取真实语感与 Few-Shot 锚点）", ""])
    for cat_key, windows in sampled.items():
        title = CATEGORY_LABELS.get(cat_key, cat_key)
        lines.append(f"### {title}")
        lines.append("")
        for idx, win in enumerate(windows, 1):
            ts_head = win[0].timestamp_str or "无时间戳"
            lines.append(f"#### 切片 {idx}（{ts_head}）")
            lines.append("```text")
            for m in win:
                speaker = target_alias if m.role == "target" else self_alias
                body_parts: List[str] = []
                if m.quote_text:
                    body_parts.append(f"[引用: {m.quote_text}]")
                if m.text:
                    body_parts.append(m.text)
                if m.media_note and (not m.text or m.media_note not in m.text):
                    body_parts.append(m.media_note)
                body = " ".join(body_parts).strip() or f"[{m.msg_type}]"
                lines.append(f"{speaker}: {_escape_fences(body)}")
            lines.append("```")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _merge_chronologically(batches: Sequence[List[ChatMessage]]) -> List[ChatMessage]:
    """Merge multi-file message batches stably without pushing undated lines to the front."""
    tagged: List[Tuple[int, ChatMessage]] = []
    seq = 0
    for batch in batches:
        # Propagate nearest preceding epoch within the same file for undated continuation messages
        carried_epoch: Optional[float] = None
        for msg in batch:
            if msg.epoch_sec is not None:
                carried_epoch = msg.epoch_sec
            else:
                msg.epoch_sec = carried_epoch
            tagged.append((seq, msg))
            seq += 1

    dated_items = [(s, m) for s, m in tagged if m.epoch_sec is not None]
    if len(dated_items) >= len(tagged) // 2 and dated_items:
        # Undated messages stay at the tail in original order rather than polluting early phase
        max_epoch = max(m.epoch_sec or 0.0 for _, m in dated_items) + 1.0
        tagged.sort(key=lambda pair: (pair[1].epoch_sec if pair[1].epoch_sec is not None else max_epoch, pair[0]))

    merged: List[ChatMessage] = []
    for new_idx, (_, msg) in enumerate(tagged):
        msg.index = new_idx
        merged.append(msg)
    return merged


SYSTEM_EVENT_CUES = ("撤回", "通话", "朋友", "验证", "拍了拍", "红包", "转账", "拒收", "recalled", "call")


def _assert_safe_output_dir(path: Path) -> None:
    """Reject symlinked directories anywhere along the target chain."""
    cur = path
    for candidate in (cur, *cur.parents):
        if candidate.exists() and candidate.is_symlink():
            raise ValueError(f"Refusing to write through symlinked path: {candidate}")


def _format_message_body(m: ChatMessage) -> str:
    body_parts: List[str] = []
    if m.quote_text:
        q = m.quote_text.replace("\n", " ").strip()
        if len(q) > 48:
            q = q[:48] + "…"
        body_parts.append(f"[引用: {q}]")
    if m.text:
        body_parts.append(m.text.replace("\n", " "))
    if m.media_note and (not m.text or m.media_note not in m.text):
        body_parts.append(m.media_note.replace("\n", " "))
    return _escape_fences(" ".join(body_parts).strip() or f"[{m.msg_type}]")


def export_full_chunks(
    messages: Sequence[ChatMessage],
    chunks_dir: Path,
    *,
    target_alias: str,
    self_alias: str,
    chunk_max_msgs: int = 1200,
    chunk_max_chars: int = 28000,
) -> Dict[str, Any]:
    """Export 100% of redacted dialogue chronologically into continuous chunks for Map-Reduce.

    Splits preferentially at natural conversation boundaries (>=30 min silence)
    and verifies exact 100% content-message coverage in ``chunks_manifest.json``.
    """
    _assert_safe_output_dir(chunks_dir)
    chunks_dir.mkdir(parents=True, exist_ok=True)

    # Keep every target/self message plus meaningful system cues (calls/recalls/friend notices)
    stream: List[ChatMessage] = []
    for m in messages:
        if m.role in {"target", "self"}:
            stream.append(m)
        elif m.role == "system":
            combined = f"{m.text} {m.media_note}".lower()
            if any(cue in combined for cue in SYSTEM_EVENT_CUES):
                stream.append(m)

    total_content = sum(1 for m in stream if m.role in {"target", "self"})
    max_msgs = max(50, int(chunk_max_msgs))
    max_chars = max(2000, int(chunk_max_chars))
    soft_msgs = int(max_msgs * 0.8)
    soft_chars = int(max_chars * 0.8)

    chunk_groups: List[List[ChatMessage]] = []
    cur_group: List[ChatMessage] = []
    cur_content_n = 0
    cur_chars = 0
    prev_epoch: Optional[float] = None

    for m in stream:
        est_len = len(m.text) + len(m.media_note) + min(len(m.quote_text), 48) + 16
        gap_sec = (
            (m.epoch_sec - prev_epoch)
            if (prev_epoch is not None and m.epoch_sec is not None)
            else 0.0
        )
        at_natural_break = gap_sec >= 1800.0
        should_split = False
        if cur_group and cur_content_n > 0:
            if cur_content_n >= max_msgs or (cur_chars + est_len) >= max_chars:
                should_split = True
            elif at_natural_break and (cur_content_n >= soft_msgs or cur_chars >= soft_chars):
                should_split = True

        if should_split:
            chunk_groups.append(cur_group)
            cur_group = []
            cur_content_n = 0
            cur_chars = 0

        cur_group.append(m)
        if m.role in {"target", "self"}:
            cur_content_n += 1
        cur_chars += est_len
        if m.epoch_sec is not None:
            prev_epoch = m.epoch_sec

    if cur_group:
        chunk_groups.append(cur_group)

    # Remove stale numbered chunk files from previous runs if chunk count shrunk
    expected_names = {f"chunk_{i:02d}.md" for i in range(1, len(chunk_groups) + 1)}
    for existing in chunks_dir.iterdir():
        if (
            not existing.is_symlink()
            and existing.is_file()
            and re.fullmatch(r"chunk_\d+\.md", existing.name)
            and existing.name not in expected_names
        ):
            existing.unlink()

    manifest_chunks: List[Dict[str, Any]] = []
    written_content = 0

    for idx, grp in enumerate(chunk_groups, 1):
        fname = f"chunk_{idx:02d}.md"
        fpath = chunks_dir / fname
        if fpath.exists() and fpath.is_symlink():
            raise ValueError(f"Refusing to overwrite symlinked chunk file: {fpath}")

        content_in_grp = [m for m in grp if m.role in {"target", "self"}]
        target_n = sum(1 for m in content_in_grp if m.role == "target")
        self_n = sum(1 for m in content_in_grp if m.role == "self")
        dated = [m.timestamp_str for m in grp if m.timestamp_str]
        start_ts = dated[0] if dated else ""
        end_ts = dated[-1] if dated else ""

        lines: List[str] = [
            f"# 全量脱敏对话分卷 {idx:02d} / {len(chunk_groups):02d} — {target_alias}",
            f"> 时间范围：`{start_ts or '未知'}` ~ `{end_ts or '未知'}`｜有效双向消息：{len(content_in_grp)} 条（{target_alias} {target_n} / {self_alias} {self_n}）",
            "",
            "```text",
        ]
        last_ts_header = ""
        for m in grp:
            if m.timestamp_str and m.timestamp_str != last_ts_header:
                lines.append(f"--- {m.timestamp_str} ---")
                last_ts_header = m.timestamp_str
            if m.role == "target":
                speaker = target_alias
            elif m.role == "self":
                speaker = self_alias
            else:
                speaker = "[系统]"
            lines.append(f"{speaker}: {_format_message_body(m)}")
        lines.append("```")
        lines.append("")

        chunk_text = "\n".join(lines)
        fpath.write_text(chunk_text, encoding="utf-8")
        written_content += len(content_in_grp)
        manifest_chunks.append(
            {
                "chunk_id": idx,
                "file": fname,
                "start_ts": start_ts,
                "end_ts": end_ts,
                "content_messages": len(content_in_grp),
                "target_messages": target_n,
                "self_messages": self_n,
                "char_count": len(chunk_text),
            }
        )

    if written_content != total_content:
        raise ValueError(
            f"Full-chunk coverage mismatch: written={written_content}, expected={total_content}"
        )

    manifest: Dict[str, Any] = {
        "target_alias": target_alias,
        "self_alias": self_alias,
        "total_content_messages": total_content,
        "written_content_messages": written_content,
        "coverage_pct": 100.0 if total_content > 0 else 0.0,
        "total_chunks": len(manifest_chunks),
        "chunks": manifest_chunks,
    }
    manifest_path = chunks_dir / "chunks_manifest.json"
    if manifest_path.exists() and manifest_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlinked manifest: {manifest_path}")
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def run_analysis(
    inputs: Sequence[Path],
    target_names: Sequence[str],
    self_names: Sequence[str],
    *,
    alias_target: str,
    alias_self: str,
    max_per_category: int = 3,
    extra_redact_names: Optional[Dict[str, str]] = None,
    full_chunks_dir: Optional[Path] = None,
    chunk_max_msgs: int = 1200,
    chunk_max_chars: int = 28000,
) -> Tuple[Dict[str, Any], str]:
    batches = [load_chat_file(p, target_names, self_names) for p in inputs]
    all_messages = _merge_chronologically(batches)

    alias_map: Dict[str, str] = {}
    for tname in target_names:
        if tname and tname != alias_target:
            alias_map[tname] = alias_target
    for sname in self_names:
        if sname and sname not in {"我", "Me", alias_self}:
            alias_map[sname] = alias_self
    if extra_redact_names:
        alias_map.update(extra_redact_names)

    redaction_totals: Counter[str] = Counter()
    for msg in all_messages:
        if msg.text:
            msg.text, cnt = redact_text(msg.text, alias_map=alias_map)
            redaction_totals.update(cnt)
        if msg.quote_text:
            msg.quote_text, cnt = redact_text(msg.quote_text, alias_map=alias_map)
            redaction_totals.update(cnt)
        if msg.media_note:
            msg.media_note, cnt = redact_text(msg.media_note, alias_map=alias_map)
            redaction_totals.update(cnt)

    stats = compute_linguistic_dna(all_messages)
    if full_chunks_dir is not None:
        manifest = export_full_chunks(
            all_messages,
            full_chunks_dir,
            target_alias=alias_target,
            self_alias=alias_self,
            chunk_max_msgs=chunk_max_msgs,
            chunk_max_chars=chunk_max_chars,
        )
        stats["full_chunks"] = {
            "dir": str(full_chunks_dir),
            "total_chunks": manifest["total_chunks"],
            "coverage_pct": manifest["coverage_pct"],
            "manifest": str(full_chunks_dir / "chunks_manifest.json"),
        }

    sampled = sample_stratified_dialogues(all_messages, max_per_category=max_per_category)
    md = render_analysis_markdown(
        stats,
        sampled,
        target_alias=alias_target,
        self_alias=alias_self,
        redaction_summary=dict(redaction_totals),
    )
    return stats, md


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Offline multi-format chat analyzer with built-in PII/URL redaction"
    )
    parser.add_argument(
        "--input",
        action="append",
        required=True,
        help="Input chat file path (repeat --input to merge multiple files)",
    )
    parser.add_argument(
        "--target",
        action="append",
        required=True,
        help="Target sender name in the chat export (repeat if multiple nicknames)",
    )
    parser.add_argument(
        "--self-name",
        action="append",
        default=None,
        help="Your own sender name in the chat export (replaces default ['我', 'Me'] when given)",
    )
    parser.add_argument("--alias-target", default="TA", help="Redacted codename for target")
    parser.add_argument("--alias-self", default="我", help="Redacted codename for self")
    parser.add_argument(
        "--extra-redact",
        action="append",
        default=[],
        help="Additional name/term redaction mapping in OLD=NEW form (repeatable)",
    )
    parser.add_argument("--output", required=True, help="Output Markdown bundle path")
    parser.add_argument("--json-out", help="Optional JSON stats output path")
    parser.add_argument(
        "--max-per-category",
        type=int,
        default=3,
        help="Max dialogue slices per category (default: 3)",
    )
    parser.add_argument(
        "--full-chunks-dir",
        help="Optional directory to export 100%% lossless chronological redacted chunks for full Map-Reduce distillation",
    )
    parser.add_argument(
        "--chunk-max-msgs",
        type=int,
        default=1200,
        help="Max content messages per full chunk (default: 1200)",
    )
    parser.add_argument(
        "--chunk-max-chars",
        type=int,
        default=28000,
        help="Max characters per full chunk (default: 28000)",
    )
    args = parser.parse_args()

    self_names = args.self_name if args.self_name else ["我", "Me"]
    extra_map: Dict[str, str] = {}
    for item in args.extra_redact:
        if "=" not in item:
            parser.error(f"invalid --extra-redact mapping (expected OLD=NEW): {item}")
        old, new = item.split("=", 1)
        extra_map[old] = new

    input_paths = [Path(p).expanduser() for p in args.input]
    for p in input_paths:
        if not p.is_file():
            print(f"error: input file not found: {p}", file=sys.stderr)
            sys.exit(1)

    try:
        chunks_dir = Path(args.full_chunks_dir).expanduser() if args.full_chunks_dir else None
        stats, md = run_analysis(
            input_paths,
            args.target,
            self_names,
            alias_target=args.alias_target,
            alias_self=args.alias_self,
            max_per_category=max(1, args.max_per_category),
            extra_redact_names=extra_map,
            full_chunks_dir=chunks_dir,
            chunk_max_msgs=max(50, args.chunk_max_msgs),
            chunk_max_chars=max(2000, args.chunk_max_chars),
        )

        out_md = Path(args.output).expanduser()
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md, encoding="utf-8")

        if args.json_out:
            out_json = Path(args.json_out).expanduser()
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    except (OSError, json.JSONDecodeError, csv.Error, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    summary_out: Dict[str, Any] = {
        "output": str(out_md),
        "total_content_messages": stats["overview"]["total_content_messages"],
        "target_messages": stats["overview"]["target_messages"],
        "recommended_mode": stats["overview"]["recommended_distillation_mode"],
    }
    if "full_chunks" in stats:
        summary_out["full_chunks"] = stats["full_chunks"]
    print(json.dumps(summary_out, ensure_ascii=False))


if __name__ == "__main__":
    main()
