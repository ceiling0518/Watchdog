import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path

import zstandard as zstd
from Cryptodome.Cipher import AES


WX_ROOT = Path(os.environ.get("WX_ROOT", ""))
WORK_ROOT = Path("wechat_db_work")
SQLITE_HEADER = b"SQLite format 3\x00"
PAGE_SIZE = 4096
RESERVE_SIZE = 80
GRAPH_CLIENT_ID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"


def read_key():
    key = os.environ.get("WX_DB_KEY", "").strip()
    config = Path("wechat_sync_config.json")
    if not key and config.exists():
        key = json.loads(config.read_text(encoding="utf-8-sig")).get("wx_db_key", "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", key):
        raise SystemExit("Missing WX_DB_KEY. Set env var or create wechat_sync_config.json with wx_db_key.")
    return key


def decrypt_sqlcipher4(key_hex, src, dst):
    src = Path(src)
    dst = Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    data = src.read_bytes()
    salt = data[:16]
    enc_key = hashlib.pbkdf2_hmac("sha512", bytes.fromhex(key_hex), salt, 256000, 32)
    with dst.open("wb") as out:
        out.write(SQLITE_HEADER)
        for off in range(0, len(data), PAGE_SIZE):
            page = data[off : off + PAGE_SIZE]
            if len(page) < PAGE_SIZE:
                break
            usable = PAGE_SIZE - RESERVE_SIZE
            if off == 0:
                ct = page[16:usable]
            else:
                ct = page[:usable]
            iv = page[usable : usable + 16]
            out.write(AES.new(enc_key, AES.MODE_CBC, iv).decrypt(ct))
            out.write(page[usable:])


def decode_content(value, flag):
    if value is None:
        return ""
    raw = value if isinstance(value, bytes) else str(value).encode("utf-8", "ignore")
    if flag == 4:
        try:
            raw = zstd.ZstdDecompressor().decompress(raw)
        except Exception:
            pass
    return raw.decode("utf-8", "ignore").replace("\x00", "").strip()


def xml_title(text):
    if "<title" not in text:
        return ""
    try:
        root = ET.fromstring(text)
        title = root.find(".//title")
        return "".join(title.itertext()).strip() if title is not None else ""
    except Exception:
        match = re.search(r"<title[^>]*><!\[CDATA\[(.*?)\]\]></title>|<title[^>]*>(.*?)</title>", text, re.S)
        if match:
            return (match.group(1) or match.group(2) or "").strip()
    return ""


def clean_text(text):
    title = xml_title(text)
    if title:
        return title
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def load_display_names(contact_db, session_db):
    names = {}
    con = sqlite3.connect(contact_db)
    con.text_factory = bytes
    for row in con.execute("select username, remark, nick_name, alias from contact"):
        vals = [(x.decode("utf-8", "ignore") if isinstance(x, bytes) else (x or "")) for x in row]
        username, remark, nick, alias = vals
        names[username] = remark or nick or alias or username
    con.close()
    con = sqlite3.connect(session_db)
    con.text_factory = bytes
    try:
        for username, title in con.execute("select username, session_title from SessionNoContactInfoTable"):
            username = username.decode("utf-8", "ignore") if isinstance(username, bytes) else username
            title = title.decode("utf-8", "ignore") if isinstance(title, bytes) else title
            if title:
                names.setdefault(username, title)
    except Exception:
        pass
    con.close()
    return names


def collect_messages(db_paths, contact_db, session_db, start_ts, end_ts):
    names = load_display_names(contact_db, session_db)
    records = []
    seen = set()
    for db_path in db_paths:
        con = sqlite3.connect(db_path)
        con.text_factory = bytes
        name_rows = []
        try:
            for username, is_session in con.execute("select user_name,is_session from Name2Id"):
                username = username.decode("utf-8", "ignore") if isinstance(username, bytes) else username
                if username:
                    name_rows.append(username)
        except Exception:
            con.close()
            continue
        tables = {
            row[0].decode("utf-8", "ignore") if isinstance(row[0], bytes) else row[0]
            for row in con.execute("select name from sqlite_master where type='table'")
        }
        for username in name_rows:
            table = "Msg_" + hashlib.md5(username.encode()).hexdigest()
            if table not in tables:
                continue
            try:
                rows = con.execute(
                    f"""select local_id, local_type, create_time, message_content, WCDB_CT_message_content
                        from {table}
                        where create_time>=? and create_time<?
                        order by create_time, local_id""",
                    (start_ts, end_ts),
                ).fetchall()
            except Exception:
                continue
            for local_id, local_type, create_time, content, flag in rows:
                key = (db_path.name, table, local_id)
                if key in seen:
                    continue
                seen.add(key)
                text = clean_text(decode_content(content, flag))
                if not text or len(text) < 3:
                    continue
                records.append(
                    {
                        "timestamp": create_time,
                        "local_id": local_id,
                        "time": dt.datetime.fromtimestamp(create_time).strftime("%Y-%m-%d %H:%M:%S"),
                        "date": dt.datetime.fromtimestamp(create_time).strftime("%Y-%m-%d"),
                        "chat": names.get(username, username),
                        "username": username,
                        "text": text,
                        "type": local_type,
                    }
                )
        con.close()
    return sorted(records, key=lambda item: (item["chat"], item["timestamp"], item["local_id"]))


WORK_WORDS = [
    "项目", "评审", "会议", "资料", "清单", "图纸", "施工图", "方案", "报价", "报价函", "合同",
    "发票", "盖章", "设计", "绿建", "验收", "预评价", "报告", "整改", "修改", "整理",
    "发给", "发我", "同步", "对接", "确认", "安排", "通知", "现场", "交底", "开会",
]
ACTION_WORDS = [
    "做", "改", "整理", "确认", "发", "发送", "开", "参加", "安排", "补充", "完善", "抄送",
    "联系", "跟进", "启动", "汇报", "记录", "提交", "提供", "检查", "催", "带", "到",
]
NOISE_WORDS = ["哈哈", "收到", "好的", "嗯嗯", "表情", "转账", "早餐", "吃", "广告", "代理商"]
NOISE_CHATS = [
    "校友", "班", "健康餐桌", "爱婴宝", "QQ邮箱", "政采", "效果图", "化大", "同济2012",
    "招生", "潘家湾", "吃喝玩乐",
]


def score_record(record):
    text = record["text"]
    chat = record["chat"]
    if any(noise in chat for noise in NOISE_CHATS):
        return 0
    if any(noise in text for noise in NOISE_WORDS) and not any(work in text for work in WORK_WORDS):
        return 0
    if any(noise in text for noise in ["招生咨询", "母校", "校友会", "作业", "轻松筹", "代理商", "招聘会"]):
        return 0
    score = sum(2 for word in WORK_WORDS if word in text)
    score += sum(1 for word in ACTION_WORDS if word in text)
    if re.search(r"今天|明天|后天|周[一二三四五六日天]|上午|下午|下班前|\d+[点:：]", text):
        score += 2
    if record["type"] in (1, 49):
        score += 1
    if len(text) > 220:
        score -= 1
    return score


def build_title(record):
    text = record["text"]
    text = re.sub(r"^.*?:\s*", "", text)
    if len(text) > 80:
        text = text[:78] + "..."
    return text


def context_size_for(record, score):
    text = record["text"]
    if record["type"] == 49 or re.search(r"\.(pdf|docx?|dwg|rar|zip|pptx?|xlsx?)$", text, re.I):
        return 20
    if score < 9 or any(word in text for word in ["这个", "那个", "资料", "文件", "图纸", "问题", "安排"]):
        return 20
    if len(text) < 12:
        return 50
    return 10


def attach_context(records):
    by_chat = {}
    for idx, record in enumerate(records):
        record["_index"] = idx
        by_chat.setdefault(record["chat"], []).append(record)
    return by_chat


def context_for(record, by_chat, size):
    chat_records = by_chat.get(record["chat"], [])
    pos = 0
    for idx, item in enumerate(chat_records):
        if item is record:
            pos = idx
            break
    before = max(0, (size - 1) // 2)
    after = max(0, size - 1 - before)
    start = max(0, pos - before)
    end = min(len(chat_records), pos + after + 1)
    rows = []
    for item in chat_records[start:end]:
        marker = ">> " if item is record else "   "
        rows.append(f"{marker}{item['time']} {item['text'][:300]}")
    return "\n".join(rows)


def infer_due_date(text, base_date):
    if isinstance(base_date, str):
        base_date = dt.datetime.strptime(base_date, "%Y-%m-%d").date()

    if "今天" in text:
        return str(base_date), "explicit:今天"
    if "明天" in text:
        return str(base_date + dt.timedelta(days=1)), "explicit:明天"
    if "后天" in text:
        return str(base_date + dt.timedelta(days=2)), "explicit:后天"
    if "下班前" in text:
        return str(base_date), "explicit:下班前"

    full = re.search(r"(20\d{2})[年/-](\d{1,2})[月/-](\d{1,2})日?", text)
    if full:
        y, m, d = map(int, full.groups())
        return str(dt.date(y, m, d)), "explicit:ymd"

    md = re.search(r"(\d{1,2})月(\d{1,2})[日号]?", text)
    if md:
        m, d = map(int, md.groups())
        year = base_date.year
        due = dt.date(year, m, d)
        if due < base_date - dt.timedelta(days=180):
            due = dt.date(year + 1, m, d)
        return str(due), "explicit:month_day"

    week_match = re.search(r"(下)?周([一二三四五六日天])", text)
    if week_match:
        next_prefix, day = week_match.groups()
        mapping = {"一": 0, "二": 1, "三": 2, "四": 3, "五": 4, "六": 5, "日": 6, "天": 6}
        target = mapping[day]
        delta = (target - base_date.weekday()) % 7
        if next_prefix or delta == 0:
            delta += 7
        return str(base_date + dt.timedelta(days=delta)), "explicit:weekday"

    return str(base_date), "fallback:message_date"


def stable_sync_id(record, title):
    raw = f"{record['time']}|{record['chat']}|{title}|{record['text'][:160]}".encode("utf-8")
    return "wechat-" + hashlib.sha1(raw).hexdigest()[:16]


def records_to_tasks(records, min_score):
    tasks = []
    by_chat = attach_context(records)
    for record in records:
        score = score_record(record)
        if score < min_score:
            continue
        title = build_title(record)
        importance = "high" if score >= 9 else "normal"
        sync_id = stable_sync_id(record, title)
        ctx_size = context_size_for(record, score)
        ctx = context_for(record, by_chat, ctx_size)
        due_date, due_source = infer_due_date(record["text"] + "\n" + ctx, record["date"])
        body = "\n".join(
            [
                f"sync_id: {sync_id}",
                f"来源聊天: {record['chat']}",
                f"日期: {record['date']}",
                f"时间: {record['time']}",
                f"due_date: {due_date}",
                f"due_source: {due_source}",
                f"context_window: {ctx_size}",
                "",
                "依据摘录:",
                record["text"][:1000],
                "",
                "上下文:",
                ctx[:3000],
            ]
        )
        tasks.append(
            {
                "sync_id": sync_id,
                "confirmed": False,
                "title": title,
                "importance": importance,
                "due_hint": due_date,
                "due_date": due_date,
                "due_source": due_source,
                "context_window": ctx_size,
                "source_chat": record["chat"],
                "body": body,
                "score": score,
            }
        )
    unique = {}
    for task in tasks:
        unique.setdefault(task["sync_id"], task)
    return list(unique.values())


def decrypt_needed_dbs(key, refresh=False):
    srcs = [WX_ROOT / "db_storage" / "contact" / "contact.db", WX_ROOT / "db_storage" / "session" / "session.db"]
    srcs += sorted((WX_ROOT / "db_storage" / "message").glob("message_*.db"))
    out_dir = WORK_ROOT / "decrypted_auto"
    copied_dir = WORK_ROOT / "auto_copies"
    out_paths = {}
    for src in srcs:
        if not src.exists() or src.name in {"message_fts.db", "message_resource.db"}:
            continue
        copy_path = copied_dir / src.parent.name / src.name
        dec_path = out_dir / src.parent.name / src.name
        if refresh or not dec_path.exists() or src.stat().st_mtime > dec_path.stat().st_mtime:
            copy_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, copy_path)
            decrypt_sqlcipher4(key, copy_path, dec_path)
        out_paths[src.name if src.name in {"contact.db", "session.db"} else src.name] = dec_path
    return out_dir


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--date", help="YYYY-MM-DD. Defaults to today.")
    parser.add_argument("--days", type=int, default=1)
    parser.add_argument("--out", default="")
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--min-score", type=int, default=8)
    args = parser.parse_args()

    end_date = dt.datetime.strptime(args.date, "%Y-%m-%d").date() if args.date else dt.date.today()
    start_date = end_date - dt.timedelta(days=args.days - 1)
    start_ts = int(dt.datetime.combine(start_date, dt.time.min).timestamp())
    end_ts = int(dt.datetime.combine(end_date + dt.timedelta(days=1), dt.time.min).timestamp())

    key = read_key()
    dec_root = decrypt_needed_dbs(key, refresh=args.refresh)
    contact_db = dec_root / "contact" / "contact.db"
    session_db = dec_root / "session" / "session.db"
    message_dbs = sorted((dec_root / "message").glob("message_*.db"))

    records = collect_messages(message_dbs, contact_db, session_db, start_ts, end_ts)
    tasks = records_to_tasks(records, args.min_score)

    out = Path(args.out or f"wechat_tasks_{start_date}_to_{end_date}.json")
    out.write_text(json.dumps({"start_date": str(start_date), "end_date": str(end_date), "records": len(records), "tasks": tasks}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"date range: {start_date} to {end_date}")
    print(f"records: {len(records)}")
    print(f"tasks: {len(tasks)}")
    print(f"out: {out}")
    for idx, task in enumerate(tasks[:80], 1):
        print(f"{idx}. [{task['importance']}] {task['title']}")


if __name__ == "__main__":
    main()
