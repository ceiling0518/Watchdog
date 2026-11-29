import argparse
import datetime as dt
import hashlib
import json
import os
import re
import time
from pathlib import Path

import requests

import extract_wechat_tasks as wx
import sync_wechat_todo


DEFAULT_CONFIG = {
    "wechat": {
        "root": "",
        "db_key": "",
    },
    "ai": {
        "base_url": "https://api.deepseek.com",
        "api_key": "",
        "model": "deepseek-chat",
        "temperature": 0.1,
    },
    "todo": {
        "enabled": True,
        "client_id": "",
        "list_name": "微信整理待办",
    },
    "summary": {
        "categories": [
            {
                "name": "工作",
                "keywords": ["项目", "评审", "资料", "图纸", "会议", "绿建", "报价", "合同", "发票", "盖章"],
            },
            {
                "name": "生活",
                "keywords": ["吃饭", "家", "孩子", "通勤", "健康", "购物", "维修"],
            },
            {
                "name": "感情",
                "keywords": ["心情", "压力", "沟通", "关系", "关心", "难过", "开心"],
            },
        ],
    },
    "extraction": {
        "min_keyword_hits": 1,
        "max_candidates_per_ai_call": 25,
        "max_summary_messages_per_category": 80,
    },
}


ACTION_WORDS = [
    "发",
    "发送",
    "给我",
    "帮我",
    "整理",
    "确认",
    "跟进",
    "联系",
    "安排",
    "开会",
    "参加",
    "提交",
    "补充",
    "修改",
    "完善",
    "检查",
    "报价",
    "盖章",
    "开票",
    "催",
    "提醒",
]

CASUAL_WORDS = [
    "哈哈",
    "呵呵",
    "收到",
    "好的",
    "嗯嗯",
    "谢谢",
    "辛苦",
    "表情",
    "晚安",
    "早安",
    "想你",
    "爱你",
    "难过",
    "开心",
    "生气",
]

FILE_WORDS = ["pdf", "doc", "docx", "dwg", "xlsx", "xls", "ppt", "pptx", "rar", "zip", "文件", "图片", "资料", "图纸"]
UNCERTAIN_WORDS = ["这个", "那个", "这边", "那边", "资料", "文件", "图纸", "问题", "安排", "可以吗"]


def deep_merge(base, extra):
    merged = dict(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_json(path):
    if not Path(path).exists():
        return {}
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def load_config(path):
    config = deep_merge(DEFAULT_CONFIG, load_json(path))
    legacy = load_json("wechat_sync_config.json")
    config["wechat"]["root"] = os.environ.get("WX_ROOT", config["wechat"].get("root") or DEFAULT_CONFIG["wechat"]["root"])
    config["wechat"]["db_key"] = (
        os.environ.get("WX_DB_KEY")
        or config["wechat"].get("db_key")
        or legacy.get("wx_db_key", "")
    ).strip()
    config["ai"]["api_key"] = (
        os.environ.get("AI_API_KEY")
        or os.environ.get("DEEPSEEK_API_KEY")
        or os.environ.get("OPENAI_API_KEY")
        or config["ai"].get("api_key", "")
    ).strip()
    config["ai"]["base_url"] = os.environ.get("AI_BASE_URL", config["ai"].get("base_url", "")).strip()
    config["ai"]["model"] = os.environ.get("AI_MODEL", config["ai"].get("model", "")).strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", config["wechat"]["db_key"]):
        raise SystemExit("缺少微信数据库密钥：请在配置 wechat.db_key、环境变量 WX_DB_KEY，或 wechat_sync_config.json 里提供 wx_db_key。")
    return config


def date_range(end_date, days):
    end_day = dt.datetime.strptime(end_date, "%Y-%m-%d").date() if end_date else dt.date.today()
    start_day = end_day - dt.timedelta(days=days - 1)
    start_ts = int(dt.datetime.combine(start_day, dt.time.min).timestamp())
    end_ts = int(dt.datetime.combine(end_day + dt.timedelta(days=1), dt.time.min).timestamp())
    return start_day, end_day, start_ts, end_ts


def collect_records(config, start_ts, end_ts, refresh=False):
    wx.WX_ROOT = Path(config["wechat"]["root"])
    wx.WORK_ROOT = Path("wechat_db_work")
    dec_root = wx.decrypt_needed_dbs(config["wechat"]["db_key"], refresh=refresh)
    contact_db = dec_root / "contact" / "contact.db"
    session_db = dec_root / "session" / "session.db"
    message_dbs = sorted((dec_root / "message").glob("message_*.db"))
    return wx.collect_messages(message_dbs, contact_db, session_db, start_ts, end_ts)


def filter_records_by_chat(records, chat_filters):
    """Keep records whose resolved chat name or WeChat ID matches a user filter."""
    terms = [str(item).strip().lower() for item in (chat_filters or []) if str(item).strip()]
    if not terms:
        return records
    return [
        record
        for record in records
        if any(term == str(record.get("chat", "")).lower() or term in str(record.get("chat", "")).lower() for term in terms)
    ]


def message_score(text, categories):
    text_lower = text.lower()
    keyword_hits = sum(1 for cat in categories for kw in cat.get("keywords", []) if kw and kw.lower() in text_lower)
    action_hits = sum(1 for word in ACTION_WORDS if word in text)
    file_hits = sum(1 for word in FILE_WORDS if word.lower() in text_lower)
    casual_hits = sum(1 for word in CASUAL_WORDS if word in text)

    score = keyword_hits * 2 + action_hits * 2 + file_hits
    if casual_hits and not action_hits and not keyword_hits:
        score -= 5
    if len(text) > 500:
        score -= 1
    return score, keyword_hits, action_hits, file_hits, casual_hits


def context_size(text, score, action_hits, file_hits, analysis=None):
    analysis = analysis or {}
    mode = analysis.get("context_depth", "general")
    if mode == "custom":
        try:
            return max(5, min(100, int(analysis.get("custom_context_messages", 20))))
        except (TypeError, ValueError):
            return 20
    if mode == "precise":
        if file_hits or any(word in text for word in UNCERTAIN_WORDS) or len(text.strip()) < 12:
            return 50
        return 20
    if file_hits or any(word in text for word in UNCERTAIN_WORDS):
        return 20
    if score < 5 or action_hits == 0:
        return 20
    if len(text.strip()) < 12:
        return 50
    return 10


def context_for(record, records, size):
    same_chat = [item for item in records if item["chat"] == record["chat"]]
    pos = next((idx for idx, item in enumerate(same_chat) if item is record), 0)
    before = max(0, (size - 1) // 2)
    after = max(0, size - 1 - before)
    rows = []
    for item in same_chat[max(0, pos - before) : min(len(same_chat), pos + after + 1)]:
        marker = ">>" if item is record else "  "
        rows.append(f"{marker} {item['time']} {item['text'][:500]}")
    return "\n".join(rows)


def candidate_id(record):
    raw = f"{record['time']}|{record['chat']}|{record['local_id']}|{record['text'][:180]}".encode("utf-8")
    return "wechat-" + hashlib.sha1(raw).hexdigest()[:16]


def build_candidates(records, config):
    categories = config["summary"]["categories"]
    min_keyword_hits = int(config["extraction"].get("min_keyword_hits", 1))
    candidates = []
    summaries = {cat["name"]: [] for cat in categories}
    summary_limit = int(config["extraction"].get("max_summary_messages_per_category", 80))

    for record in records:
        text = record["text"]
        text_lower = text.lower()
        matched_categories = []
        for cat in categories:
            if any(kw and kw.lower() in text_lower for kw in cat.get("keywords", [])):
                matched_categories.append(cat["name"])
                if len(summaries[cat["name"]]) < summary_limit:
                    summaries[cat["name"]].append(
                        {
                            "time": record["time"],
                            "chat": record["chat"],
                            "text": text[:500],
                        }
                    )

        score, keyword_hits, action_hits, file_hits, casual_hits = message_score(text, categories)
        if keyword_hits < min_keyword_hits and action_hits == 0 and file_hits == 0:
            continue
        if casual_hits and action_hits == 0 and file_hits == 0:
            continue

        size = context_size(text, score, action_hits, file_hits, config.get("analysis", {}))
        candidates.append(
            {
                "sync_id": candidate_id(record),
                "time": record["time"],
                "date": record["date"],
                "source_chat": record["chat"],
                "text": text[:1200],
                "score": score,
                "matched_categories": matched_categories,
                "context_window": size,
                "context": context_for(record, records, size)[:6000],
            }
        )

    unique = {}
    for item in sorted(candidates, key=lambda x: (x["time"], -x["score"])):
        unique.setdefault(item["sync_id"], item)
    return list(unique.values()), summaries


def chat_completion_url(base_url):
    base = base_url.rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return base + "/chat/completions"


def strip_json_fence(text):
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


def call_ai(config, messages):
    ai = config["ai"]
    if not ai.get("api_key"):
        raise SystemExit("缺少 AI API key：请在配置 ai.api_key 或环境变量 AI_API_KEY/DEEPSEEK_API_KEY/OPENAI_API_KEY 中提供。")
    payload = {
        "model": ai["model"],
        "messages": messages,
        "temperature": float(ai.get("temperature", 0.1)),
        "response_format": {"type": "json_object"},
    }
    last_error = None
    for attempt in range(1, 6):
        try:
            response = requests.post(
                chat_completion_url(ai["base_url"]),
                headers={"Authorization": f"Bearer {ai['api_key']}", "Content-Type": "application/json", "Connection": "close"},
                json=payload,
                timeout=180,
            )
            break
        except requests.RequestException as exc:
            last_error = exc
            if attempt == 5:
                raise
            time.sleep(min(60, 2 ** attempt * 3))
    else:
        raise last_error
    if response.status_code >= 400:
        raise RuntimeError(f"AI 请求失败：{response.status_code} {response.text}")
    content = response.json()["choices"][0]["message"]["content"]
    return json.loads(strip_json_fence(content))


def ai_prompt(run_date, categories, candidates, summaries, task_goals=None, screening_prompt=""):
    system = """你是一个微信聊天到 Microsoft To Do 的本地任务整理器。
目标：只把“具体、可执行、需要后续处理”的事项生成任务；闲聊、情绪、客套、纯文件转发、已完成回执，一律不要进 To Do。
必须 AI 判断任务真实含义，不能把原文或文件名直接当任务标题。
必须确认任务责任属于用户本人或用户团队；如果只是群公告、校友会团购、捐款求助、社交活动、个人消费、情绪支持，默认忽略。
如果聊天里已经完成决策或答复，例如“不要报价”“不参加”“已发了”“已处理”，且没有新的下一步，不要生成任务。
如果同一事项在不同聊天里出现互相冲突的指令、名称、金额、日期或责任人，例如同一个项目名称同时要求改成两个不同版本，必须放入 uncertain，说明需要人工确认，不要拆成多个任务同步。
报价、付款、盖章、改图、会议、资料、整改等只有在仍需后续动作时才生成任务；已经明确拒绝或结束的事项进入 ignored。
如果上下文不够：普通情况看 5-10 句；文件/代词/短句/会议通知看 20 句；仍不确定但可能重要看 50 句。不确定就放 uncertain，不要同步。
必须判断 due_date，格式 YYYY-MM-DD；今天/明天/后天/周几/下周几/会议通知时间都按消息日期推算；仍不明确才用消息日期，并在 due_source 写 fallback。
输出必须是 JSON object，不要 Markdown。"""
    if screening_prompt.strip():
        system += "\n\nAdditional user-defined screening instructions:\n" + screening_prompt.strip()
    user = {
        "run_date": run_date,
        "categories": categories,
        "task_goals": task_goals or [],
        "output_schema": {
            "tasks": [
                {
                    "sync_id": "沿用候选 sync_id",
                    "confirmed": True,
                    "title": "改写后的可执行任务标题，不能只是原文",
                    "importance": "high 或 normal",
                    "due_date": "YYYY-MM-DD",
                    "due_hint": "YYYY-MM-DD",
                    "source_chat": "来源聊天",
                    "category": "工作/生活/感情/其他",
                    "due_source": "explicit 或 fallback",
                    "judgement": "一句话说明你判断这个任务具体是什么意思",
                    "body": "简短说明，包括依据、原文摘录、上下文窗口大小、due_source",
                }
            ],
            "uncertain": [{"sync_id": "候选 id", "reason": "为什么不能同步"}],
            "ignored": [{"sync_id": "候选 id", "reason": "为什么是闲聊/情绪/纯文件/已完成"}],
            "daily_summary": [
                {"category": "工作", "summary": "当天摘要，3-6 句，没有则写空字符串"}
            ],
        },
        "candidates": candidates,
        "summary_source_messages": summaries,
    }
    return [{"role": "system", "content": system}, {"role": "user", "content": json.dumps(user, ensure_ascii=False)}]


def normalize_task(task, candidate_by_id):
    sync_id = task.get("sync_id", "").strip()
    if sync_id not in candidate_by_id:
        return None
    candidate = candidate_by_id[sync_id]
    title = str(task.get("title", "")).strip()
    due_date = str(task.get("due_date") or task.get("due_hint") or candidate["date"]).strip()
    if not title or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", due_date):
        return None
    body = str(task.get("body", "")).strip()
    if "sync_id:" not in body:
        body = "\n".join(
            [
                f"sync_id: {sync_id}",
                f"来源聊天: {task.get('source_chat') or candidate['source_chat']}",
                f"消息时间: {candidate['time']}",
                f"due_date: {due_date}",
                f"due_source: {task.get('due_source', 'fallback')}",
                f"context_window: {candidate['context_window']}",
                "",
                f"AI判断: {task.get('judgement', '')}",
                "",
                "原文摘录:",
                candidate["text"][:1000],
            ]
        )
    return {
        "sync_id": sync_id,
        "confirmed": True,
        "title": title[:255],
        "importance": task.get("importance") if task.get("importance") in {"high", "normal", "low"} else "normal",
        "due_hint": due_date,
        "due_date": due_date,
        "source_chat": task.get("source_chat") or candidate["source_chat"],
        "body": body,
        "category": task.get("category", ""),
        "judgement": task.get("judgement", ""),
    }


def curate_with_ai(config, run_date, candidates, summaries):
    if not candidates:
        return {"tasks": [], "uncertain": [], "ignored": [], "daily_summary": []}

    max_chunk = int(config["extraction"].get("max_candidates_per_ai_call", 25))
    categories = config["summary"]["categories"]
    task_goals = config.get("task_goals", [])
    screening_prompt = config.get("prompt", {}).get("screening_prompt", "")
    all_tasks = []
    all_uncertain = []
    all_ignored = []
    daily_summary = []
    candidate_by_id = {item["sync_id"]: item for item in candidates}

    for start in range(0, len(candidates), max_chunk):
        chunk = candidates[start : start + max_chunk]
        result = call_ai(
            config,
            ai_prompt(
                run_date,
                categories,
                chunk,
                summaries if start == 0 else {},
                task_goals=task_goals,
                screening_prompt=screening_prompt,
            ),
        )
        for task in result.get("tasks", []):
            normalized = normalize_task(task, candidate_by_id)
            if normalized:
                all_tasks.append(normalized)
        all_uncertain.extend(result.get("uncertain", []))
        all_ignored.extend(result.get("ignored", []))
        if start == 0:
            daily_summary = result.get("daily_summary", [])

    unique_tasks = {}
    for task in all_tasks:
        unique_tasks.setdefault(task["sync_id"], task)
    return {
        "tasks": list(unique_tasks.values()),
        "uncertain": all_uncertain,
        "ignored": all_ignored,
        "daily_summary": daily_summary,
    }


def write_review_markdown(path, run_date, records_count, candidates, curated, sync_result=None):
    def table_value(value):
        return str(value or "").replace("|", "/").replace("\r", " ").replace("\n", " ").strip()

    lines = [
        f"# {run_date} 微信 AI 待办复核",
        "",
        f"- 原始消息数：{records_count}",
        f"- 候选数：{len(candidates)}",
        f"- AI确认任务数：{len(curated.get('tasks', []))}",
        f"- 不确定数：{len(curated.get('uncertain', []))}",
        f"- 忽略数：{len(curated.get('ignored', []))}",
        "",
        "## 最终同步任务",
        "",
        "| due | importance | title | source | judgement |",
        "|---|---|---|---|---|",
    ]
    for task in curated.get("tasks", []):
        lines.append(
            f"| {table_value(task.get('due_date'))} | {table_value(task.get('importance'))} | {table_value(task.get('title'))} | "
            f"{table_value(task.get('source_chat'))} | {table_value(task.get('judgement'))} |"
        )

    lines.extend(["", "## 每日摘要", ""])
    for item in curated.get("daily_summary", []):
        lines.append(f"### {item.get('category', '')}")
        lines.append(item.get("summary", ""))
        lines.append("")

    lines.extend(["## 不确定", ""])
    for item in curated.get("uncertain", []):
        lines.append(f"- `{item.get('sync_id','')}` {item.get('reason','')}")

    if sync_result:
        lines.extend(
            [
                "",
                "## To Do 同步",
                "",
                f"- created: {sync_result.get('created_count', 0)}",
                f"- skipped duplicates: {sync_result.get('skipped_count', 0)}",
            ]
        )
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Use an OpenAI-compatible model to curate WeChat messages into Microsoft To Do tasks.")
    parser.add_argument("--config", default="wechat_ai_todo_config.json")
    parser.add_argument("--date", default=dt.date.today().isoformat(), help="End date, YYYY-MM-DD. Default: today.")
    parser.add_argument("--days", type=int, default=1, help="Days to scan. Daily automation should keep this as 1.")
    parser.add_argument("--out-dir", default=".")
    parser.add_argument("--records-out", help="Optional local JSON export of records read for this run.")
    parser.add_argument("--chat", action="append", default=[], help="Optional chat display-name or WeChat-ID filter; repeat for multiple chats.")
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--sync", action="store_true", help="Sync AI-confirmed tasks to Microsoft To Do.")
    parser.add_argument("--no-sync", action="store_true")
    parser.add_argument("--candidates-only", action="store_true", help="Only write candidate JSON, no AI call.")
    args = parser.parse_args()

    config = load_config(args.config)
    start_day, end_day, start_ts, end_ts = date_range(args.date, args.days)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    run_label = str(end_day) if args.days == 1 else f"{start_day}_to_{end_day}"

    records = collect_records(config, start_ts, end_ts, refresh=args.refresh)
    records = filter_records_by_chat(records, args.chat)
    if args.records_out:
        records_path = Path(args.records_out)
        records_path.parent.mkdir(parents=True, exist_ok=True)
        records_path.write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding="utf-8")
    candidates, summaries = build_candidates(records, config)

    candidates_path = out_dir / f"wechat_ai_todo_{run_label}_candidates.json"
    curated_path = out_dir / f"wechat_ai_todo_{run_label}_curated.json"
    review_path = out_dir / f"wechat_ai_todo_{run_label}_review.md"

    candidates_path.write_text(
        json.dumps(
            {
                "start_date": str(start_day),
                "end_date": str(end_day),
                "records": len(records),
                "chat_filters": args.chat,
                "candidates": candidates,
                "summary_source_messages": summaries,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    if args.candidates_only:
        print(f"候选已写入：{candidates_path}")
        return

    curated = curate_with_ai(config, str(end_day), candidates, summaries)
    sync_result = None
    should_sync = args.sync and not args.no_sync and config["todo"].get("enabled", True)
    if should_sync and curated.get("tasks"):
        sync_result = sync_wechat_todo.sync_tasks(
            curated["tasks"],
            config["todo"]["client_id"],
            config["todo"].get("list_name", "微信整理待办"),
        )
        curated["sync_result"] = {
            "list": sync_result.get("list", {}).get("displayName"),
            "created_count": sync_result.get("created_count", 0),
            "skipped_count": sync_result.get("skipped_count", 0),
            "skipped_sync_ids": sync_result.get("skipped_sync_ids", []),
        }

    curated_path.write_text(json.dumps(curated, ensure_ascii=False, indent=2), encoding="utf-8")
    write_review_markdown(review_path, str(end_day), len(records), candidates, curated, sync_result)

    print(f"日期范围：{start_day} 至 {end_day}")
    print(f"原始消息：{len(records)}")
    print(f"候选：{len(candidates)}")
    print(f"AI确认任务：{len(curated.get('tasks', []))}")
    print(f"不确定：{len(curated.get('uncertain', []))}")
    print(f"候选文件：{candidates_path}")
    print(f"复核 JSON：{curated_path}")
    print(f"复核 Markdown：{review_path}")
    if sync_result:
        print(f"To Do 新增：{sync_result.get('created_count', 0)}，跳过重复：{sync_result.get('skipped_count', 0)}")


if __name__ == "__main__":
    main()
