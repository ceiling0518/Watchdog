"""Watchdog v1.6 desktop shell.

The v1.0 scripts remain the task-processing core.  This file adds a local
control panel, encrypted local secrets, and a resident agent that owns the
daily/weekly timing instead of a Windows daily scheduled task.
"""

from __future__ import annotations

import argparse
import base64
import copy
from contextlib import contextmanager
import ctypes
import ctypes.wintypes as wintypes
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import textwrap
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk


APP_DIR = Path(__file__).resolve().parent
DATA_DIR = APP_DIR / "data"
OUTPUT_DIR = APP_DIR / "outputs"
LOG_DIR = APP_DIR / "logs"
SETTINGS_PATH = DATA_DIR / "settings.json"
SECRETS_PATH = DATA_DIR / "secrets.dat"
ACCESS_PATH = DATA_DIR / "access.json"
STATE_PATH = DATA_DIR / "agent_state.json"
APP_NAME = "Watchdog v1.6"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
ENCRYPTED_EXPORT_HEADER = b"WATCHDOG-V16-DPAPI\n"
V15_ENCRYPTED_EXPORT_HEADER = b"WATCHDOG-V15-DPAPI\n"
V14_ENCRYPTED_EXPORT_HEADER = b"WATCHDOG-V14-DPAPI\n"
V13_ENCRYPTED_EXPORT_HEADER = b"WATCHDOG-V13-DPAPI\n"
LEGACY_ENCRYPTED_EXPORT_HEADER = b"WATCHDOG-V11-DPAPI\n"
V12_ENCRYPTED_EXPORT_HEADER = b"WATCHDOG-V12-DPAPI\n"
REQUIRED_RUNTIME_MODULES = ("requests", "msal", "zstandard", "Cryptodome")
LEGACY_LEDGER_PATH = DATA_DIR / "task_ledger.json"
TASK_DB_PATH = DATA_DIR / "tasks.db"


DEFAULT_TASK_GOALS = [
    {
        "id": "work_tasks",
        "name": "工作任务",
        "kind": "task",
        "enabled": True,
        "keywords": ["项目", "评审", "资料", "图纸", "会议", "绿建", "报价", "合同", "发票", "盖章", "验收", "整改"],
        "prompt": "只提取用户本人或团队仍需处理的具体工作事项；必须写清动作、对象和截止日期。",
    },
    {
        "id": "emotional_actions",
        "name": "情感代办",
        "kind": "task",
        "enabled": False,
        "keywords": ["沟通", "道歉", "陪伴", "约", "关系", "心情"],
        "prompt": "仅在聊天中存在明确承诺、约定时间或待跟进动作时生成待办；纯倾诉和情绪表达不能生成任务。",
    },
    {
        "id": "life_summary",
        "name": "人生总结",
        "kind": "summary",
        "enabled": True,
        "keywords": ["计划", "决定", "健康", "家庭", "学习", "反思"],
        "prompt": "生成简洁、尊重隐私的当日生活洞察；只写入摘要，不得创建 Microsoft To Do 任务。",
    },
]

DEFAULT_CLOSURE_PROMPT = """你负责核对微信后续聊天是否能关闭已有任务。仅当同一任务可明确匹配，且聊天明确表达已经完成、已发送、已提交、已盖章、已通过、无需继续或取消时，才输出 complete。必须引用聊天时间、聊天名称和原文证据。不要把收到、好的、在看、尽快、明天处理、正在处理、转发文件或模糊回复判为完成；这些最多是 progress 或 blocked。证据不足时输出 none。"""


DEFAULT_SETTINGS = {
    "language": "zh-CN",
    "wechat_root": "",
    "core_dir": str((APP_DIR / "core").resolve()),
    "ai_base_url": "https://api.deepseek.com",
    "ai_model": "deepseek-chat",
    "todo_enabled": True,
    "todo_client_id": "",
    "todo_list_name": "微信整理待办",
    "schedule_mode": "daily",
    "schedule_time": "23:30",
    "schedule_weekday": "mon",
    "auto_sync": False,
    "categories": ["工作", "生活", "情感"],
    "task_goals": DEFAULT_TASK_GOALS,
    "screening_prompt": "",
    "closure_prompt": DEFAULT_CLOSURE_PROMPT,
    "context_depth": "general",
    "custom_context_messages": 20,
    "auto_close_tasks": False,
    "manual_scan_mode": "today",
    "manual_start_date": "",
    "manual_end_date": "",
    "manual_chat_filters": [],
    "task_db_version": 1,
}

DEFAULT_CATEGORIES = {
    "工作": ["项目", "评审", "资料", "图纸", "会议", "绿建", "报价", "合同", "发票", "盖章", "验收", "专家", "整改"],
    "生活": ["孩子", "通勤", "健康", "购物", "维修", "学校", "缴费"],
    "情感": ["心情", "压力", "沟通", "关系", "关心", "难过", "开心"],
}


class DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def ensure_dirs() -> None:
    for folder in (DATA_DIR, OUTPUT_DIR, LOG_DIR):
        folder.mkdir(parents=True, exist_ok=True)


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(path)


def load_settings() -> dict:
    settings = copy.deepcopy(DEFAULT_SETTINGS)
    saved = read_json(SETTINGS_PATH, {})
    if isinstance(saved, dict):
        settings.update(saved)
    return settings


def save_settings(settings: dict) -> None:
    public = {key: settings[key] for key in DEFAULT_SETTINGS if key in settings}
    write_json(SETTINGS_PATH, public)


def _blob(data: bytes):
    buffer = ctypes.create_string_buffer(data, len(data))
    return DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte))), buffer


def dpapi_protect(data: bytes) -> bytes:
    """Encrypt data for the current Windows account without showing a UI."""
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    source, source_buffer = _blob(data)
    result = DataBlob()
    if not crypt32.CryptProtectData(ctypes.byref(source), "Watchdog v1.6", None, None, None, 1, ctypes.byref(result)):
        raise OSError("Windows DPAPI encryption failed")
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(result.pbData)


def dpapi_unprotect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    source, source_buffer = _blob(data)
    result = DataBlob()
    if not crypt32.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise OSError("Cannot decrypt secrets for this Windows account")
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(result.pbData)


def load_secrets() -> dict:
    try:
        encrypted = base64.b64decode(SECRETS_PATH.read_bytes())
        return json.loads(dpapi_unprotect(encrypted).decode("utf-8"))
    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError):
        return {}


def save_secrets(values: dict) -> None:
    payload = json.dumps(values, ensure_ascii=False).encode("utf-8")
    SECRETS_PATH.write_bytes(base64.b64encode(dpapi_protect(payload)))


def export_config(path: Path, include_secrets: bool) -> None:
    """Export public settings or a DPAPI-protected same-user backup."""
    payload = {
        "format": "watchdog-v1.6-config",
        "version": 6,
        "exported_at": dt.datetime.now().isoformat(timespec="seconds"),
        "settings": load_settings(),
    }
    if include_secrets:
        payload["secrets"] = load_secrets()
        path.write_bytes(ENCRYPTED_EXPORT_HEADER + base64.b64encode(dpapi_protect(json.dumps(payload, ensure_ascii=False).encode("utf-8"))))
    else:
        payload["secrets_included"] = False
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def import_config(path: Path) -> tuple[dict, dict | None]:
    raw = path.read_bytes()
    for header in (ENCRYPTED_EXPORT_HEADER, V15_ENCRYPTED_EXPORT_HEADER, V14_ENCRYPTED_EXPORT_HEADER, V13_ENCRYPTED_EXPORT_HEADER, V12_ENCRYPTED_EXPORT_HEADER, LEGACY_ENCRYPTED_EXPORT_HEADER):
        if raw.startswith(header):
            raw = dpapi_unprotect(base64.b64decode(raw[len(header) :]))
            break
    payload = json.loads(raw.decode("utf-8-sig"))
    if payload.get("format") not in {"watchdog-v1.1-config", "watchdog-v1.2-config", "watchdog-v1.3-config", "watchdog-v1.4-config", "watchdog-v1.5-config", "watchdog-v1.6-config"} or not isinstance(payload.get("settings"), dict):
        raise ValueError("这不是 Watchdog v1.1 至 v1.6 配置包。")
    settings = copy.deepcopy(DEFAULT_SETTINGS)
    settings.update({key: value for key, value in payload["settings"].items() if key in DEFAULT_SETTINGS})
    exported_secrets = payload.get("secrets")
    if exported_secrets is not None and not isinstance(exported_secrets, dict):
        raise ValueError("配置包中的密钥格式无效。")
    return settings, exported_secrets


def restore_initial_settings() -> None:
    """Clear runtime configuration while preserving the GUI access password."""
    update_state(stop_requested=True)
    for path in (SETTINGS_PATH, SECRETS_PATH, STATE_PATH):
        path.unlink(missing_ok=True)


def password_hash(value: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", value.encode("utf-8"), salt, 200_000).hex()


def has_access_password() -> bool:
    return ACCESS_PATH.exists()


def set_access_password(value: str) -> None:
    salt = secrets.token_bytes(16)
    write_json(ACCESS_PATH, {"salt": base64.b64encode(salt).decode("ascii"), "hash": password_hash(value, salt)})


def verify_access_password(value: str) -> bool:
    saved = read_json(ACCESS_PATH, {})
    try:
        salt = base64.b64decode(saved["salt"])
        return secrets.compare_digest(saved["hash"], password_hash(value, salt))
    except (KeyError, ValueError, TypeError):
        return False


def update_state(**changes) -> dict:
    state = read_json(STATE_PATH, {})
    state.update(changes)
    write_json(STATE_PATH, state)
    return state


def read_state() -> dict:
    return read_json(STATE_PATH, {})


def append_log(name: str, text: str) -> Path:
    path = LOG_DIR / name
    with path.open("a", encoding="utf-8") as handle:
        handle.write(text.rstrip() + "\n")
    return path


def valid_time(value: str) -> bool:
    try:
        dt.datetime.strptime(value, "%H:%M")
        return True
    except ValueError:
        return False


def core_paths(settings: dict) -> tuple[Path, Path, Path]:
    core = Path(settings["core_dir"]).expanduser()
    return core, core / "wechat_ai_todo.py", core / "sync_wechat_todo.py"


def missing_runtime_dependencies() -> list[str]:
    return [name for name in REQUIRED_RUNTIME_MODULES if importlib.util.find_spec(name) is None]


def validate_setup(settings: dict, need_secrets: bool = True) -> list[str]:
    problems = []
    missing = missing_runtime_dependencies()
    if missing:
        problems.append("当前 Python 缺少运行依赖：" + ", ".join(missing) + "。请使用此 Python 执行 pip install requests msal zstandard pycryptodomex。")
    core, core_script, sync_script = core_paths(settings)
    if not core_script.exists() or not sync_script.exists():
        problems.append("未找到 v1.0 核心脚本，请检查核心目录。")
    if not Path(settings.get("wechat_root", "")).is_dir():
        problems.append("微信聊天目录不存在，请在设置中选择账号目录。")
    if not valid_time(settings.get("schedule_time", "")):
        problems.append("自动化时间必须是 HH:MM，例如 23:30。")
    if need_secrets:
        stored = load_secrets()
        key = stored.get("wechat_db_key", "")
        if len(key) != 64 or any(char not in "0123456789abcdefABCDEF" for char in key):
            problems.append("微信数据库密钥必须为 64 位十六进制字符。")
        if not stored.get("ai_api_key", ""):
            problems.append("尚未保存 AI API Key。")
    return problems


def temporary_core_config(settings: dict) -> Path:
    stored = load_secrets()
    active_goals = [goal for goal in settings.get("task_goals", []) if goal.get("enabled")]
    categories = [
        {"name": goal.get("name", "其他"), "keywords": goal.get("keywords", [])}
        for goal in active_goals
    ] or [{"name": item, "keywords": DEFAULT_CATEGORIES.get(item, [])} for item in settings.get("categories", [])]
    goal_rules = []
    for goal in active_goals:
        mode = "Only write a daily summary; never create a To Do task." if goal.get("kind") == "summary" else "May create a task only when the action is concrete and still outstanding."
        goal_rules.append(f"Goal: {goal.get('name', 'Untitled')} ({goal.get('kind', 'task')}). {mode}\n{goal.get('prompt', '')}")
    screening_prompt = "\n\n".join(goal_rules + [settings.get("screening_prompt", "").strip()]).strip()
    config = {
        "wechat": {"root": settings["wechat_root"], "db_key": stored["wechat_db_key"]},
        "ai": {
            "base_url": settings["ai_base_url"],
            "api_key": stored["ai_api_key"],
            "model": settings["ai_model"],
            "temperature": 0.1,
        },
        "todo": {
            "enabled": bool(settings["todo_enabled"]),
            "client_id": settings["todo_client_id"],
            "list_name": settings["todo_list_name"],
        },
        "summary": {"categories": categories},
        "task_goals": [{"id": goal.get("id"), "name": goal.get("name"), "kind": goal.get("kind"), "prompt": goal.get("prompt", "")} for goal in active_goals],
        "prompt": {"screening_prompt": screening_prompt},
        "analysis": {"context_depth": settings.get("context_depth", "general"), "custom_context_messages": settings.get("custom_context_messages", 20)},
        "extraction": {"min_keyword_hits": 1, "max_candidates_per_ai_call": 25, "max_summary_messages_per_category": 80},
    }
    handle = tempfile.NamedTemporaryFile(mode="w", suffix=".json", encoding="utf-8", delete=False)
    try:
        json.dump(config, handle, ensure_ascii=False, indent=2)
        return Path(handle.name)
    finally:
        handle.close()


TASK_DB_COLUMNS = (
    "task_id", "title", "source_chat", "chat_time", "source_date", "importance",
    "confidence", "confidence_reason", "evidence_json", "judgement", "due_date",
    "category", "status", "progress", "completed_at", "todo_sync_requested", "review_status",
    "todo_task_id", "todo_list_id", "todo_sync_state", "todo_last_synced_at",
    "review_note", "created_at", "updated_at", "scan_id", "history_json",
)


@contextmanager
def db_connection():
    ensure_dirs()
    connection = sqlite3.connect(TASK_DB_PATH, timeout=20)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def normalize_db_task(task: dict, now: str | None = None) -> dict:
    now = now or dt.datetime.now().isoformat(timespec="seconds")
    record = dict(task or {})
    status = str(record.get("status") or "open")
    progress = str(record.get("progress") or ("completed" if status == "completed" else "not_started"))
    if progress not in {"not_started", "started", "in_progress", "completed"}:
        progress = "completed" if status == "completed" else "not_started"
    if status == "completed":
        progress = "completed"
    confidence = str(record.get("confidence") or "medium")
    if confidence not in {"high", "medium", "low"}:
        confidence = "medium"
    importance = str(record.get("importance") or "normal")
    if importance not in {"high", "normal", "low"}:
        importance = "normal"
    evidence = record.get("evidence")
    if not isinstance(evidence, dict):
        evidence = {
            "chat": record.get("source_chat", ""),
            "chat_time": record.get("chat_time", ""),
            "key_content": record.get("evidence_text") or record.get("body", ""),
            "participants": record.get("participants", []),
        }
    history = record.get("history")
    if not isinstance(history, list):
        history = []
    source_date = str(record.get("source_date") or str(record.get("chat_time") or "")[:10])
    return {
        "task_id": str(record.get("task_id") or record.get("sync_id") or ""),
        "title": str(record.get("title") or ""),
        "source_chat": str(record.get("source_chat") or evidence.get("chat") or ""),
        "chat_time": str(record.get("chat_time") or evidence.get("chat_time") or ""),
        "source_date": source_date,
        "importance": importance,
        "confidence": confidence,
        "confidence_reason": str(record.get("confidence_reason") or ""),
        "evidence_json": json.dumps(evidence, ensure_ascii=False),
        "judgement": str(record.get("judgement") or ""),
        "due_date": str(record.get("due_date") or ""),
        "category": str(record.get("category") or ""),
        "status": status,
        "progress": progress,
        "completed_at": str(record.get("completed_at") or ""),
        "todo_sync_requested": int(bool(record.get("todo_sync_requested"))),
        "review_status": str(record.get("review_status") or ("needs_review" if confidence == "low" else "")),
        "todo_task_id": str(record.get("todo_task_id") or ""),
        "todo_list_id": str(record.get("todo_list_id") or ""),
        "todo_sync_state": str(record.get("todo_sync_state") or "pending"),
        "todo_last_synced_at": str(record.get("todo_last_synced_at") or ""),
        "review_note": str(record.get("review_note") or ""),
        "created_at": str(record.get("created_at") or now),
        "updated_at": str(record.get("updated_at") or now),
        "scan_id": str(record.get("scan_id") or ""),
        "history_json": json.dumps(history, ensure_ascii=False),
    }


def db_row_to_task(row: sqlite3.Row) -> dict:
    task = dict(row)
    task["todo_sync_requested"] = bool(task.get("todo_sync_requested"))
    for name, fallback in (("evidence_json", {}), ("history_json", [])):
        try:
            task[name[:-5]] = json.loads(task.pop(name) or json.dumps(fallback))
        except (TypeError, json.JSONDecodeError):
            task[name[:-5]] = fallback
    return task


def upsert_db_task(connection: sqlite3.Connection, task: dict) -> None:
    data = normalize_db_task(task)
    values = [data[name] for name in TASK_DB_COLUMNS]
    updates = ", ".join(f"{name}=excluded.{name}" for name in TASK_DB_COLUMNS if name not in {"task_id", "created_at"})
    connection.execute(
        f"INSERT INTO tasks ({', '.join(TASK_DB_COLUMNS)}) VALUES ({', '.join('?' for _ in TASK_DB_COLUMNS)}) "
        f"ON CONFLICT(task_id) DO UPDATE SET {updates}",
        values,
    )


def ensure_task_database() -> None:
    with db_connection() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY, title TEXT NOT NULL, source_chat TEXT,
                chat_time TEXT, source_date TEXT, importance TEXT, confidence TEXT,
                confidence_reason TEXT, evidence_json TEXT, judgement TEXT, due_date TEXT,
                category TEXT, status TEXT, progress TEXT, completed_at TEXT, todo_sync_requested INTEGER,
                review_status TEXT, todo_task_id TEXT, todo_list_id TEXT, todo_sync_state TEXT,
                todo_last_synced_at TEXT, review_note TEXT, created_at TEXT, updated_at TEXT,
                scan_id TEXT, history_json TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_tasks_source_day ON tasks(source_chat, source_date);
            CREATE INDEX IF NOT EXISTS idx_tasks_review ON tasks(confidence, review_status, status);
            CREATE INDEX IF NOT EXISTS idx_tasks_chat_time ON tasks(chat_time);
            CREATE TABLE IF NOT EXISTS closure_reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS todo_deletions (
                task_id TEXT PRIMARY KEY, todo_task_id TEXT, todo_list_id TEXT, queued_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deleted_tasks (
                task_id TEXT PRIMARY KEY, deleted_at TEXT NOT NULL, reason TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS task_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            """
        )
        existing_columns = {row["name"] for row in connection.execute("PRAGMA table_info(tasks)")}
        for name in ("todo_task_id", "todo_list_id", "todo_sync_state", "todo_last_synced_at", "completed_at"):
            if name not in existing_columns:
                connection.execute(f"ALTER TABLE tasks ADD COLUMN {name} TEXT DEFAULT ''")
        completion_migrated = connection.execute("SELECT value FROM task_meta WHERE key='v16_completion_date_migrated'").fetchone()
        if completion_migrated is None:
            for row in connection.execute("SELECT task_id, updated_at, history_json FROM tasks WHERE status='completed' AND COALESCE(completed_at, '')='' "):
                completed_at = ""
                try:
                    history = json.loads(row["history_json"] or "[]")
                    for entry in reversed(history if isinstance(history, list) else []):
                        if entry.get("progress") == "completed" or entry.get("status") == "completed":
                            completed_at = str(entry.get("at") or "")
                            break
                except (TypeError, json.JSONDecodeError):
                    pass
                connection.execute("UPDATE tasks SET completed_at=? WHERE task_id=?", (completed_at or row["updated_at"], row["task_id"]))
            connection.execute("CREATE INDEX IF NOT EXISTS idx_tasks_completed_at ON tasks(completed_at)")
            connection.execute("INSERT INTO task_meta(key, value) VALUES('v16_completion_date_migrated', ?)", (dt.datetime.now().isoformat(timespec="seconds"),))
        v15_migrated = connection.execute("SELECT value FROM task_meta WHERE key='v15_todo_mapping_migrated'").fetchone()
        if v15_migrated is None:
            connection.execute("UPDATE tasks SET progress='not_started' WHERE progress='started' AND history_json NOT LIKE '%manual_progress%'")
            connection.execute("UPDATE tasks SET todo_sync_state=CASE WHEN COALESCE(todo_task_id, '')='' THEN 'pending' ELSE 'synced' END")
            connection.execute("INSERT INTO task_meta(key, value) VALUES('v15_todo_mapping_migrated', ?)", (dt.datetime.now().isoformat(timespec="seconds"),))
        repaired = connection.execute("SELECT value FROM task_meta WHERE key='v15_legacy_repair_completed'").fetchone()
        if repaired is None:
            repair_missing_legacy_tasks(connection)
            connection.execute("INSERT INTO task_meta(key, value) VALUES('v15_legacy_repair_completed', ?)", (dt.datetime.now().isoformat(timespec="seconds"),))
        migrated = connection.execute("SELECT value FROM task_meta WHERE key='legacy_ledger_migrated'").fetchone()
        if migrated is None:
            legacy = read_json(LEGACY_LEDGER_PATH, {"tasks": {}, "closure_reviews": []})
            now = dt.datetime.now().isoformat(timespec="seconds")
            for old_task in (legacy.get("tasks") or {}).values():
                item = dict(old_task)
                item.setdefault("confidence", "low")
                item.setdefault("confidence_reason", "Migrated from v1.3 ledger; original chat time was not stored.")
                item.setdefault("review_status", "needs_review")
                item.setdefault("updated_at", now)
                upsert_db_task(connection, item)
            for review in legacy.get("closure_reviews") or []:
                connection.execute("INSERT INTO closure_reviews(task_id, payload_json) VALUES (?, ?)", (str(review.get("task_id") or ""), json.dumps(review, ensure_ascii=False)))
            connection.execute("INSERT INTO task_meta(key, value) VALUES('legacy_ledger_migrated', ?)", (now,))
        enriched = connection.execute("SELECT value FROM task_meta WHERE key='legacy_output_enriched'").fetchone()
        if enriched is None:
            enrich_legacy_tasks_from_outputs(connection)
            connection.execute("INSERT INTO task_meta(key, value) VALUES('legacy_output_enriched', ?)", (dt.datetime.now().isoformat(timespec="seconds"),))


def load_ledger() -> dict:
    ensure_task_database()
    with db_connection() as connection:
        tasks = {row["task_id"]: db_row_to_task(row) for row in connection.execute("SELECT * FROM tasks")}
        reviews = []
        for row in connection.execute("SELECT payload_json FROM closure_reviews ORDER BY id"):
            try:
                reviews.append(json.loads(row["payload_json"]))
            except json.JSONDecodeError:
                continue
    return {"version": 2, "tasks": tasks, "closure_reviews": reviews}


def save_ledger(ledger: dict) -> None:
    ensure_task_database()
    with db_connection() as connection:
        task_ids = set()
        for task in (ledger.get("tasks") or {}).values():
            normalized = normalize_db_task(task)
            if not normalized["task_id"]:
                continue
            task_ids.add(normalized["task_id"])
            upsert_db_task(connection, task)
        if task_ids:
            placeholders = ", ".join("?" for _ in task_ids)
            connection.execute(f"DELETE FROM tasks WHERE task_id NOT IN ({placeholders})", tuple(task_ids))
        elif not (ledger.get("tasks") or {}):
            connection.execute("DELETE FROM tasks")
        connection.execute("DELETE FROM closure_reviews")
        for review in ledger.get("closure_reviews") or []:
            connection.execute("INSERT INTO closure_reviews(task_id, payload_json) VALUES (?, ?)", (str(review.get("task_id") or ""), json.dumps(review, ensure_ascii=False)))


def query_database_tasks(view: str = "all", search: str = "", date_field: str = "", start_date: str = "", end_date: str = "") -> list[dict]:
    ensure_task_database()
    clauses = []
    values = []
    if view == "review":
        clauses.append("(confidence='low' OR review_status='needs_review')")
    elif view in {"low", "medium", "high"}:
        clauses.append("confidence=?")
        values.append(view)
    elif view == "completed":
        clauses.append("status='completed'")
    if search.strip():
        clauses.append("(title LIKE ? OR source_chat LIKE ? OR judgement LIKE ?)")
        needle = f"%{search.strip()}%"
        values.extend([needle, needle, needle])
    date_columns = {"chat": "chat_time", "due": "due_date", "completed": "completed_at"}
    column = date_columns.get(date_field)
    if column and start_date:
        clauses.append(f"substr(COALESCE({column}, ''), 1, 10) >= ?")
        values.append(start_date)
    if column and end_date:
        clauses.append(f"substr(COALESCE({column}, ''), 1, 10) <= ?")
        values.append(end_date)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    order = " ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END, CASE importance WHEN 'high' THEN 0 WHEN 'normal' THEN 1 ELSE 2 END, chat_time DESC, updated_at DESC"
    with db_connection() as connection:
        return [db_row_to_task(row) for row in connection.execute("SELECT * FROM tasks" + where + order, values)]


def database_task_counts() -> dict:
    ensure_task_database()
    with db_connection() as connection:
        rows = connection.execute("SELECT confidence, status, review_status, COUNT(*) AS count FROM tasks GROUP BY confidence, status, review_status").fetchall()
    counts = {"all": 0, "review": 0, "low": 0, "medium": 0, "high": 0, "completed": 0}
    for row in rows:
        count = int(row["count"])
        counts["all"] += count
        counts[row["confidence"]] = counts.get(row["confidence"], 0) + count
        if row["status"] == "completed":
            counts["completed"] += count
        if row["confidence"] == "low" or row["review_status"] == "needs_review":
            counts["review"] += count
    return counts


EDITABLE_TASK_FIELDS = {"title", "source_chat", "chat_time", "source_date", "importance", "confidence", "confidence_reason", "judgement", "due_date", "completed_at", "category", "review_status", "review_note", "evidence"}


def update_database_task(task_id: str, *, title: str | None = None, progress: str | None = None, status: str | None = None, review_status: str | None = None, review_note: str | None = None, event: str = "manual_review", **changes) -> bool:
    ledger = load_ledger()
    task = ledger["tasks"].get(task_id)
    if task is None:
        return False
    now = dt.datetime.now().isoformat(timespec="seconds")
    was_completed = task.get("status") == "completed"
    if title is not None and title.strip():
        task["title"] = title.strip()
    for field, value in changes.items():
        if field in EDITABLE_TASK_FIELDS and value is not None:
            task[field] = value
    if progress in {"not_started", "started", "in_progress", "completed"}:
        task["progress"] = progress
    if status in {"open", "completed"}:
        task["status"] = status
    if task.get("status") == "completed":
        task["progress"] = "completed"
        if not task.get("completed_at"):
            task["completed_at"] = now
    elif was_completed:
        task["completed_at"] = ""
    if review_status is not None:
        task["review_status"] = review_status
    if review_note is not None:
        task["review_note"] = review_note
    # A local edit is eligible for the next explicit database-to-To Do sync.
    # Started/in-progress items remain protected from remote modification.
    if task.get("progress") not in {"started", "in_progress"}:
        if task.get("status") == "completed" and not task.get("todo_task_id"):
            task["todo_sync_state"] = "completed"
        else:
            task["todo_sync_state"] = "pending"
    task["updated_at"] = now
    task.setdefault("history", []).append({"at": now, "event": event, "progress": task.get("progress"), "status": task.get("status"), "review_note": task.get("review_note", "")})
    save_ledger(ledger)
    return True


def queue_todo_deletion(connection: sqlite3.Connection, task: dict) -> None:
    if task.get("todo_task_id"):
        connection.execute(
            "INSERT INTO todo_deletions(task_id, todo_task_id, todo_list_id, queued_at) VALUES(?, ?, ?, ?) "
            "ON CONFLICT(task_id) DO UPDATE SET todo_task_id=excluded.todo_task_id, todo_list_id=excluded.todo_list_id, queued_at=excluded.queued_at",
            (task["task_id"], task.get("todo_task_id", ""), task.get("todo_list_id", ""), dt.datetime.now().isoformat(timespec="seconds")),
        )


def delete_database_task(task_id: str, settings: dict | None = None) -> bool:
    ensure_task_database()
    with db_connection() as connection:
        row = connection.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            return False
        queue_todo_deletion(connection, db_row_to_task(row))
        connection.execute(
            "INSERT INTO deleted_tasks(task_id, deleted_at, reason) VALUES(?, ?, ?) "
            "ON CONFLICT(task_id) DO UPDATE SET deleted_at=excluded.deleted_at, reason=excluded.reason",
            (task_id, dt.datetime.now().isoformat(timespec="seconds"), "manual_delete"),
        )
        deleted = connection.execute("DELETE FROM tasks WHERE task_id=?", (task_id,)).rowcount
        connection.execute("DELETE FROM closure_reviews WHERE task_id=?", (task_id,))
    if deleted and settings:
        sync_database_to_todo(settings)
    return bool(deleted)


def open_todo_session(settings: dict):
    core, _, sync_script = core_paths(settings)
    spec = importlib.util.spec_from_file_location("watchdog_v16_todo", sync_script)
    todo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(todo)
    # A Tk worker has no visible console for an MSAL device code.  Never let a
    # manual read/sync silently wait for interactive sign-in in the background.
    token = todo.get_access_token(settings["todo_client_id"], allow_device_flow=False)
    task_list = todo.get_or_create_list(token, settings["todo_list_name"])
    base = f"{todo.GRAPH_BASE}/me/todo/lists/{task_list['id']}/tasks"
    return todo, token, task_list["id"], base


def todo_body(task: dict) -> str:
    evidence = task.get("evidence") or {}
    return "\n".join([
        f"sync_id: {task['task_id']}",
        f"source_chat: {task.get('source_chat', '')}",
        f"chat_time: {task.get('chat_time', '')}",
        f"confidence: {task.get('confidence', '')}",
        "",
        "evidence:",
        str(evidence.get("key_content", ""))[:1500],
    ])


def todo_payload(task: dict) -> dict:
    payload = {"title": task.get("title", ""), "importance": task.get("importance", "normal"), "body": {"contentType": "text", "content": todo_body(task)}}
    due = str(task.get("due_date") or "")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", due):
        payload["dueDateTime"] = {"dateTime": due + "T23:59:00", "timeZone": "China Standard Time"}
    return payload


def todo_connection_error_message(exc: Exception) -> str:
    raw = str(exc)
    if "SSLEOFError" in raw or "HTTPSConnectionPool" in raw:
        return (
            "无法稳定连接 Microsoft To Do 服务，已自动重试 4 次仍失败。"
            "请确认 Clash Verge 中 login.microsoftonline.com 与 graph.microsoft.com 均为 DIRECT，"
            "再稍后重试。"
        )
    return raw


def execute_todo_batch(todo, token: str, operations: list[dict]) -> list[tuple[dict, dict]]:
    """Submit at most 20 Graph changes per request, reducing TLS handshakes."""
    outcomes = []
    for offset in range(0, len(operations), 20):
        chunk = operations[offset:offset + 20]
        batch = []
        for index, operation in enumerate(chunk):
            request = {"id": str(index), "method": operation["method"], "url": operation["url"]}
            if "body" in operation:
                request["headers"] = {"Content-Type": "application/json"}
                request["body"] = operation["body"]
            batch.append(request)
        response = todo.graph_request("POST", f"{todo.GRAPH_BASE}/$batch", token, json={"requests": batch})
        by_id = {str(item.get("id")): item for item in response.get("responses", [])}
        for index, operation in enumerate(chunk):
            outcomes.append((operation, by_id.get(str(index), {"status": 0, "body": {}})))
    return outcomes


def sync_database_to_todo(settings: dict) -> dict:
    """Manually apply only pending local changes to Microsoft To Do."""
    if not settings.get("todo_enabled") or not settings.get("todo_client_id"):
        return {"ok": False, "message": "Microsoft To Do is not configured."}
    try:
        todo, token, list_id, base = open_todo_session(settings)
        remote = todo.graph_get_all(base + "?$top=100", token)
        by_id = {item.get("id"): item for item in remote}
        by_sync = {body.split("sync_id: ", 1)[1].splitlines()[0]: item for item in remote if "sync_id: " in (body := item.get("body", {}).get("content", ""))}
        created = updated = completed = deleted = skipped = unchanged = failed = 0
        relative_base = base[len(todo.GRAPH_BASE):]
        operations = []
        local_complete_ids = []
        with db_connection() as connection:
            queued = list(connection.execute("SELECT * FROM todo_deletions"))
        for item in queued:
            remote_id = item["todo_task_id"]
            if remote_id and remote_id in by_id:
                operations.append({"kind": "delete", "task_id": item["task_id"], "remote_id": remote_id, "method": "DELETE", "url": f"{relative_base}/{remote_id}"})
            else:
                with db_connection() as connection:
                    connection.execute("DELETE FROM todo_deletions WHERE task_id=?", (item["task_id"],))
                deleted += 1
        for task in query_database_tasks():
            remote_task = by_id.get(task.get("todo_task_id")) or by_sync.get(task["task_id"])
            if task.get("status") == "completed":
                if remote_task and remote_task.get("status") != "completed":
                    operations.append({"kind": "complete", "task_id": task["task_id"], "remote_id": remote_task["id"], "method": "PATCH", "url": f"{relative_base}/{remote_task['id']}", "body": {"status": "completed"}})
                elif remote_task:
                    unchanged += 1
                    local_complete_ids.append((task["task_id"], remote_task["id"]))
                else:
                    local_complete_ids.append((task["task_id"], ""))
                continue
            if task.get("progress") in {"started", "in_progress"}:
                skipped += 1
                continue
            if remote_task and task.get("todo_sync_state") == "synced":
                unchanged += 1
                continue
            if remote_task:
                operations.append({"kind": "update", "task_id": task["task_id"], "remote_id": remote_task["id"], "method": "PATCH", "url": f"{relative_base}/{remote_task['id']}", "body": todo_payload(task)})
            else:
                operations.append({"kind": "create", "task_id": task["task_id"], "remote_id": "", "method": "POST", "url": relative_base, "body": todo_payload(task)})
        outcomes = execute_todo_batch(todo, token, operations)
        now = dt.datetime.now().isoformat(timespec="seconds")
        with db_connection() as connection:
            for task_id, remote_id in local_complete_ids:
                connection.execute("UPDATE tasks SET todo_task_id=COALESCE(NULLIF(?, ''), todo_task_id), todo_list_id=?, todo_sync_state='completed', todo_last_synced_at=? WHERE task_id=?", (remote_id, list_id, now, task_id))
            for operation, response in outcomes:
                if not 200 <= int(response.get("status") or 0) < 300:
                    failed += 1
                    continue
                if operation["kind"] == "delete":
                    connection.execute("DELETE FROM todo_deletions WHERE task_id=?", (operation["task_id"],))
                    deleted += 1
                    continue
                body = response.get("body") or {}
                remote_id = str(body.get("id") or operation.get("remote_id") or "")
                state = "completed" if operation["kind"] == "complete" else "synced"
                connection.execute("UPDATE tasks SET todo_task_id=?, todo_list_id=?, todo_sync_state=?, todo_last_synced_at=? WHERE task_id=?", (remote_id, list_id, state, now, operation["task_id"]))
                if operation["kind"] == "create":
                    created += 1
                elif operation["kind"] == "update":
                    updated += 1
                else:
                    completed += 1
        retry_note = f", pending retry {failed}" if failed else ""
        return {"ok": True, "message": f"Database synced to Microsoft To Do: created {created}, updated {updated}, completed {completed}, deleted {deleted}, unchanged {unchanged}, protected {skipped}{retry_note}.", "created": created, "updated": updated, "completed": completed, "deleted": deleted, "unchanged": unchanged, "skipped": skipped, "failed": failed}
    except Exception as exc:
        return {"ok": False, "message": todo_connection_error_message(exc)}


def todo_body_value(body: str, key: str) -> str:
    prefix = key + ":"
    for line in body.splitlines():
        if line.startswith(prefix):
            return line[len(prefix):].strip()
    return ""


def load_todo_tasks_to_database(settings: dict) -> dict:
    """Manual import from the configured To Do list into the local database."""
    if not settings.get("todo_enabled") or not settings.get("todo_client_id"):
        return {"ok": False, "message": "Microsoft To Do is not configured."}
    try:
        todo, token, list_id, base = open_todo_session(settings)
        remote_tasks = todo.graph_get_all(base + "?$top=100", token)
        imported = updated = protected = 0
        with db_connection() as connection:
            existing = {row["task_id"]: db_row_to_task(row) for row in connection.execute("SELECT * FROM tasks")}
            deleted_ids = {row["task_id"] for row in connection.execute("SELECT task_id FROM deleted_tasks")}
            now = dt.datetime.now().isoformat(timespec="seconds")
            for remote in remote_tasks:
                body = remote.get("body", {}).get("content", "")
                task_id = todo_body_value(body, "sync_id") or "todo-" + remote["id"]
                if task_id in deleted_ids:
                    continue
                previous = existing.get(task_id)
                if previous and previous.get("progress") in {"started", "in_progress"}:
                    protected += 1
                    continue
                due = remote.get("dueDateTime", {}).get("dateTime", "")[:10]
                status = "completed" if remote.get("status") == "completed" else "open"
                completed_at = remote.get("completedDateTime", {}).get("dateTime", "") if status == "completed" else ""
                item = dict(previous or {})
                item.update({
                    "task_id": task_id,
                    "title": remote.get("title", ""),
                    "importance": remote.get("importance", "normal"),
                    "due_date": due,
                    "status": status,
                    "progress": "completed" if status == "completed" else "not_started",
                    "completed_at": completed_at,
                    "todo_task_id": remote["id"],
                    "todo_list_id": list_id,
                    "todo_sync_state": "completed" if status == "completed" else "synced",
                    "todo_last_synced_at": now,
                    "updated_at": now,
                    "evidence": previous.get("evidence") if previous else {"chat": todo_body_value(body, "source_chat"), "chat_time": todo_body_value(body, "chat_time"), "key_content": body, "participants": []},
                })
                if not item.get("source_chat"):
                    item["source_chat"] = todo_body_value(body, "source_chat")
                if not item.get("chat_time"):
                    item["chat_time"] = todo_body_value(body, "chat_time")
                    item["source_date"] = item["chat_time"][:10]
                item.setdefault("confidence", "medium")
                item.setdefault("confidence_reason", "Imported manually from Microsoft To Do.")
                item.setdefault("history", []).append({"at": now, "event": "manual_todo_read"})
                upsert_db_task(connection, item)
                if previous:
                    updated += 1
                else:
                    imported += 1
        return {"ok": True, "message": f"Microsoft To Do loaded into database: imported {imported}, updated {updated}, protected {protected}.", "imported": imported, "updated": updated, "protected": protected}
    except Exception as exc:
        return {"ok": False, "message": todo_connection_error_message(exc)}


_CHAT_TIME_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}:\d{2})?")


def database_metadata_for_task(task: dict, records: list, fallback_day: dt.date) -> dict:
    body = str(task.get("body") or "")
    times = _CHAT_TIME_PATTERN.findall(body)
    chat_time = times[0] if times else fallback_day.isoformat()
    source_chat = str(task.get("source_chat") or "")
    matching = [row for row in records if row.get("chat") == source_chat and str(row.get("time") or "").startswith(chat_time[:10])]
    participants = []
    for row in matching:
        person = str(row.get("sender") or row.get("sender_name") or row.get("from") or "").strip()
        if person and person not in participants:
            participants.append(person)
    key_content = body.splitlines()[-1] if body.splitlines() else ""
    if not key_content and matching:
        key_content = str(matching[-1].get("text") or "")
    file_evidence = bool(re.search(r"\.(?:pdf|doc|docx|xls|xlsx|zip|rar|dwg|gpb7)\b", key_content, re.IGNORECASE))
    if "due_source: explicit" in body and key_content:
        confidence, confidence_reason = "high", "Explicit deadline and source excerpt are present."
    elif file_evidence and matching:
        confidence, confidence_reason = "medium", "A matching file name appears in the source chat; AI or human review should confirm the file fulfils the task."
    elif key_content:
        confidence, confidence_reason = "medium", "Task has source evidence but the deadline or context needs review."
    else:
        confidence, confidence_reason = "low", "Task lacks a recoverable source excerpt."
    return {
        "chat_time": chat_time,
        "source_date": chat_time[:10],
        "importance": task.get("importance", "normal"),
        "confidence": confidence,
        "confidence_reason": confidence_reason,
        "evidence": {"chat": source_chat, "chat_time": chat_time, "key_content": key_content[:1200], "participants": participants},
    }


def enrich_legacy_tasks_from_outputs(connection: sqlite3.Connection) -> None:
    """Recover source metadata from retained v1.3 review artifacts when available."""
    legacy_outputs = APP_DIR.parent / "watchdog v1.3" / "outputs"
    if not legacy_outputs.exists():
        return
    for curated_path in sorted(legacy_outputs.glob("wechat_ai_todo_*_curated.json"), key=lambda path: path.stat().st_mtime):
        curated = read_json(curated_path, {})
        records_path = curated_path.with_name(curated_path.name.replace("_curated.json", "_records.json"))
        records = read_json(records_path, [])
        date_match = _CHAT_TIME_PATTERN.search(curated_path.name)
        fallback_day = dt.datetime.strptime(date_match.group(0)[:10], "%Y-%m-%d").date() if date_match else dt.date.today()
        for source_task in curated.get("tasks", []):
            task_id = str(source_task.get("sync_id") or "")
            if not task_id:
                continue
            row = connection.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                continue
            item = db_row_to_task(row)
            item.update({key: source_task.get(key, item.get(key, "")) for key in ("title", "source_chat", "due_date", "category", "judgement", "importance")})
            item.update(database_metadata_for_task(source_task, records if isinstance(records, list) else [], fallback_day))
            item["review_status"] = "" if item.get("confidence") == "high" else "needs_review"
            item["updated_at"] = dt.datetime.now().isoformat(timespec="seconds")
            upsert_db_task(connection, item)


def repair_missing_legacy_tasks(connection: sqlite3.Connection) -> None:
    """A copied v1.4 database can predate part of the JSON-ledger migration; never lose those tasks."""
    legacy = read_json(LEGACY_LEDGER_PATH, {"tasks": {}})
    now = dt.datetime.now().isoformat(timespec="seconds")
    for task_id, task in (legacy.get("tasks") or {}).items():
        exists = connection.execute("SELECT 1 FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        tombstone = connection.execute("SELECT 1 FROM deleted_tasks WHERE task_id=?", (task_id,)).fetchone()
        if exists is not None or tombstone is not None:
            continue
        item = dict(task)
        item.update({"task_id": task_id, "progress": "not_started", "confidence": "low", "confidence_reason": "Recovered from the v1.4 legacy ledger; source evidence needs review.", "review_status": "needs_review", "updated_at": now})
        upsert_db_task(connection, item)


def update_task_database(start_day: dt.date, synced: bool, end_day: dt.date | None = None) -> dict:
    end_day = end_day or start_day
    curated_path, records_path = run_paths(start_day, end_day)
    curated = read_json(curated_path, {})
    records = read_json(records_path, [])
    now = dt.datetime.now().isoformat(timespec="seconds")
    ensure_task_database()
    new_tasks = []
    for task in curated.get("tasks", []):
        task_id = str(task.get("sync_id", "")).strip()
        if not task_id:
            continue
        item = dict(task)
        item["task_id"] = task_id
        item.update(database_metadata_for_task(item, records if isinstance(records, list) else [], end_day))
        item.update({"status": "open", "progress": "not_started", "created_at": now, "updated_at": now, "scan_id": run_label(start_day, end_day), "history": [{"at": now, "event": "created", "reason": "AI confirmed task"}]})
        new_tasks.append(item)
    pairs = {(item["source_chat"], item["source_date"]) for item in new_tasks if item.get("source_chat") and item.get("source_date")}
    new_ids = {item["task_id"] for item in new_tasks}
    replaced = 0
    with db_connection() as connection:
        deleted_ids = {row["task_id"] for row in connection.execute("SELECT task_id FROM deleted_tasks")}
        new_tasks = [item for item in new_tasks if item["task_id"] not in deleted_ids]
        pairs = {(item["source_chat"], item["source_date"]) for item in new_tasks if item.get("source_chat") and item.get("source_date")}
        new_ids = {item["task_id"] for item in new_tasks}
        previous = {row["task_id"]: db_row_to_task(row) for row in connection.execute("SELECT * FROM tasks")}
        protected_ids = {task_id for task_id, task in previous.items() if task.get("progress") in {"started", "in_progress"} or task.get("status") == "completed"}
        for chat, source_date in pairs:
            rows = [db_row_to_task(row) for row in connection.execute("SELECT * FROM tasks WHERE source_chat=? AND source_date=?", (chat, source_date))]
            for old_task in rows:
                if old_task["task_id"] not in protected_ids and old_task["task_id"] not in new_ids:
                    queue_todo_deletion(connection, old_task)
            cursor = connection.execute("DELETE FROM tasks WHERE source_chat=? AND source_date=? AND progress='not_started' AND status='open'", (chat, source_date))
            replaced += cursor.rowcount
        for item in new_tasks:
            prior = previous.get(item["task_id"], {})
            if item["task_id"] in protected_ids:
                continue
            item["todo_sync_requested"] = bool(synced or prior.get("todo_sync_requested"))
            item["todo_task_id"] = prior.get("todo_task_id", "")
            item["todo_list_id"] = prior.get("todo_list_id", "")
            item["todo_sync_state"] = prior.get("todo_sync_state", "pending")
            if prior.get("review_note"):
                item["review_note"] = prior["review_note"]
            upsert_db_task(connection, item)
        open_count = connection.execute("SELECT COUNT(*) FROM tasks WHERE status='open'").fetchone()[0]
    return {"added": len(new_tasks), "replaced": replaced, "open": open_count}


def run_label(start_day: dt.date, end_day: dt.date | None = None) -> str:
    end_day = end_day or start_day
    return end_day.isoformat() if start_day == end_day else f"{start_day.isoformat()}_to_{end_day.isoformat()}"


def run_paths(start_day: dt.date, end_day: dt.date | None = None) -> tuple[Path, Path]:
    label = run_label(start_day, end_day)
    return OUTPUT_DIR / f"wechat_ai_todo_{label}_curated.json", OUTPUT_DIR / f"wechat_ai_todo_{label}_records.json"


def update_task_ledger(start_day: dt.date, synced: bool, end_day: dt.date | None = None) -> dict:
    return update_task_database(start_day, synced, end_day)


def mark_ledger_tasks_synced(curated_path: Path) -> None:
    curated = read_json(curated_path, {})
    ledger = load_ledger()
    changed = False
    for task in curated.get("tasks", []):
        entry = ledger["tasks"].get(task.get("sync_id"))
        if entry:
            entry["todo_sync_requested"] = True
            changed = True
    if changed:
        ledger["last_updated"] = dt.datetime.now().isoformat(timespec="seconds")
        save_ledger(ledger)


def complete_todo_task(settings: dict, sync_id: str) -> tuple[bool, str]:
    """Complete an existing remote To Do item identified by its immutable sync_id."""
    core, _, sync_script = core_paths(settings)
    sys.path.insert(0, str(core))
    try:
        spec = importlib.util.spec_from_file_location("watchdog_v12_todo", sync_script)
        todo_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(todo_module)
        token = todo_module.get_access_token(settings["todo_client_id"])
        task_list = todo_module.get_or_create_list(token, settings["todo_list_name"])
        base = f"{todo_module.GRAPH_BASE}/me/todo/lists/{task_list['id']}/tasks"
        for remote in todo_module.graph_get_all(base, token):
            body = remote.get("body", {}).get("content", "")
            if f"sync_id: {sync_id}" not in body:
                continue
            if remote.get("status") != "completed":
                todo_module.graph_request("PATCH", f"{base}/{remote['id']}", token, json={"status": "completed"})
            return True, "Microsoft To Do task completed."
        return False, "No matching Microsoft To Do task was found."
    finally:
        if str(core) in sys.path:
            sys.path.remove(str(core))


def closure_context_limit(settings: dict) -> int:
    mode = settings.get("context_depth", "general")
    if mode == "precise":
        return 50
    if mode == "custom":
        try:
            return max(5, min(100, int(settings.get("custom_context_messages", 20))))
        except (TypeError, ValueError):
            return 20
    return 10


def auto_close_tasks(settings: dict, day: dt.date) -> dict:
    """Review matching same-day chats and close only explicit, high-confidence completions."""
    ledger = load_ledger()
    _, records_path = run_paths(day)
    records = read_json(records_path, [])
    if not isinstance(records, list):
        return {"closed": 0, "review": 0, "closed_task_ids": [], "review_task_ids": [], "message": "No open tasks or no chat evidence for closure."}
    active_chats = {row.get("chat") for row in records if row.get("chat")}
    importance_rank = {"high": 0, "normal": 1, "low": 2}
    open_tasks = [task for task in ledger["tasks"].values() if task.get("status") == "open" and task.get("source_chat") in active_chats]
    open_tasks.sort(key=lambda task: (importance_rank.get(task.get("importance"), 1), task.get("due_date", ""), task.get("created_at", "")))
    if not open_tasks:
        return {"closed": 0, "review": 0, "closed_task_ids": [], "review_task_ids": [], "message": "No matching open tasks or no chat evidence for closure."}
    depth = closure_context_limit(settings)
    evidence = []
    chat_contexts = {}
    for task in open_tasks:
        same_chat = [row for row in records if row.get("chat") == task.get("source_chat")]
        if not same_chat:
            continue
        source_chat = task.get("source_chat", "")
        if source_chat not in chat_contexts:
            chat_contexts[source_chat] = [{"time": row.get("time"), "chat": row.get("chat"), "text": str(row.get("text", ""))[:500]} for row in same_chat[-depth:]]
        evidence.append({
            "task_id": task["task_id"],
            "title": task.get("title", ""),
            "source_chat": source_chat,
            "due_date": task.get("due_date", ""),
        })
    if not evidence:
        return {"closed": 0, "review": 0, "closed_task_ids": [], "review_task_ids": [], "message": "No matching chat context for open tasks."}
    config_path = temporary_core_config(settings)
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
        core, _, _ = core_paths(settings)
        sys.path.insert(0, str(core))
        spec = importlib.util.spec_from_file_location("watchdog_v12_core", core / "wechat_ai_todo.py")
        core_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(core_module)
        system = settings.get("closure_prompt", "").strip() or DEFAULT_CLOSURE_PROMPT
        system += "\n\nV1.5 confidence rule: a received or sent file, a request from another person, or an external promise may be progress or complete when its filename, task object, conversation context, and role relationship clearly match. Set confidence high only when the evidence is task-specific and unambiguous. If the filename or role is unclear, keep the useful progress/complete judgement but set confidence medium or low; those decisions will be sent for manual review instead of automatic closure. Return the result as a valid JSON object only."
        decisions = []
        for offset in range(0, len(evidence), 20):
            chunk = evidence[offset:offset + 20]
            chunk_chats = {task["source_chat"]: chat_contexts[task["source_chat"]] for task in chunk}
            user = {
                "run_date": day.isoformat(),
                "output_schema": {"decisions": [{"task_id": "existing task id", "action": "complete/progress/blocked/none", "confidence": "high/medium/low", "reason": "short reason", "evidence": [{"time": "message time", "chat": "chat", "text": "exact short evidence"}]}]},
                "open_task_context": chunk,
                "chat_contexts": chunk_chats,
            }
            result = core_module.call_ai(config, [{"role": "system", "content": system}, {"role": "user", "content": json.dumps(user, ensure_ascii=False)}])
            if isinstance(result, dict) and isinstance(result.get("decisions"), list):
                decisions.extend(result["decisions"])
    finally:
        config_path.unlink(missing_ok=True)
        if str(core) in sys.path:
            sys.path.remove(str(core))
    closed = 0
    review = 0
    closed_task_ids = []
    review_task_ids = []
    for decision in decisions:
        task = ledger["tasks"].get(decision.get("task_id"))
        if task is None:
            continue
        action = decision.get("action")
        confidence = decision.get("confidence")
        item = {"at": dt.datetime.now().isoformat(timespec="seconds"), "event": action, "confidence": confidence, "reason": decision.get("reason", ""), "evidence": decision.get("evidence", [])}
        if action == "complete" and confidence == "high" and item["evidence"]:
            if task.get("todo_sync_requested"):
                try:
                    remote_ok, remote_message = complete_todo_task(settings, task["task_id"])
                except Exception as exc:
                    remote_ok, remote_message = False, str(exc)
                item["todo_result"] = remote_message
                if not remote_ok:
                    ledger["closure_reviews"].append({"task_id": task["task_id"], **item})
                    review += 1
                    review_task_ids.append(task["task_id"])
                    continue
            task["status"] = "completed"
            task["progress"] = "completed"
            task["review_status"] = "auto_closed"
            task["confidence"] = "high"
            task["updated_at"] = item["at"]
            task.setdefault("history", []).append(item)
            closed += 1
            closed_task_ids.append(task["task_id"])
        elif action == "progress":
            task["progress"] = "in_progress"
            task["updated_at"] = item["at"]
            task.setdefault("history", []).append(item)
            if confidence != "high":
                task["review_status"] = "needs_review"
                ledger["closure_reviews"].append({"task_id": task["task_id"], **item})
                review += 1
                review_task_ids.append(task["task_id"])
        elif action in {"complete", "progress", "blocked"}:
            task["review_status"] = "needs_review"
            task["updated_at"] = item["at"]
            task.setdefault("history", []).append(item)
            ledger["closure_reviews"].append({"task_id": task["task_id"], **item})
            review += 1
            review_task_ids.append(task["task_id"])
    ledger["last_closure_check"] = dt.datetime.now().isoformat(timespec="seconds")
    save_ledger(ledger)
    return {
        "closed": closed,
        "review": review,
        "closed_task_ids": closed_task_ids,
        "review_task_ids": review_task_ids,
        "message": "AI closure evaluation finished.",
    }


def append_closure_section(start_day: dt.date, end_day: dt.date, closure: dict) -> None:
    """Make closure outcomes visible in the same Markdown file used for task review."""
    label = run_label(start_day, end_day)
    review_path = OUTPUT_DIR / f"wechat_ai_todo_{label}_review.md"
    if not review_path.exists():
        return
    marker = "\n## 自动闭环销号\n"
    existing = review_path.read_text(encoding="utf-8")
    base = existing.split(marker, 1)[0].rstrip()
    ledger = load_ledger()
    lines = [
        base,
        "",
        "## 自动闭环销号",
        "",
        f"- 状态：{closure.get('message', '')}",
        f"- 已自动关闭：{closure.get('closed', 0)}",
        f"- 待人工复核：{closure.get('review', 0)}",
    ]
    for task_id in closure.get("closed_task_ids", []):
        task = ledger.get("tasks", {}).get(task_id, {})
        lines.append(f"- 已关闭：{task.get('title', task_id)}")
    for task_id in closure.get("review_task_ids", []):
        task = ledger.get("tasks", {}).get(task_id, {})
        lines.append(f"- 待复核：{task.get('title', task_id)}")
    review_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_scan_date(value: str | None, default: dt.date) -> dt.date:
    if not value:
        return default
    return dt.datetime.strptime(value, "%Y-%m-%d").date()


def normalize_chat_filters(values) -> list[str]:
    unique = []
    seen = set()
    for value in values or []:
        text = str(value).strip()
        marker = text.lower()
        if text and marker not in seen:
            unique.append(text)
            seen.add(marker)
    return unique


def run_pipeline(settings: dict, *, sync: bool, reason: str, start_date: str | None = None, end_date: str | None = None, chat_filters=None) -> dict:
    problems = validate_setup(settings)
    if problems:
        return {"ok": False, "message": "\n".join(problems), "reason": reason}

    core, core_script, _ = core_paths(settings)
    config_path = temporary_core_config(settings)
    run_at = dt.datetime.now()
    try:
        end_day = parse_scan_date(end_date, run_at.date())
        start_day = parse_scan_date(start_date, end_day)
        if start_day > end_day:
            raise ValueError("开始日期不能晚于结束日期。")
        if (end_day - start_day).days > 90:
            raise ValueError("自定义扫描区间最多 90 天，请分批扫描。")
    except ValueError as exc:
        config_path.unlink(missing_ok=True)
        return {"ok": False, "message": str(exc), "reason": reason}
    filters = normalize_chat_filters(chat_filters)
    days = (end_day - start_day).days + 1
    if days > 7 and not filters:
        config_path.unlink(missing_ok=True)
        return {
            "ok": False,
            "message": "超过 7 天的范围扫描必须指定至少一个微信名称或微信号，避免将大量无关聊天提交给 AI。",
            "reason": reason,
        }
    if days > 7:
        runtime_config = json.loads(config_path.read_text(encoding="utf-8"))
        extraction = runtime_config.setdefault("extraction", {})
        extraction["max_candidates_per_ai_call"] = 8 if days <= 31 else 5
        extraction["max_summary_messages_per_category"] = 20
        config_path.write_text(json.dumps(runtime_config, ensure_ascii=False, indent=2), encoding="utf-8")
    stamp = run_at.strftime("%Y%m%d_%H%M%S")
    log_path = LOG_DIR / f"run_{stamp}.log"
    command = [
        sys.executable,
        "-u",
        str(core_script),
        "--config", str(config_path),
        "--date", end_day.isoformat(),
        "--days", str(days),
        "--out-dir", str(OUTPUT_DIR),
        "--records-out", str(run_paths(start_day, end_day)[1]),
        "--sync" if sync else "--no-sync",
    ]
    for chat in filters:
        command.extend(["--chat", chat])
    append_log(log_path.name, f"[{run_at.isoformat(timespec='seconds')}] {reason}: {' '.join(command[:-3])} ...")
    try:
        result = subprocess.run(command, cwd=core, text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=1800)
        output = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
        append_log(log_path.name, output)
        ok = result.returncode == 0
        message = "运行完成" if ok else f"核心程序失败，退出码 {result.returncode}"
        payload = {"ok": ok, "message": message, "log": str(log_path), "reason": reason, "at": run_at.isoformat(timespec="seconds")}
    except subprocess.TimeoutExpired:
        append_log(log_path.name, "Run timed out after 30 minutes.")
        payload = {"ok": False, "message": "运行超过 30 分钟，已终止。", "log": str(log_path), "reason": reason, "at": run_at.isoformat(timespec="seconds")}
    finally:
        try:
            config_path.unlink(missing_ok=True)
        except OSError:
            pass

    update_state(last_run=payload["at"], last_result=payload, heartbeat=dt.datetime.now().isoformat(timespec="seconds"))
    if payload["ok"]:
        try:
            payload["ledger"] = update_task_ledger(start_day, synced=sync, end_day=end_day)
            if settings.get("auto_close_tasks") and start_day == end_day == run_at.date():
                payload["closure"] = auto_close_tasks(settings, run_at.date())
            elif settings.get("auto_close_tasks"):
                payload["closure"] = {"closed": 0, "review": 0, "message": "Auto closure is skipped for historical or multi-day scans."}
            if payload.get("closure"):
                append_closure_section(start_day, end_day, payload["closure"])
        except Exception as exc:
            append_log(log_path.name, f"v1.2 post-process failed: {exc}")
            payload["post_process_warning"] = str(exc)
        update_state(last_success=payload["at"], last_success_date=run_at.date().isoformat())
    return payload


def latest_curated_file() -> Path | None:
    files = sorted(OUTPUT_DIR.glob("wechat_ai_todo_*_curated.json"), key=lambda item: item.stat().st_mtime, reverse=True)
    return files[0] if files else None


def sync_latest_confirmed(settings: dict) -> dict:
    return sync_database_to_todo(settings)


def agent_is_running() -> bool:
    pid = read_state().get("agent_pid")
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def weekday_matches(value: str, today: dt.date) -> bool:
    lookup = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}
    return lookup.get(value, 0) == today.weekday()


def should_run(settings: dict, now: dt.datetime, state: dict) -> bool:
    if not valid_time(settings["schedule_time"]):
        return False
    hour, minute = map(int, settings["schedule_time"].split(":"))
    if now.time() < dt.time(hour, minute):
        return False
    today = now.date().isoformat()
    if state.get("last_attempt_date") == today:
        return False
    return settings.get("schedule_mode") == "daily" or weekday_matches(settings.get("schedule_weekday", "mon"), now.date())


def run_agent() -> None:
    ensure_dirs()
    if agent_is_running():
        return
    update_state(agent_pid=os.getpid(), started_at=dt.datetime.now().isoformat(timespec="seconds"), stop_requested=False)
    append_log("agent.log", f"[{dt.datetime.now().isoformat(timespec='seconds')}] resident agent started, pid={os.getpid()}")
    try:
        while True:
            settings = load_settings()
            state = read_state()
            now = dt.datetime.now()
            update_state(heartbeat=now.isoformat(timespec="seconds"))
            if state.get("stop_requested"):
                append_log("agent.log", f"[{now.isoformat(timespec='seconds')}] stop requested")
                break
            if should_run(settings, now, state):
                update_state(last_attempt_date=now.date().isoformat())
                result = run_pipeline(settings, sync=bool(settings.get("auto_sync")), reason="resident schedule")
                append_log("agent.log", json.dumps(result, ensure_ascii=False))
            time.sleep(30)
    finally:
        update_state(agent_pid=None, stopped_at=dt.datetime.now().isoformat(timespec="seconds"))


def start_agent() -> tuple[bool, str]:
    if agent_is_running():
        return True, "后台常驻程序已在运行。"
    subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--agent"], cwd=APP_DIR, creationflags=CREATE_NO_WINDOW, close_fds=True)
    for _ in range(20):
        time.sleep(0.1)
        if agent_is_running():
            return True, "后台常驻程序已启动。"
    return False, "后台程序未能启动，请查看 logs/agent.log。"


def stop_agent() -> str:
    if not agent_is_running():
        return "后台常驻程序当前未运行。"
    update_state(stop_requested=True)
    return "已请求后台程序停止。"


def install_login_startup() -> str:
    import winreg

    pythonw = Path(sys.executable).with_name("pythonw.exe")
    executable = pythonw if pythonw.exists() else Path(sys.executable)
    command = f'"{executable}" "{Path(__file__).resolve()}" --agent'
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "WatchdogV16Agent", 0, winreg.REG_SZ, command)
    return "已设置为当前 Windows 用户登录后自动启动后台常驻程序。"


class WatchdogApp(tk.Tk):
    def __init__(self):
        super().__init__()
        ensure_dirs()
        self.title(APP_NAME)
        self.geometry("960x680")
        self.minsize(860, 600)
        self.settings = load_settings()
        self.configure(bg="#f4f6f8")
        if has_access_password():
            self.show_unlock()
        else:
            self.show_first_setup()

    def clear(self):
        for child in self.winfo_children():
            child.destroy()

    def show_first_setup(self):
        self.clear()
        box = ttk.Frame(self, padding=36)
        box.place(relx=0.5, rely=0.5, anchor="center")
        ttk.Label(box, text="首次设置访问密码", font=("Microsoft YaHei UI", 18, "bold")).pack(anchor="w", pady=(0, 8))
        ttk.Label(box, text="此密码用于锁定控制面板。后台凭据由当前 Windows 账户加密保护。", wraplength=430).pack(anchor="w", pady=(0, 14))
        value = tk.StringVar()
        confirm = tk.StringVar()
        ttk.Label(box, text="访问密码（至少 6 位）").pack(anchor="w")
        ttk.Entry(box, textvariable=value, show="*", width=42).pack(fill="x", pady=(4, 10))
        ttk.Label(box, text="确认密码").pack(anchor="w")
        ttk.Entry(box, textvariable=confirm, show="*", width=42).pack(fill="x", pady=(4, 16))

        def submit():
            if len(value.get()) < 6:
                messagebox.showerror(APP_NAME, "访问密码至少需要 6 位。")
            elif value.get() != confirm.get():
                messagebox.showerror(APP_NAME, "两次输入的密码不一致。")
            else:
                set_access_password(value.get())
                self.show_main()

        ttk.Button(box, text="保存并进入", command=submit).pack(anchor="e")

    def show_unlock(self):
        self.clear()
        box = ttk.Frame(self, padding=36)
        box.place(relx=0.5, rely=0.5, anchor="center")
        ttk.Label(box, text="Watchdog 已锁定", font=("Microsoft YaHei UI", 18, "bold")).pack(anchor="w", pady=(0, 8))
        ttk.Label(box, text="输入访问密码以管理微信来源、AI 和自动化设置。", wraplength=420).pack(anchor="w", pady=(0, 14))
        value = tk.StringVar()
        entry = ttk.Entry(box, textvariable=value, show="*", width=42)
        entry.pack(fill="x", pady=(0, 14))
        entry.focus_set()

        def submit(event=None):
            if verify_access_password(value.get()):
                self.show_main()
            else:
                value.set("")
                messagebox.showerror(APP_NAME, "访问密码不正确。")

        ttk.Button(box, text="解锁", command=submit).pack(anchor="e")
        entry.bind("<Return>", submit)

    def show_main(self):
        self.clear()
        root = ttk.Frame(self, padding=18)
        root.pack(fill="both", expand=True)
        top = ttk.Frame(root)
        top.pack(fill="x", pady=(0, 12))
        ttk.Label(top, text="Watchdog v1.6", font=("Microsoft YaHei UI", 19, "bold")).pack(side="left")
        self.status_text = tk.StringVar()
        ttk.Label(top, textvariable=self.status_text).pack(side="right")
        book = ttk.Notebook(root)
        book.pack(fill="both", expand=True)
        overview = ttk.Frame(book, padding=18)
        settings_page = ttk.Frame(book, padding=18)
        goals_page = ttk.Frame(book, padding=18)
        automation = ttk.Frame(book, padding=18)
        review = ttk.Frame(book, padding=18)
        task_database = ttk.Frame(book, padding=18)
        book.add(overview, text="状态")
        book.add(settings_page, text="连接与 AI")
        book.add(goals_page, text="目标与判断")
        book.add(automation, text="后台自动化")
        book.add(review, text="复核与同步")
        book.add(task_database, text="任务数据库")
        self.build_overview(overview)
        self.build_settings(settings_page)
        self.build_goals(goals_page)
        self.build_automation(automation)
        self.build_review(review)
        self.build_task_database(task_database)
        self.refresh_status()

    def refresh_status(self):
        state = read_state()
        running = "后台常驻：运行中" if agent_is_running() else "后台常驻：未运行"
        self.status_text.set(running)
        if hasattr(self, "overview_text"):
            last = state.get("last_result", {})
            body = [
                running,
                f"心跳：{state.get('heartbeat', '暂无')}",
                f"上次运行：{state.get('last_run', '暂无')}",
                f"最近成功：{state.get('last_success', '暂无')}",
                f"最近结果：{last.get('message', '暂无')}",
                f"最近日志：{last.get('log', '暂无')}",
                f"复核输出目录：{OUTPUT_DIR}",
            ]
            self.overview_text.configure(state="normal")
            self.overview_text.delete("1.0", "end")
            self.overview_text.insert("1.0", "\n".join(body))
            self.overview_text.configure(state="disabled")

    def build_overview(self, page):
        ttk.Label(page, text="运行健康状态", font=("Microsoft YaHei UI", 14, "bold")).pack(anchor="w", pady=(0, 10))
        self.overview_text = tk.Text(page, height=15, wrap="word", relief="solid", borderwidth=1, padx=12, pady=12)
        self.overview_text.pack(fill="both", expand=True)
        self.overview_text.configure(state="disabled")
        ttk.Button(page, text="刷新状态", command=self.refresh_status).pack(anchor="e", pady=(12, 0))

    def build_settings(self, page):
        vars = self.form_vars = {
            "wechat_root": tk.StringVar(value=self.settings["wechat_root"]),
            "wechat_db_key": tk.StringVar(value=""),
            "ai_base_url": tk.StringVar(value=self.settings["ai_base_url"]),
            "ai_api_key": tk.StringVar(value=""),
            "ai_model": tk.StringVar(value=self.settings["ai_model"]),
            "todo_list_name": tk.StringVar(value=self.settings["todo_list_name"]),
            "language": tk.StringVar(value=self.settings["language"]),
            "core_dir": tk.StringVar(value=self.settings["core_dir"]),
        }
        stored = load_secrets()
        if stored.get("wechat_db_key"):
            vars["wechat_db_key"].set("已保存，留空则不变更")
        if stored.get("ai_api_key"):
            vars["ai_api_key"].set("已保存，留空则不变更")

        def row(label, key, password=False, browse=False):
            line = ttk.Frame(page)
            line.pack(fill="x", pady=5)
            ttk.Label(line, text=label, width=17).pack(side="left")
            ttk.Entry(line, textvariable=vars[key], show="*" if password else "").pack(side="left", fill="x", expand=True)
            if browse:
                ttk.Button(line, text="选择...", command=lambda: self.choose_folder(vars[key])).pack(side="left", padx=(8, 0))

        ttk.Label(page, text="微信、AI 与 To Do 连接", font=("Microsoft YaHei UI", 14, "bold")).pack(anchor="w", pady=(0, 10))
        row("微信账号目录", "wechat_root", browse=True)
        ttk.Label(page, text="请选择含 Msg 或 db_storage 的微信账号目录，而不是上级 xwechat_files 目录。").pack(anchor="w", padx=(136, 0))
        row("微信数据库密钥", "wechat_db_key", password=True)
        weflow_link = ttk.Label(page, text="获取密钥：建议使用 WeFlow（点击打开官方下载页）", foreground="#2563a8", cursor="hand2")
        weflow_link.pack(anchor="w", padx=(136, 0), pady=(0, 4))
        weflow_link.bind("<Button-1>", lambda event: webbrowser.open_new_tab("https://github.com/334456777/WeFlow/releases"))
        row("AI Base URL", "ai_base_url")
        row("AI API Key", "ai_api_key", password=True)
        row("AI 模型", "ai_model")
        row("To Do 列表名称", "todo_list_name")
        row("v1.0 核心目录", "core_dir", browse=True)
        language_line = ttk.Frame(page)
        language_line.pack(fill="x", pady=5)
        ttk.Label(language_line, text="界面语言", width=17).pack(side="left")
        ttk.Combobox(language_line, textvariable=vars["language"], values=("zh-CN", "en-US"), state="readonly", width=18).pack(side="left")
        ttk.Label(language_line, text="语言设置将在后续界面更新中完整生效。").pack(side="left", padx=10)
        actions = ttk.Frame(page)
        actions.pack(fill="x", pady=(16, 0))
        ttk.Button(actions, text="保存安全设置", command=self.save_form).pack(side="right")
        ttk.Button(actions, text="检查配置", command=self.check_setup).pack(side="right", padx=8)
        ttk.Button(actions, text="恢复初始设置", command=self.reset_settings).pack(side="left")
        ttk.Button(actions, text="导入配置", command=self.import_settings).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="导出安全配置", command=lambda: self.export_settings(False)).pack(side="left")
        ttk.Button(actions, text="导出本机完整配置", command=lambda: self.export_settings(True)).pack(side="left", padx=8)

    def choose_folder(self, variable):
        chosen = filedialog.askdirectory(initialdir=variable.get() or str(APP_DIR))
        if chosen:
            variable.set(chosen)

    def save_form(self):
        values = self.form_vars
        self.settings.update({
            "wechat_root": values["wechat_root"].get().strip(),
            "ai_base_url": values["ai_base_url"].get().strip(),
            "ai_model": values["ai_model"].get().strip(),
            "todo_list_name": values["todo_list_name"].get().strip(),
            "language": values["language"].get(),
            "core_dir": values["core_dir"].get().strip(),
        })
        current = load_secrets()
        for name in ("wechat_db_key", "ai_api_key"):
            value = values[name].get().strip()
            if value and not value.startswith("已保存"):
                current[name] = value
        try:
            save_settings(self.settings)
            save_secrets(current)
            messagebox.showinfo(APP_NAME, "设置已保存。密钥已使用当前 Windows 账户加密保存。")
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"保存失败：{exc}")

    def check_setup(self):
        self.save_form()
        problems = validate_setup(load_settings())
        if problems:
            messagebox.showwarning(APP_NAME, "\n".join(problems))
        else:
            messagebox.showinfo(APP_NAME, "配置检查通过，可以执行扫描。")

    def export_settings(self, include_secrets: bool):
        self.save_form()
        suffix = ".wdgconfig" if include_secrets else ".json"
        default_name = "watchdog-v1.6-full-backup" + suffix if include_secrets else "watchdog-v1.6-settings" + suffix
        selected = filedialog.asksaveasfilename(
            defaultextension=suffix,
            initialfile=default_name,
            filetypes=[("Watchdog encrypted config", "*.wdgconfig"), ("JSON config", "*.json")],
        )
        if not selected:
            return
        try:
            export_config(Path(selected), include_secrets)
            notice = "已导出本机加密完整配置，仅能由当前 Windows 账户导入。" if include_secrets else "已导出不含密钥的安全配置。"
            messagebox.showinfo(APP_NAME, notice)
        except (OSError, ValueError) as exc:
            messagebox.showerror(APP_NAME, f"导出失败：{exc}")

    def import_settings(self):
        selected = filedialog.askopenfilename(
            filetypes=[("Watchdog config", "*.wdgconfig *.json"), ("All files", "*.*")]
        )
        if not selected:
            return
        try:
            settings, imported_secrets = import_config(Path(selected))
            save_settings(settings)
            if imported_secrets is not None:
                save_secrets(imported_secrets)
            self.settings = load_settings()
            messagebox.showinfo(APP_NAME, "配置导入成功。" if imported_secrets is not None else "基础配置已导入；此配置包不包含密钥。")
            self.show_main()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            messagebox.showerror(APP_NAME, f"导入失败：{exc}")

    def reset_settings(self):
        approved = messagebox.askyesno(
            APP_NAME,
            "恢复初始设置会清空微信目录、AI Key、To Do 连接和自动化设置。\n\n运行日志与复核输出不会删除，界面访问密码会保留。是否继续？",
        )
        if not approved:
            return
        restore_initial_settings()
        self.settings = load_settings()
        messagebox.showinfo(APP_NAME, "已恢复初始设置，后台程序也已收到停止请求。")
        self.show_main()

    def build_goals(self, page):
        ttk.Label(page, text="任务目标、提示词与判断深度", font=("Microsoft YaHei UI", 14, "bold")).pack(anchor="w", pady=(0, 6))
        ttk.Label(page, text="summary 类型只生成本地摘要；task 类型才可能进入待办。自动销号必须同时满足任务匹配、明确完成证据和 AI 高置信判断。").pack(anchor="w", pady=(0, 12))
        split = ttk.PanedWindow(page, orient="horizontal")
        split.pack(fill="both", expand=True)
        left = ttk.Frame(split, padding=(0, 0, 12, 0))
        right = ttk.Frame(split)
        split.add(left, weight=1)
        split.add(right, weight=3)

        self.goal_list = tk.Listbox(left, height=13, exportselection=False)
        self.goal_list.pack(fill="both", expand=True)
        self.goal_list.bind("<<ListboxSelect>>", self.load_selected_goal)
        list_actions = ttk.Frame(left)
        list_actions.pack(fill="x", pady=(8, 0))
        ttk.Button(list_actions, text="新增目标", command=self.add_goal).pack(side="left")
        ttk.Button(list_actions, text="删除", command=self.delete_goal).pack(side="right")

        self.goal_name = tk.StringVar()
        self.goal_kind = tk.StringVar(value="task")
        self.goal_enabled = tk.BooleanVar(value=True)
        self.goal_keywords = tk.StringVar()
        fields = ttk.Frame(right)
        fields.pack(fill="x")
        ttk.Label(fields, text="目标名称", width=11).grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(fields, textvariable=self.goal_name).grid(row=0, column=1, sticky="ew", pady=4)
        ttk.Label(fields, text="类型", width=11).grid(row=1, column=0, sticky="w", pady=4)
        ttk.Combobox(fields, textvariable=self.goal_kind, values=("task", "summary"), state="readonly", width=14).grid(row=1, column=1, sticky="w", pady=4)
        ttk.Checkbutton(fields, text="启用此目标", variable=self.goal_enabled).grid(row=2, column=1, sticky="w", pady=4)
        ttk.Label(fields, text="筛选关键词", width=11).grid(row=3, column=0, sticky="w", pady=4)
        ttk.Entry(fields, textvariable=self.goal_keywords).grid(row=3, column=1, sticky="ew", pady=4)
        fields.columnconfigure(1, weight=1)
        ttk.Label(right, text="此目标的 AI 判断提示词").pack(anchor="w", pady=(10, 3))
        self.goal_prompt = scrolledtext.ScrolledText(right, height=5, wrap="word")
        self.goal_prompt.pack(fill="x")
        ttk.Button(right, text="保存当前目标", command=self.save_current_goal).pack(anchor="e", pady=(6, 12))

        ttk.Separator(right).pack(fill="x", pady=4)
        self.context_depth = tk.StringVar(value=self.settings.get("context_depth", "general"))
        self.custom_context_messages = tk.StringVar(value=str(self.settings.get("custom_context_messages", 20)))
        self.auto_close_var = tk.BooleanVar(value=bool(self.settings.get("auto_close_tasks")))
        depth_line = ttk.Frame(right)
        depth_line.pack(fill="x", pady=(10, 4))
        ttk.Label(depth_line, text="聊天读取深度").pack(side="left")
        ttk.Combobox(depth_line, textvariable=self.context_depth, values=("general", "precise", "custom"), state="readonly", width=12).pack(side="left", padx=8)
        ttk.Label(depth_line, text="自定义句数").pack(side="left", padx=(14, 0))
        ttk.Entry(depth_line, textvariable=self.custom_context_messages, width=8).pack(side="left", padx=8)
        ttk.Label(right, text="general：普通 10 句、文件/短句 20 句；precise：普通 20 句、疑难 50 句；custom：固定 5-100 句。").pack(anchor="w")
        ttk.Checkbutton(right, text="启用 AI 高置信自动闭环销号（仅明确完成证据，其他进入复核）", variable=self.auto_close_var).pack(anchor="w", pady=(10, 4))
        ttk.Label(right, text="全局任务筛选提示词（会追加到内置安全规则后）").pack(anchor="w", pady=(8, 3))
        self.screening_prompt = scrolledtext.ScrolledText(right, height=4, wrap="word")
        self.screening_prompt.insert("1.0", self.settings.get("screening_prompt", ""))
        self.screening_prompt.pack(fill="x")
        ttk.Label(right, text="任务自动判断完成提示词").pack(anchor="w", pady=(8, 3))
        self.closure_prompt = scrolledtext.ScrolledText(right, height=5, wrap="word")
        self.closure_prompt.insert("1.0", self.settings.get("closure_prompt", DEFAULT_CLOSURE_PROMPT))
        self.closure_prompt.pack(fill="x")
        ttk.Button(right, text="保存目标与判断设置", command=self.save_goal_configuration).pack(anchor="e", pady=(10, 0))
        self.refresh_goal_list()

    def goals(self) -> list[dict]:
        goals = self.settings.get("task_goals")
        return goals if isinstance(goals, list) else []

    def refresh_goal_list(self, select_index: int | None = None):
        self.goal_list.delete(0, "end")
        for goal in self.goals():
            mark = "[x]" if goal.get("enabled") else "[ ]"
            self.goal_list.insert("end", f"{mark} {goal.get('name', 'Untitled')} ({goal.get('kind', 'task')})")
        if self.goals():
            index = min(select_index if select_index is not None else 0, len(self.goals()) - 1)
            self.goal_list.selection_set(index)
            self.load_selected_goal()

    def load_selected_goal(self, event=None):
        selected = self.goal_list.curselection()
        if not selected:
            return
        goal = self.goals()[selected[0]]
        self.goal_name.set(goal.get("name", ""))
        self.goal_kind.set(goal.get("kind", "task"))
        self.goal_enabled.set(bool(goal.get("enabled")))
        self.goal_keywords.set(", ".join(goal.get("keywords", [])))
        self.goal_prompt.delete("1.0", "end")
        self.goal_prompt.insert("1.0", goal.get("prompt", ""))

    def add_goal(self):
        goal = {"id": f"custom_{int(time.time())}", "name": "新目标", "kind": "task", "enabled": True, "keywords": [], "prompt": ""}
        self.settings.setdefault("task_goals", []).append(goal)
        self.refresh_goal_list(len(self.goals()) - 1)

    def save_current_goal(self):
        selected = self.goal_list.curselection()
        if not selected:
            messagebox.showwarning(APP_NAME, "请先选择或新增一个目标。")
            return
        name = self.goal_name.get().strip()
        if not name:
            messagebox.showerror(APP_NAME, "目标名称不能为空。")
            return
        goal = self.goals()[selected[0]]
        keywords = [item.strip() for item in self.goal_keywords.get().replace("，", ",").split(",") if item.strip()]
        goal.update({"name": name, "kind": self.goal_kind.get(), "enabled": bool(self.goal_enabled.get()), "keywords": keywords, "prompt": self.goal_prompt.get("1.0", "end").strip()})
        self.refresh_goal_list(selected[0])

    def delete_goal(self):
        selected = self.goal_list.curselection()
        if not selected:
            return
        if not messagebox.askyesno(APP_NAME, "删除所选目标？这不会删除已有任务台账。"):
            return
        self.goals().pop(selected[0])
        self.refresh_goal_list()

    def save_goal_configuration(self):
        self.save_current_goal()
        try:
            custom_depth = int(self.custom_context_messages.get())
            if not 5 <= custom_depth <= 100:
                raise ValueError
        except ValueError:
            messagebox.showerror(APP_NAME, "自定义读取深度必须是 5 到 100 的整数。")
            return
        self.settings.update({
            "context_depth": self.context_depth.get(),
            "custom_context_messages": custom_depth,
            "auto_close_tasks": bool(self.auto_close_var.get()),
            "screening_prompt": self.screening_prompt.get("1.0", "end").strip(),
            "closure_prompt": self.closure_prompt.get("1.0", "end").strip(),
        })
        save_settings(self.settings)
        messagebox.showinfo(APP_NAME, "目标、提示词和闭环规则已保存。")

    def build_automation(self, page):
        ttk.Label(page, text="后台常驻与自动化", font=("Microsoft YaHei UI", 14, "bold")).pack(anchor="w", pady=(0, 10))
        ttk.Label(page, text="后台程序每 30 秒检查一次运行条件，并由自身决定当天是否扫描。Windows 登录启动仅用于恢复这个常驻程序。").pack(anchor="w", pady=(0, 18))
        mode = self.schedule_mode = tk.StringVar(value=self.settings["schedule_mode"])
        hour = self.schedule_time = tk.StringVar(value=self.settings["schedule_time"])
        day = self.schedule_weekday = tk.StringVar(value=self.settings["schedule_weekday"])
        auto = self.auto_sync = tk.BooleanVar(value=bool(self.settings["auto_sync"]))
        line = ttk.Frame(page)
        line.pack(anchor="w", pady=6)
        ttk.Label(line, text="扫描频率").pack(side="left")
        ttk.Combobox(line, textvariable=mode, values=("daily", "weekly"), state="readonly", width=12).pack(side="left", padx=8)
        ttk.Label(line, text="执行时间").pack(side="left", padx=(18, 0))
        ttk.Entry(line, textvariable=hour, width=10).pack(side="left", padx=8)
        ttk.Label(line, text="每周日期").pack(side="left", padx=(18, 0))
        ttk.Combobox(line, textvariable=day, values=("mon", "tue", "wed", "thu", "fri", "sat", "sun"), state="readonly", width=10).pack(side="left", padx=8)
        ttk.Checkbutton(page, variable=auto, text="高置信任务自动同步到 To Do（默认关闭，建议先人工复核）").pack(anchor="w", pady=(12, 4))
        ttk.Label(page, text="关闭时，后台只生成候选和 AI 复核文件；您需要在“复核与同步”页面确认后写入 To Do。").pack(anchor="w", padx=24)
        buttons = ttk.Frame(page)
        buttons.pack(anchor="w", pady=(24, 0))
        ttk.Button(buttons, text="保存自动化设置", command=self.save_schedule).pack(side="left")
        ttk.Button(buttons, text="启动后台常驻", command=self.ui_start_agent).pack(side="left", padx=8)
        ttk.Button(buttons, text="停止后台常驻", command=lambda: messagebox.showinfo(APP_NAME, stop_agent())).pack(side="left")
        ttk.Button(buttons, text="登录后自动启动", command=self.ui_install_startup).pack(side="left", padx=8)

    def save_schedule(self):
        self.settings.update({"schedule_mode": self.schedule_mode.get(), "schedule_time": self.schedule_time.get().strip(), "schedule_weekday": self.schedule_weekday.get(), "auto_sync": bool(self.auto_sync.get())})
        if not valid_time(self.settings["schedule_time"]):
            messagebox.showerror(APP_NAME, "执行时间格式应为 HH:MM，例如 23:30。")
            return
        save_settings(self.settings)
        messagebox.showinfo(APP_NAME, "后台自动化设置已保存。")

    def ui_start_agent(self):
        self.save_schedule()
        ok, text = start_agent()
        (messagebox.showinfo if ok else messagebox.showerror)(APP_NAME, text)
        self.refresh_status()

    def ui_install_startup(self):
        try:
            messagebox.showinfo(APP_NAME, install_login_startup())
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"设置登录启动失败：{exc}")

    def build_task_database(self, page):
        ttk.Label(page, text="任务数据库", font=("Microsoft YaHei UI", 14, "bold")).pack(anchor="w", pady=(0, 6))
        ttk.Label(page, text="每次扫描会按来源聊天和聊天日期替换旧记录；低可信或自动判断未达高可信的项目会留在此处供人工复核。", wraplength=860).pack(anchor="w", pady=(0, 10))
        fixed_actions = ttk.Frame(page)
        fixed_actions.pack(fill="x", pady=(0, 8))
        action_row_one = ttk.Frame(fixed_actions)
        action_row_one.pack(anchor="w")
        ttk.Button(action_row_one, text="标记开始", command=lambda: self.set_database_progress("started")).pack(side="left")
        ttk.Button(action_row_one, text="标记推进", command=lambda: self.set_database_progress("in_progress")).pack(side="left", padx=6)
        ttk.Button(action_row_one, text="确认完成", command=lambda: self.set_database_progress("completed")).pack(side="left", padx=6)
        ttk.Button(action_row_one, text="标为待复核", command=self.mark_database_task_for_review).pack(side="left", padx=6)
        action_row_two = ttk.Frame(fixed_actions)
        action_row_two.pack(anchor="w", pady=(5, 0))
        ttk.Button(action_row_two, text="编辑名称", command=self.edit_database_task_title).pack(side="left")
        ttk.Button(action_row_two, text="编辑全部信息", command=self.edit_database_task_details).pack(side="left", padx=6)
        ttk.Button(action_row_two, text="删除任务", command=self.delete_selected_database_task).pack(side="left", padx=6)
        ttk.Button(action_row_two, text="读取 To Do 列表", command=lambda: self.database_todo_action("read")).pack(side="left", padx=6)
        ttk.Button(action_row_two, text="手动同步到 To Do", command=lambda: self.database_todo_action("sync")).pack(side="left", padx=6)
        ttk.Button(action_row_two, text="打开数据库目录", command=lambda: os.startfile(DATA_DIR)).pack(side="left", padx=6)
        filters = ttk.Frame(page)
        filters.pack(fill="x", pady=(0, 8))
        self.task_db_view = tk.StringVar(value="全部")
        self.task_db_search = tk.StringVar()
        self.task_db_summary = tk.StringVar()
        ttk.Label(filters, text="查看").pack(side="left")
        selector = ttk.Combobox(filters, textvariable=self.task_db_view, values=("全部", "待复核", "低可信", "中可信", "高可信", "已完成"), state="readonly", width=12)
        selector.pack(side="left", padx=(6, 14))
        selector.bind("<<ComboboxSelected>>", lambda event: self.refresh_task_database())
        ttk.Label(filters, text="搜索").pack(side="left")
        entry = ttk.Entry(filters, textvariable=self.task_db_search, width=28)
        entry.pack(side="left", padx=6)
        entry.bind("<Return>", lambda event: self.refresh_task_database())
        ttk.Button(filters, text="刷新", command=self.refresh_task_database).pack(side="left", padx=4)
        ttk.Button(filters, text="只看待复核", command=self.show_review_tasks).pack(side="left", padx=4)
        ttk.Label(filters, textvariable=self.task_db_summary).pack(side="right")

        date_filters = ttk.Frame(page)
        date_filters.pack(fill="x", pady=(0, 8))
        self.task_db_date_type = tk.StringVar(value="不限日期")
        self.task_db_date_start = tk.StringVar()
        self.task_db_date_end = tk.StringVar()
        ttk.Label(date_filters, text="日期筛选").pack(side="left")
        date_selector = ttk.Combobox(date_filters, textvariable=self.task_db_date_type, values=("不限日期", "聊天日期", "截止日期", "完成日期"), state="readonly", width=10)
        date_selector.pack(side="left", padx=(6, 10))
        date_selector.bind("<<ComboboxSelected>>", lambda event: self.refresh_task_database())
        ttk.Label(date_filters, text="起始").pack(side="left")
        start_entry = ttk.Entry(date_filters, textvariable=self.task_db_date_start, width=12)
        start_entry.pack(side="left", padx=(4, 8))
        start_entry.bind("<Return>", lambda event: self.refresh_task_database())
        ttk.Label(date_filters, text="结束").pack(side="left")
        end_entry = ttk.Entry(date_filters, textvariable=self.task_db_date_end, width=12)
        end_entry.pack(side="left", padx=(4, 8))
        end_entry.bind("<Return>", lambda event: self.refresh_task_database())
        ttk.Button(date_filters, text="清除日期", command=self.clear_task_database_dates).pack(side="left")

        columns = ("chat_time", "importance", "confidence", "progress", "status", "chat", "title", "due", "completed")
        ttk.Style(self).configure("TaskDatabase.Treeview", rowheight=42)
        table = ttk.Frame(page)
        table.pack(fill="both", expand=True)
        self.task_db_tree = ttk.Treeview(table, columns=columns, show="headings", height=10, selectmode="browse", style="TaskDatabase.Treeview")
        labels = {"chat_time": "聊天时间", "importance": "重要度", "confidence": "可信度", "progress": "进度", "status": "状态", "chat": "聊天", "title": "任务", "due": "截止日期", "completed": "完成日期"}
        widths = {"chat_time": 138, "importance": 68, "confidence": 68, "progress": 78, "status": 68, "chat": 150, "title": 300, "due": 92, "completed": 145}
        for name in columns:
            self.task_db_tree.heading(name, text=labels[name])
            self.task_db_tree.column(name, width=widths[name], minwidth=60, stretch=name in {"chat", "title"})
        task_db_y_scroll = ttk.Scrollbar(table, orient="vertical", command=self.task_db_tree.yview)
        task_db_x_scroll = ttk.Scrollbar(table, orient="horizontal", command=self.task_db_tree.xview)
        self.task_db_tree.configure(yscrollcommand=task_db_y_scroll.set, xscrollcommand=task_db_x_scroll.set)
        self.task_db_tree.grid(row=0, column=0, sticky="nsew")
        task_db_y_scroll.grid(row=0, column=1, sticky="ns")
        task_db_x_scroll.grid(row=1, column=0, sticky="ew")
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        self.task_db_tree.bind("<<TreeviewSelect>>", self.show_selected_database_task)
        self.task_db_tree.bind("<Double-1>", self.edit_database_tree_cell)

        actions = ttk.Frame(page)
        # The permanent two-row action bar above keeps these commands reachable
        # in a non-maximized window.  Keep this legacy frame un-packed.
        ttk.Button(actions, text="标记开始", command=lambda: self.set_database_progress("started")).pack(side="left")
        ttk.Button(actions, text="标记推进", command=lambda: self.set_database_progress("in_progress")).pack(side="left", padx=6)
        ttk.Button(actions, text="确认完成", command=lambda: self.set_database_progress("completed")).pack(side="left", padx=6)
        ttk.Button(actions, text="标为待复核", command=self.mark_database_task_for_review).pack(side="left", padx=6)
        ttk.Button(actions, text="编辑名称", command=self.edit_database_task_title).pack(side="left", padx=6)
        ttk.Button(actions, text="编辑全部信息", command=self.edit_database_task_details).pack(side="left", padx=6)
        ttk.Button(actions, text="删除任务", command=self.delete_selected_database_task).pack(side="left", padx=6)
        ttk.Button(actions, text="读取 To Do 列表", command=lambda: self.database_todo_action("read")).pack(side="left", padx=6)
        ttk.Button(actions, text="手动同步到 To Do", command=lambda: self.database_todo_action("sync")).pack(side="left", padx=6)
        ttk.Button(actions, text="打开数据库目录", command=lambda: os.startfile(DATA_DIR)).pack(side="right")

        self.task_db_detail = scrolledtext.ScrolledText(page, height=5, wrap="word")
        self.task_db_detail.pack(fill="x", pady=(6, 0))
        self.task_db_detail.configure(state="disabled")
        self.refresh_task_database()

    def task_database_view_key(self) -> str:
        return {"全部": "all", "待复核": "review", "低可信": "low", "中可信": "medium", "高可信": "high", "已完成": "completed"}.get(self.task_db_view.get(), "all")

    def show_review_tasks(self):
        self.task_db_view.set("待复核")
        self.refresh_task_database()

    def task_database_date_key(self) -> str:
        return {"聊天日期": "chat", "截止日期": "due", "完成日期": "completed"}.get(self.task_db_date_type.get(), "")

    def clear_task_database_dates(self):
        self.task_db_date_type.set("不限日期")
        self.task_db_date_start.set("")
        self.task_db_date_end.set("")
        self.refresh_task_database()

    def task_database_date_range(self) -> tuple[str, str]:
        start = self.task_db_date_start.get().strip()
        end = self.task_db_date_end.get().strip()
        for value in (start, end):
            if value and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                raise ValueError("日期筛选必须使用 YYYY-MM-DD，例如 2026-07-26。")
        if start and end and start > end:
            raise ValueError("日期筛选的起始日期不能晚于结束日期。")
        return start, end

    def refresh_task_database(self):
        if not hasattr(self, "task_db_tree"):
            return
        try:
            start_date, end_date = self.task_database_date_range()
        except ValueError as exc:
            self.task_db_summary.set(str(exc))
            return
        rows = query_database_tasks(self.task_database_view_key(), self.task_db_search.get(), self.task_database_date_key(), start_date, end_date)
        self.task_db_items = {row["task_id"]: row for row in rows}
        self.task_db_tree.delete(*self.task_db_tree.get_children())
        for row in rows:
            self.task_db_tree.insert("", "end", iid=row["task_id"], values=(
                row.get("chat_time", ""), row.get("importance", ""), row.get("confidence", ""),
                row.get("progress", ""), row.get("status", ""), row.get("source_chat", ""),
                self.database_tree_title(row.get("title", "")), row.get("due_date", ""), row.get("completed_at", ""),
            ))
        counts = database_task_counts()
        self.task_db_summary.set(f"全部 {counts['all']}  待复核 {counts['review']}  已完成 {counts['completed']}")
        self.task_db_detail.configure(state="normal")
        self.task_db_detail.delete("1.0", "end")
        self.task_db_detail.configure(state="disabled")

    @staticmethod
    def database_tree_title(value: str) -> str:
        lines = textwrap.wrap(str(value), width=26, break_long_words=True, break_on_hyphens=False)
        if len(lines) <= 2:
            return "\n".join(lines)
        return "\n".join(lines[:2]) + "..."

    def selected_database_task(self) -> dict | None:
        selection = self.task_db_tree.selection() if hasattr(self, "task_db_tree") else ()
        return self.task_db_items.get(selection[0]) if selection else None

    def show_selected_database_task(self, event=None):
        task = self.selected_database_task()
        if task is None:
            return
        evidence = task.get("evidence") or {}
        details = [
            f"任务：{task.get('title', '')}",
            f"来源聊天：{task.get('source_chat', '')}    聊天时间：{task.get('chat_time', '')}",
            f"截止日期：{task.get('due_date', '') or '未设置'}    完成日期：{task.get('completed_at', '') or '未完成'}",
            f"重要度：{task.get('importance', '')}    可信度：{task.get('confidence', '')}",
            f"进度：{task.get('progress', '')}    状态：{task.get('status', '')}    复核：{task.get('review_status', '') or '无需'}",
            f"可信度依据：{task.get('confidence_reason', '')}",
            f"AI 判断：{task.get('judgement', '')}",
            f"关键内容：{evidence.get('key_content', '')}",
            f"对话人物：{', '.join(evidence.get('participants') or []) or '记录未提供'}",
            f"人工复核备注：{task.get('review_note', '') or '无'}",
        ]
        self.task_db_detail.configure(state="normal")
        self.task_db_detail.delete("1.0", "end")
        self.task_db_detail.insert("1.0", "\n".join(details))
        self.task_db_detail.configure(state="disabled")

    def edit_database_tree_cell(self, event):
        row_id = self.task_db_tree.identify_row(event.y)
        column_id = self.task_db_tree.identify_column(event.x)
        if not row_id or not column_id:
            return
        columns = ("chat_time", "importance", "confidence", "progress", "status", "source_chat", "title", "due_date", "completed_at")
        index = int(column_id[1:]) - 1
        if not 0 <= index < len(columns):
            return
        field = columns[index]
        task = self.task_db_items.get(row_id)
        if task is None:
            return
        labels = {"chat_time": "聊天时间", "importance": "重要度（high/normal/low）", "confidence": "可信度（high/medium/low）", "progress": "进度（not_started/started/in_progress/completed）", "status": "状态（open/completed）", "source_chat": "来源聊天", "title": "任务名称", "due_date": "截止日期（YYYY-MM-DD）", "completed_at": "完成日期（YYYY-MM-DD 或时间）"}
        current = str(task.get(field, ""))
        value = simpledialog.askstring(APP_NAME, "编辑" + labels[field], initialvalue=current)
        if value is None:
            return
        value = value.strip()
        if field == "due_date" and value and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            messagebox.showerror(APP_NAME, "截止日期必须为 YYYY-MM-DD。")
            return
        if field == "completed_at" and value and not re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}:\d{2})?", value):
            messagebox.showerror(APP_NAME, "完成日期必须为 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS。")
            return
        if field == "importance" and value not in {"high", "normal", "low"}:
            messagebox.showerror(APP_NAME, "重要度必须是 high、normal 或 low。")
            return
        if field == "confidence" and value not in {"high", "medium", "low"}:
            messagebox.showerror(APP_NAME, "可信度必须是 high、medium 或 low。")
            return
        if field == "progress" and value not in {"not_started", "started", "in_progress", "completed"}:
            messagebox.showerror(APP_NAME, "进度值无效。")
            return
        if field == "status" and value not in {"open", "completed"}:
            messagebox.showerror(APP_NAME, "状态必须是 open 或 completed。")
            return
        changes = {field: value}
        if field == "chat_time":
            changes["source_date"] = value[:10]
        if field == "progress":
            changes["status"] = "completed" if value == "completed" else "open"
        if field == "status" and value == "open":
            changes["progress"] = "not_started"
        update_database_task(task["task_id"], event="manual_cell_edited", **changes)
        self.refresh_task_database()

    def edit_database_task_details(self):
        task = self.selected_database_task()
        if task is None:
            messagebox.showwarning(APP_NAME, "请先选择一条任务。")
            return
        window = tk.Toplevel(self)
        window.title("编辑任务全部信息")
        window.geometry("720x640")
        fields = ("title", "source_chat", "chat_time", "due_date", "completed_at", "category", "importance", "confidence", "confidence_reason", "review_status", "review_note")
        vars = {name: tk.StringVar(value=str(task.get(name, ""))) for name in fields}
        form = ttk.Frame(window, padding=14)
        form.pack(fill="both", expand=True)
        for row, name in enumerate(fields):
            ttk.Label(form, text=name, width=18).grid(row=row, column=0, sticky="w", pady=3)
            ttk.Entry(form, textvariable=vars[name]).grid(row=row, column=1, sticky="ew", pady=3)
        form.columnconfigure(1, weight=1)
        ttk.Label(form, text="judgement").grid(row=len(fields), column=0, sticky="nw", pady=(8, 3))
        judgement = scrolledtext.ScrolledText(form, height=4, wrap="word")
        judgement.insert("1.0", task.get("judgement", ""))
        judgement.grid(row=len(fields), column=1, sticky="nsew", pady=(8, 3))
        ttk.Label(form, text="key_content").grid(row=len(fields) + 1, column=0, sticky="nw", pady=3)
        key_content = scrolledtext.ScrolledText(form, height=6, wrap="word")
        key_content.insert("1.0", (task.get("evidence") or {}).get("key_content", ""))
        key_content.grid(row=len(fields) + 1, column=1, sticky="nsew", pady=3)
        form.rowconfigure(len(fields) + 1, weight=1)
        def save():
            values = {name: item.get().strip() for name, item in vars.items()}
            if values["due_date"] and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", values["due_date"]):
                messagebox.showerror(APP_NAME, "截止日期必须为 YYYY-MM-DD。", parent=window)
                return
            if values["completed_at"] and not re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}:\d{2})?", values["completed_at"]):
                messagebox.showerror(APP_NAME, "完成日期格式无效。", parent=window)
                return
            evidence = dict(task.get("evidence") or {})
            evidence["key_content"] = key_content.get("1.0", "end").strip()
            values["judgement"] = judgement.get("1.0", "end").strip()
            values["evidence"] = evidence
            values["source_date"] = values["chat_time"][:10]
            update_database_task(task["task_id"], event="manual_details_edited", **values)
            window.destroy()
            self.refresh_task_database()
        ttk.Button(form, text="保存", command=save).grid(row=len(fields) + 2, column=1, sticky="e", pady=(10, 0))

    def database_todo_action(self, action: str):
        if getattr(self, "todo_action_running", False):
            messagebox.showinfo(APP_NAME, "Microsoft To Do 操作仍在进行，请等待完成提示。")
            return
        self.todo_action_running = True
        self.task_db_summary.set("正在读取 Microsoft To Do..." if action == "read" else "正在同步 Microsoft To Do（仅发送新增或改动任务）...")
        def worker():
            result = load_todo_tasks_to_database(load_settings()) if action == "read" else sync_database_to_todo(load_settings())
            self.after(0, lambda: self.finish_database_todo_action(result))
        threading.Thread(target=worker, daemon=True).start()

    def finish_database_todo_action(self, result: dict):
        self.todo_action_running = False
        self.refresh_task_database()
        if result.get("ok"):
            messagebox.showinfo(APP_NAME, result.get("message", "完成。"))
        else:
            messagebox.showerror(APP_NAME, result.get("message", "操作失败。"))

    def set_database_progress(self, progress: str):
        task = self.selected_database_task()
        if task is None:
            messagebox.showwarning(APP_NAME, "请先选择一条任务。")
            return
        if progress == "completed" and not messagebox.askyesno(APP_NAME, f"确认将“{task.get('title', '')}”标记为完成？"):
            return
        status = "completed" if progress == "completed" else "open"
        review_status = "manual_confirmed" if progress == "completed" else ""
        if update_database_task(task["task_id"], progress=progress, status=status, review_status=review_status, event="manual_progress"):
            self.refresh_task_database()
        else:
            messagebox.showerror(APP_NAME, "任务已不存在，请刷新后重试。")

    def mark_database_task_for_review(self):
        task = self.selected_database_task()
        if task is None:
            messagebox.showwarning(APP_NAME, "请先选择一条任务。")
            return
        note = simpledialog.askstring(APP_NAME, "填写复核备注（可留空）", initialvalue=task.get("review_note", ""))
        if note is None:
            return
        update_database_task(task["task_id"], review_status="needs_review", review_note=note.strip(), event="manual_review_requested")
        self.refresh_task_database()

    def edit_database_task_title(self):
        task = self.selected_database_task()
        if task is None:
            messagebox.showwarning(APP_NAME, "请先选择一条任务。")
            return
        title = simpledialog.askstring(APP_NAME, "编辑任务名称", initialvalue=task.get("title", ""))
        if title is None:
            return
        title = title.strip()
        if not title:
            messagebox.showerror(APP_NAME, "任务名称不能为空。")
            return
        if update_database_task(task["task_id"], title=title, event="manual_title_edited"):
            self.refresh_task_database()

    def delete_selected_database_task(self):
        task = self.selected_database_task()
        if task is None:
            messagebox.showwarning(APP_NAME, "请先选择一条任务。")
            return
        if not messagebox.askyesno(APP_NAME, f"删除“{task.get('title', '')}”？\n\n此操作只删除本地任务数据库和本地复核记录，不会删除 Microsoft To Do 中已有事项。"):
            return
        if delete_database_task(task["task_id"]):
            self.refresh_task_database()
        else:
            messagebox.showerror(APP_NAME, "任务已不存在，请刷新后重试。")

    def build_review(self, page):
        ttk.Label(page, text="人工复核与同步", font=("Microsoft YaHei UI", 14, "bold")).pack(anchor="w", pady=(0, 10))
        ttk.Label(page, text="可扫描当天，也可回看一段时间内指定聊天。默认先生成复核，点击同步才会写入 Microsoft To Do。历史或多日扫描不会自动销号。").pack(anchor="w", pady=(0, 12))
        scope = ttk.LabelFrame(page, text="扫描范围", padding=10)
        scope.pack(fill="x", pady=(0, 12))
        today = dt.date.today().isoformat()
        self.manual_scan_mode = tk.StringVar(value=self.settings.get("manual_scan_mode", "today"))
        self.manual_start_date = tk.StringVar(value=self.settings.get("manual_start_date") or today)
        self.manual_end_date = tk.StringVar(value=self.settings.get("manual_end_date") or today)
        line = ttk.Frame(scope)
        line.pack(fill="x")
        ttk.Label(line, text="模式").pack(side="left")
        ttk.Combobox(line, textvariable=self.manual_scan_mode, values=("today", "range"), state="readonly", width=12).pack(side="left", padx=8)
        ttk.Label(line, text="开始日期").pack(side="left", padx=(16, 0))
        ttk.Entry(line, textvariable=self.manual_start_date, width=13).pack(side="left", padx=8)
        ttk.Label(line, text="结束日期").pack(side="left", padx=(16, 0))
        ttk.Entry(line, textvariable=self.manual_end_date, width=13).pack(side="left", padx=8)
        ttk.Label(scope, text="日期格式 YYYY-MM-DD；range 最多 90 天。today 模式会忽略日期输入。").pack(anchor="w", pady=(5, 8))
        ttk.Label(scope, text="指定聊天（微信名称或微信号，一行一个；留空表示全部聊天）").pack(anchor="w")
        self.manual_chat_filters = scrolledtext.ScrolledText(scope, height=3, wrap="word")
        self.manual_chat_filters.insert("1.0", "\n".join(self.settings.get("manual_chat_filters", [])))
        self.manual_chat_filters.pack(fill="x", pady=(4, 0))
        buttons = ttk.Frame(page)
        buttons.pack(anchor="w")
        ttk.Button(buttons, text="按范围扫描并生成复核", command=lambda: self.run_in_thread(False)).pack(side="left")
        ttk.Button(buttons, text="按范围扫描并自动同步", command=lambda: self.run_in_thread(True)).pack(side="left", padx=8)
        ttk.Button(buttons, text="同步最新复核结果", command=lambda: self.sync_in_thread()).pack(side="left")
        self.review_status = tk.StringVar(value="尚未操作。")
        ttk.Label(page, textvariable=self.review_status, wraplength=800).pack(anchor="w", pady=(18, 8))
        output_buttons = ttk.Frame(page)
        output_buttons.pack(anchor="w")
        ttk.Button(output_buttons, text="打开复核输出目录", command=lambda: os.startfile(OUTPUT_DIR)).pack(side="left")
        ttk.Button(output_buttons, text="打开任务台账", command=lambda: os.startfile(DATA_DIR)).pack(side="left", padx=8)

    def run_in_thread(self, sync):
        self.save_form()
        try:
            options = self.manual_scan_options()
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        self.review_status.set("正在读取微信记录并请求 AI，请保持窗口打开...")
        threading.Thread(target=self._run_worker, args=(sync, options), daemon=True).start()

    def manual_scan_options(self) -> dict:
        mode = self.manual_scan_mode.get()
        today = dt.date.today().isoformat()
        start = today if mode == "today" else self.manual_start_date.get().strip()
        end = today if mode == "today" else self.manual_end_date.get().strip()
        try:
            start_day = dt.datetime.strptime(start, "%Y-%m-%d").date()
            end_day = dt.datetime.strptime(end, "%Y-%m-%d").date()
        except ValueError:
            raise ValueError("日期格式应为 YYYY-MM-DD，例如 2026-07-26。")
        if start_day > end_day:
            raise ValueError("开始日期不能晚于结束日期。")
        if (end_day - start_day).days > 90:
            raise ValueError("自定义扫描区间最多 90 天，请分批扫描。")
        raw_filters = self.manual_chat_filters.get("1.0", "end").replace("，", ",").replace(";", "\n").replace(",", "\n")
        filters = normalize_chat_filters(raw_filters.splitlines())
        self.settings.update({"manual_scan_mode": mode, "manual_start_date": start, "manual_end_date": end, "manual_chat_filters": filters})
        save_settings(self.settings)
        return {"start_date": start, "end_date": end, "chat_filters": filters}

    def _run_worker(self, sync, options):
        result = run_pipeline(load_settings(), sync=sync, reason="manual control panel", **options)
        self.after(0, lambda: self.finish_operation(result))

    def sync_in_thread(self):
        self.save_form()
        self.review_status.set("正在同步最新已确认任务...")
        threading.Thread(target=self._sync_worker, daemon=True).start()

    def _sync_worker(self):
        result = sync_latest_confirmed(load_settings())
        self.after(0, lambda: self.finish_operation(result))

    def finish_operation(self, result):
        lines = [result["message"]]
        if result.get("ledger"):
            lines.append(f"任务台账：新增 {result['ledger'].get('added', 0)}，未关闭 {result['ledger'].get('open', 0)}")
        if result.get("closure"):
            lines.append(f"自动销号：关闭 {result['closure'].get('closed', 0)}，待复核 {result['closure'].get('review', 0)}")
        if result.get("post_process_warning"):
            lines.append("台账/销号处理提示：" + result["post_process_warning"])
        if result.get("log"):
            lines.append("日志：" + result["log"])
        self.review_status.set("\n".join(lines))
        self.refresh_status()
        if not result.get("ok"):
            messagebox.showerror(APP_NAME, result["message"])


def main() -> None:
    parser = argparse.ArgumentParser(description="Watchdog v1.6 desktop shell and resident agent")
    parser.add_argument("--agent", action="store_true", help="Run the resident background agent without a GUI.")
    args = parser.parse_args()
    if args.agent:
        run_agent()
    else:
        WatchdogApp().mainloop()


if __name__ == "__main__":
    main()
