import argparse
import csv
import hashlib
import json
import os
import re
import socket
import time
from pathlib import Path

import msal
import requests
from urllib3.util import connection as urllib3_connection


DEFAULT_SOURCE = "2026-07-06-微信待办-待确认.md"
DEFAULT_LIST_NAME = "微信整理待办"
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
AUTHORITY = "https://login.microsoftonline.com/common"
SCOPES = ["Tasks.ReadWrite"]
# Keep the Microsoft sign-in cache beside this core script.  The v1.5 GUI is
# often launched from another working directory, so a relative cache path
# would incorrectly start an invisible device-login flow.
TOKEN_CACHE = Path(__file__).with_name(".ms_todo_token_cache.json")

# The current IPv6 route to Microsoft Graph is substantially less reliable
# than IPv4 on this workstation's Clash/VPN network path.  This only affects
# requests made by the To Do core process.
urllib3_connection.allowed_gai_family = lambda: socket.AF_INET


class TimeoutSession(requests.Session):
    """Bound and retry MSAL discovery on unstable VPN/proxy paths."""

    def request(self, method, url, **kwargs):
        kwargs.setdefault("timeout", 15)
        headers = dict(kwargs.get("headers") or {})
        # Clash/VPN routes occasionally close a reused TLS socket before the
        # Microsoft endpoint replies.  A fresh connection is more reliable.
        headers.setdefault("Connection", "close")
        kwargs["headers"] = headers
        for attempt in range(4):
            try:
                return super().request(method, url, **kwargs)
            except (requests.exceptions.SSLError, requests.exceptions.ConnectionError, requests.exceptions.Timeout):
                if attempt == 3:
                    raise
                time.sleep(attempt + 1)


def split_markdown_row(line):
    line = line.strip()
    if not line.startswith("|") or not line.endswith("|"):
        return None
    cells = next(csv.reader([line.strip("|")], delimiter="|"))
    return [cell.strip() for cell in cells]


def is_separator_row(cells):
    return bool(cells) and all(re.fullmatch(r":?-{3,}:?", cell.strip()) for cell in cells)


def stable_sync_id(date, source_chat, excerpt, title):
    raw = f"{date}|{source_chat}|{excerpt}|{title}".encode("utf-8")
    return "wechat-" + hashlib.sha1(raw).hexdigest()[:16]


def parse_tasks(markdown_path, include_candidates=False):
    text = Path(markdown_path).read_text(encoding="utf-8")
    date_match = re.search(r"#\s*(\d{4}-\d{2}-\d{2})\s+微信待办", text)
    date = date_match.group(1) if date_match else ""

    tasks = []
    in_candidates = False
    header = None

    for raw_line in text.splitlines():
        line = raw_line.strip()

        if line.startswith("## "):
            in_candidates = line == "## 待确认候选"
            header = None
            continue

        if not in_candidates:
            continue

        cells = split_markdown_row(line)
        if not cells:
            continue
        if is_separator_row(cells):
            continue
        if header is None:
            header = cells
            continue

        row = dict(zip(header, cells))
        confirmed = row.get("确认") in {"[x]", "[X]", "✅"}
        if not include_candidates and not confirmed:
            continue

        title = row.get("事项", "").strip()
        source_chat = row.get("来源聊天", "").strip()
        excerpt = row.get("依据摘录", "").strip()
        priority = row.get("优先级", "").strip()
        due = row.get("时间/截止", "").strip()

        if not title:
            continue

        sync_id = stable_sync_id(date, source_chat, excerpt, title)
        importance = {
            "高": "high",
            "中": "normal",
            "低": "low",
        }.get(priority, "normal")

        body = "\n".join(
            [
                f"sync_id: {sync_id}",
                f"来源聊天: {source_chat}",
                f"日期: {date}",
                f"时间/截止: {due}",
                "",
                "依据摘录:",
                excerpt,
            ]
        )

        tasks.append(
            {
                "sync_id": sync_id,
                "confirmed": confirmed,
                "title": title,
                "importance": importance,
                "due_hint": due,
                "source_chat": source_chat,
                "body": body,
            }
        )

    return tasks


def load_tasks_from_json(json_path):
    data = json.loads(Path(json_path).read_text(encoding="utf-8"))
    tasks = data.get("tasks", data) if isinstance(data, dict) else data
    normalized = []
    for task in tasks:
        if not task.get("title"):
            continue
        normalized.append(
            {
                "sync_id": task["sync_id"],
                "confirmed": task.get("confirmed", False),
                "title": task["title"],
                "importance": task.get("importance", "normal"),
                "due_hint": task.get("due_hint", ""),
                "due_date": task.get("due_date", task.get("due_hint", "")),
                "source_chat": task.get("source_chat", ""),
                "body": task.get("body", ""),
            }
        )
    return normalized


def load_token_cache():
    cache = msal.SerializableTokenCache()
    path = Path(TOKEN_CACHE)
    if path.exists():
        cache.deserialize(path.read_text(encoding="utf-8"))
    return cache


def save_token_cache(cache):
    if cache.has_state_changed:
        Path(TOKEN_CACHE).write_text(cache.serialize(), encoding="utf-8")


def get_access_token(client_id, allow_device_flow=True):
    cache = load_token_cache()
    app = msal.PublicClientApplication(
        client_id,
        authority=AUTHORITY,
        token_cache=cache,
        http_client=TimeoutSession(),
    )
    accounts = app.get_accounts()
    result = app.acquire_token_silent(SCOPES, account=accounts[0]) if accounts else None

    if not result:
        if not allow_device_flow:
            detail = result.get("error_description") if isinstance(result, dict) else "No cached Microsoft account session was available."
            raise RuntimeError(
                "Microsoft To Do needs interactive sign-in before this action can continue. "
                f"{detail}"
            )
        flow = app.initiate_device_flow(scopes=SCOPES)
        if "user_code" not in flow:
            raise RuntimeError(f"Could not create device flow: {flow}")
        print(flow["message"])
        result = app.acquire_token_by_device_flow(flow)

    save_token_cache(cache)

    if "access_token" not in result:
        raise RuntimeError(json.dumps(result, ensure_ascii=False, indent=2))
    return result["access_token"]


def graph_request(method, url, token, **kwargs):
    headers = kwargs.pop("headers", {})
    headers["Authorization"] = f"Bearer {token}"
    headers.setdefault("Content-Type", "application/json")
    headers.setdefault("Connection", "close")
    response = None
    for attempt in range(1, 5):
        try:
            response = requests.request(method, url, headers=headers, timeout=15, **kwargs)
            break
        except requests.RequestException:
            if attempt == 4:
                raise
            time.sleep(attempt)
    if response.status_code >= 400:
        raise RuntimeError(f"{method} {url} failed: {response.status_code} {response.text}")
    if response.status_code == 204 or not response.text:
        return None
    return response.json()


def graph_get_all(url, token):
    items = []
    while url:
        data = graph_request("GET", url, token)
        items.extend(data.get("value", []))
        url = data.get("@odata.nextLink")
    return items


def get_or_create_list(token, list_name):
    lists = graph_get_all(f"{GRAPH_BASE}/me/todo/lists", token)
    for todo_list in lists:
        if todo_list.get("displayName") == list_name:
            return todo_list
    return graph_request("POST", f"{GRAPH_BASE}/me/todo/lists", token, json={"displayName": list_name})


def existing_sync_ids(token, list_id):
    tasks = graph_get_all(f"{GRAPH_BASE}/me/todo/lists/{list_id}/tasks?$top=100", token)
    ids = set()
    pattern = re.compile(r"sync_id:\s*(wechat-[0-9a-f]+)")
    for task in tasks:
        body = task.get("body", {}) or {}
        content = body.get("content", "") or ""
        match = pattern.search(content)
        if match:
            ids.add(match.group(1))
    return ids


def create_task(token, list_id, task):
    payload = {
        "title": task["title"][:255],
        "importance": task["importance"],
        "body": {
            "contentType": "text",
            "content": task["body"],
        },
    }
    due_date = task.get("due_date") or task.get("due_hint")
    if isinstance(due_date, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", due_date):
        payload["dueDateTime"] = {
            "dateTime": due_date + "T23:59:00",
            "timeZone": "Asia/Shanghai",
        }
    return graph_request("POST", f"{GRAPH_BASE}/me/todo/lists/{list_id}/tasks", token, json=payload)


def sync_tasks(tasks, client_id, list_name):
    token = get_access_token(client_id)
    todo_list = get_or_create_list(token, list_name)
    list_id = todo_list["id"]
    seen = existing_sync_ids(token, list_id)

    created = []
    skipped = []
    for task in tasks:
        if task["sync_id"] in seen:
            skipped.append(task)
            continue
        created.append(create_task(token, list_id, task))
    return {
        "list": todo_list,
        "created_count": len(created),
        "skipped_count": len(skipped),
        "created": created,
        "skipped_sync_ids": [task["sync_id"] for task in skipped],
    }


def main():
    parser = argparse.ArgumentParser(description="Preview confirmed WeChat tasks before Microsoft To Do sync.")
    parser.add_argument("source", nargs="?", default=DEFAULT_SOURCE)
    parser.add_argument("--out", default="wechat_todo_dry_run.json")
    parser.add_argument("--include-candidates", action="store_true", help="Include unchecked candidate rows too.")
    parser.add_argument("--sync", action="store_true", help="Create tasks in Microsoft To Do.")
    parser.add_argument("--list-name", default=DEFAULT_LIST_NAME)
    parser.add_argument("--client-id", default=os.environ.get("MS_TODO_CLIENT_ID", ""))
    args = parser.parse_args()

    if args.source.lower().endswith(".json"):
        tasks = load_tasks_from_json(args.source)
    else:
        tasks = parse_tasks(args.source, include_candidates=args.include_candidates)
    Path(args.out).write_text(json.dumps(tasks, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"source: {args.source}")
    print(f"tasks selected: {len(tasks)}")
    print(f"preview: {args.out}")
    for idx, task in enumerate(tasks, 1):
        status = "confirmed" if task["confirmed"] else "candidate"
        print(f"{idx}. [{task['importance']}/{status}] {task['title']}")

    if args.sync:
        if not args.client_id:
            raise SystemExit(
                "Missing Microsoft Graph public client id. Set MS_TODO_CLIENT_ID or pass --client-id. "
                "The app needs delegated Tasks.ReadWrite permission."
            )
        result = sync_tasks(tasks, args.client_id, args.list_name)
        sync_out = Path(args.out).with_name(Path(args.out).stem + "_sync_result.json")
        sync_out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"todo list: {result['list'].get('displayName')}")
        print(f"created: {result['created_count']}")
        print(f"skipped duplicates: {result['skipped_count']}")
        print(f"sync result: {sync_out}")


if __name__ == "__main__":
    main()
