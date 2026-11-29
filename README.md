# Watchdog

Watchdog 是一个本地优先的 Windows 桌面工具：读取用户自己导出的微信聊天数据库，使用 OpenAI 兼容模型筛选真正待办事项，先生成可复核结果，再按需同步到 Microsoft To Do。

当前公开源码版本：`v1.6`

## 核心能力

- 从指定日期或日期区间读取本地微信聊天记录。
- 使用规则与 AI 联合过滤闲聊、情绪表达、客套回复、群噪声和已完成事项。
- 对模糊消息自动扩大上下文，再判断任务含义、责任对象、可信度和截止日期。
- 先生成候选、复核和结构化结果；只有确认任务才会写入 To Do。
- 本地 SQLite 任务数据库保存聊天依据、可信度、进度、完成日期、人工复核记录和 To Do 映射。
- 图形界面支持日期、可信度、进度和状态筛选；支持任务编辑、删除、完成和手动同步。
- 任务删除会保留本地删除标记，避免下次扫描或读取 To Do 时重复出现。
- 后台常驻支持每日或每周扫描；登录自启仅启动本地后台程序。

## 隐私与使用边界

- 本仓库**不包含**聊天记录、微信数据库、密钥、AI Key、Microsoft 登录缓存、任务数据库或运行日志。
- 仅处理你有权访问的本地聊天数据，并自行确认微信数据导出、数据处理和 AI 服务使用符合适用法律、平台规则与对话对象隐私约定。
- API Key、微信数据库密钥和 Microsoft 登录缓存只保存在本机运行目录；不要提交或上传它们。
- 建议使用 [WeFlow Releases](https://github.com/334456777/WeFlow/releases) 等你信任的工具导出微信数据库密钥；请自行核验导出工具的来源和权限。

## 系统要求

- Windows 10/11
- Python 3.11 或更高版本
- 本地微信聊天数据目录（通常包含 `Msg` 或 `db_storage`）及对应数据库密钥
- OpenAI 兼容 API（例如 DeepSeek）
- 可选：Microsoft To Do 与自行注册的 Microsoft Entra 公共客户端应用

## 安装

```powershell
git clone https://github.com/ceiling0518/Watchdog.git
cd watchdog
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python .\watchdog.py
```

首次打开时设置管理页面访问密码。随后在“连接与 AI”页完成：

1. 选择微信账号目录，而不是上级 `xwechat_files` 目录。
2. 输入 64 位十六进制微信数据库密钥。
3. 填写 OpenAI 兼容 API 地址、模型名称和 API Key。
4. 如需同步 To Do，填写自己的 Microsoft Entra 应用 Client ID 和 To Do 列表名称。
5. 点击“检查配置”，通过后再执行扫描。

默认核心目录已配置为仓库内的 `core`，无需再指向旧版本目录。

## 配置大模型识别待办

在 Watchdog 的「连接与 AI」页面填写 OpenAI 兼容服务的 **AI Base URL、AI 模型名称和 AI API Key**，保存后先运行一次「按范围扫描并生成复核」。如果使用 DeepSeek，Base URL 可填 `https://api.deepseek.com`，模型名称以服务商为你的账号提供的模型 ID 为准。

扫描时，关键词先筛出候选消息，接着大模型结合聊天上下文判断是否有具体、尚未完成的行动，识别责任对象和截止日期，并将闲聊、客套和已完成回执筛掉。证据不足的条目会留在复核结果里。建议先查看复核清单，再决定是否同步到 Microsoft To Do。

配置在线模型后，候选消息及其相关上下文会发送给所选模型服务商用于判断。

## To Do 连接

Watchdog 通过 Microsoft Graph 的设备代码授权访问 `Tasks.ReadWrite`。请在 Microsoft Entra 管理中心创建或使用一个公共客户端应用，并把 Client ID 填入图形界面。首次读取或同步时按设备代码提示完成登录；令牌缓存只保存在本机 `core/.ms_todo_token_cache.json`，已被 `.gitignore` 排除。

手动“读取 To Do 列表”和“手动同步到 To Do”采用增量批量请求：只创建、更新、完成或删除发生变化的任务，并保留失败项供下一次重试。

## 复核输出

每次扫描在 `outputs/` 中生成：

- `wechat_ai_todo_*_candidates.json`：规则初筛候选。
- `wechat_ai_todo_*_curated.json`：AI 复核后的结构化结果。
- `wechat_ai_todo_*_review.md`：便于人工阅读的复核清单。
- `wechat_ai_todo_*_records.json`：本次扫描使用的本地聊天记录导出，敏感且默认忽略。

建议先阅读 `review.md` 或数据库中的证据与可信度，再同步到 Microsoft To Do。

## 项目结构

```text
watchdog.py                # V1.6 图形界面与后台常驻程序
core/
  extract_wechat_tasks.py  # 本地微信数据库读取与解密
  wechat_ai_todo.py        # 候选提取、AI 复核、审阅输出
  sync_wechat_todo.py      # Microsoft To Do Graph 同步
config.example.json        # 不含任何真实凭据的示例配置
```

## 版本记录

### V1.6

- 任务数据库操作栏固定显示，非最大化窗口也可编辑、删除和同步。
- 增加聊天日期、截止日期、完成日期筛选及 `completed_at` 完成时间。
- 长任务列表增加横向、纵向滚动条。
- To Do 手动同步采用增量批量请求，并对 TLS 波动使用重试与 IPv4 优先策略。
- 微信数据库密钥输入框下增加 WeFlow 等导出工具提示。

## 许可

本项目采用保留所有权利的源码可见许可，详见 [LICENSE](LICENSE)。商业使用、再分发或生产部署请先取得著作权人书面授权。
