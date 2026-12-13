# RuaSecBox

> 面向**个人安全学习、授权靶场与 SRC 漏洞挖掘**的模块化安全工具箱（Web + CLI 双入口）——按「程序比人有明显优势的麻烦活」选型，当前内置敏感信息泄露审计（`leak`）与 Cookie 盲注（`sqli`）两个模块；其中 `leak` 支持纯内存多格式文档解析与「未脱敏 / 批量弱脱敏 / 待人工核验」三路分流，**该模块全程强制打码、不落盘明文**。

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask 3.x](https://img.shields.io/badge/Flask-3.x-267453)
[![CI](https://github.com/ZzkRua/RuaSecBox/actions/workflows/ci.yml/badge.svg)](https://github.com/ZzkRua/RuaSecBox/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-blue)

> [!IMPORTANT]
> **仅限明确授权的资产、授权靶场与本地自建环境，严禁对未授权目标执行任何测试。**
> - **敏感数据不落盘**：敏感信息审计模块（`leak`）的 `Finding` 不保存原始明文，界面、历史存档与导出报告一律强制打码；其余模块若产生凭据类数据，仅保留在内存与当前会话，不写入文件；
> - **合规边界**：扫描类模块（如 `leak`）强制域内白名单与独立限速，遇验证码仅留痕交由人工确认；爆破与利用类能力仅限授权靶场、SRC 范围与自建环境，对未授权目标不提供；
> - **本地安全边界**：默认仅监听 `127.0.0.1:5050`，启用 CSRF、严格 CSP 与 `textContent` 防 XSS 渲染。

---

## 为什么做 RuaSecBox

做授权资产排查、教育行业 SRC 测试和靶场练习时，最耗时间的往往不是高深思路，而是一些高频又枯燥的重复劳动——比如从层层翻页的通知公告里捞取无后缀附件、排查几十份 Excel / Word / PDF 中是否混进了未脱敏个人信息、确认某份名单到底有没有做有效打码，或者在靶场里反复手工构造几十上百次验证请求。

我不想为了这些需求把工具写成“大而全却满屏误报、连自己都讲不清细节”的扫描器，因此以 **真实痛点驱动 + 插件化克制扩展** 搭了 `RuaSecBox`：

- **外壳与业务解耦**：`web/registry.py` 的工具注册表与 Flask 蓝图是通用挂载点，新模块在 `ruasecbox/modules/` 下实现引擎、CLI 与蓝图即可接入工具箱；首个模块的基础设施（白名单 HTTP 客户端、脱敏器、报告器、异步任务管理）沉淀在 `core/` 与 `web/tasks.py`，后续模块既可直接复用，也可自带一套。
- **不堆砌未验证的重型功能**：首个模块（`leak`）保持克制，不引入重型 OCR 引擎或高误报密钥正则；遇到无法直接解析的加密/验证码下载页、扫描件 PDF、旧版 Office 或压缩包，清晰留痕归类，把 95% 的定位筛选交给工具，把最后 5% 的取证确认还给人。

---

## 界面预览

### 工具箱首页：模块化工具注册表与本地安全边界

![RuaSecBox 工具箱首页](docs/images/home.png)

### 模块一工作台 · 本地文件与目录审计

![RuaSecBox 敏感信息泄露审计工作台](docs/images/leak-workbench.png)

### 模块二工作台 · 隐私控制栏与空白配置表单

![RuaSecBox Cookie 盲注工作台](docs/images/sqli-workbench.png)

---

## 内置模块一：敏感信息泄露审计（`leak`）

| 能力维度 | 实现要点 |
| --- | --- |
| **3 类敏感字段识别** | **18 位身份证号**（区划码 + 日历生日 + GB 11643-1999 校验码，兼容常见脱敏掩码识别）<br>**银行卡号**（卡头前缀 + Luhn 模 10 校验 + 强银行卡上下文门控，过滤订单号/流水号）<br>**手机号**（合法号段 + 假号段/公开办公热线降噪；Web 端默认关闭以防官网电话刷屏，按需勾选） |
| **6 种格式纯内存解析** | 全程通过 `BytesIO` 在内存中解析 `.txt`（UTF-8 / GB18030）、`.csv`、`.html`/`.htm`（`lxml` 优先并优雅降级 `html.parser`）、`.xlsx`、`.docx`（段落+表格）与文本型 `.pdf`，**零临时文档落盘**。 |
| **主域名发现与站群穿透** | 输入裸主域名（如 `example.edu.cn`）自动探测入口；基于 `heapq` 高价值关键词优先队列 + 8 线程轻量并发池，兼容多类高校站群分页格式（如 `list_2.htm` / `list2.htm` / `下一页>>` 等，翻页不占深度配额）；通过 `Content-Disposition` 与二进制魔数穿透提取 `download.jsp`、`/viewer.html`、`/__local/` 等无后缀附件。 |
| **请求合规与稳定性保障** | `SafeHttpClient` 严格校验每一跳 `3xx` 重定向域名、按子域名（Host）独立限速（Web 上限 10 QPS，支持暂停期间热修改）、全线程共享 `CookieJar` 并自动为附件附带 `Referer`；拆分 `(3.5s, 10s)` 连接/读取超时，支持从未响应死子站与连续 502/503/504 故障主机自动熔断，附件按 **SHA-256 指纹**跳过重复解析。 |
| **零漏报与 4 页签分流** | 严禁静默丢弃：验证码拦截、0 文字疑似扫描件 PDF、超限大文档，以及未纳入正文解析的旧版 Office（`.doc/.xls/.ppt/.wps`）与压缩包（`.zip/.rar/.7z`）统一收敛进 **「待人工核验」**；<br>结果区拆为 **`未脱敏漏洞`**（支持身份证/银行卡/手机号三类分流与默认折叠）、**`已脱敏与弱脱敏`**（单来源去重 ≥50 个弱脱敏字段标橙提示 `masked_bulk`）、**`待人工核验`**（5 类筛选）与 **`抓取异常`**（4 类筛选）。 |
| **危害量化与临时存档** | 上下文切片执行全行交叉打码（±60 字符窗口）防止相邻字段泄露；按敏感类型去重计数并输出访问状态、来源页与复现路径链；每次扫描完成/终止自动将**已脱敏摘要**存入本地 `data/jobs/`（已写入 `.gitignore` 防止入库），重启或新开扫描不丢历史记录，并支持随时导出 Markdown / JSON 报告。 |

---

## 内置模块二：Cookie 盲注（`sqli`）

> **注入点当前固定为 Cookie**（如 `TrackingId`）；URL 参数注入与请求头注入暂不支持。表单默认值以 PortSwigger Web Security Academy 公开靶场为例，切换其他授权环境时按实际响应差异自行调整。

| 能力维度 | 实现要点 |
| --- | --- |
| **双判据** | 布尔（页面是否出现成功文本）/ 时间（响应耗时是否超阈值，带自动基线校准） |
| **二分法逐字符提取** | 先按 `LENGTH()` 二分猜长度，再按 `SUBSTRING()` + `ASCII()` 二分猜每字符，N 位密码约 `log₂(字符集) × N` 次请求；实测 20 位密码 142 次请求 |
| **payload 模板** | 把 F12 里的**整条 Cookie** 粘进来，在注入位置写 `{payload}`；SQL 结构由 payload 模板决定（`{condition}` 占位），MySQL / PostgreSQL 都能用 |
| **跨数据库参数** | 闭合符、注释符、`pg_sleep` 等直接写进 payload 模板，内置 MySQL 布尔与 PostgreSQL 时间两个预设 |
| **管理员定位** | 名单判定（逐个问「他是不是管理员」）+ UNION 拖库（一次拉数据、标可疑线索），结果只保留在内存 |
| **异常与限速** | 单次请求失败自动重试、可配请求间隔防 WAF、超时与重试次数均可调 |
| **双入口** | CLI `ruasecbox sqli run` / `names` 与 Web 工作台共用同一套引擎 |

---

## 快速开始

### 环境要求

- Python **3.10+**（已在 Python 3.13 / Ubuntu 3.12 CI 下验证通过）

### 方式一：本地 Web 工作台（推荐）

- **Windows 一键启动**：下载项目后直接双击根目录 [start.bat](start.bat)，脚本会自动检查依赖并在 `127.0.0.1:5050` 打开浏览器工作台。
- **命令行启动**：

```powershell
git clone https://github.com/ZzkRua/RuaSecBox.git
cd RuaSecBox
python -m pip install -r requirements.txt
python -B -m ruasecbox web
```

### 方式二：命令行 CLI 模式

```powershell
# 1. 校验单条候选字符串（仅输出脱敏结果，并区分原文是否已脱敏）
python -B -m ruasecbox leak check 610102********1234

# 2. 扫描本地文件或目录，导出 Markdown 报告
python -B -m ruasecbox leak local D:\MyDocs\公示附件 --format markdown --output report.md

# 3. 扫描授权公开域名或指定入口，限速并输出 JSON
python -B -m ruasecbox leak url example.edu.cn --allow-subdomains --depth 3 --max-pages 80 --qps 2 --format json --output result.json

# 4. Cookie 盲注提取（仅限授权靶场与自建环境）
python -B -m ruasecbox sqli run --url "https://xxx.web-security-academy.net/filter?category=Gifts" --cookie-template "TrackingId=abc123{payload}; session=xyz"
```

### 运行自动化测试

```powershell
python -B -m unittest discover -s tests -v
```

<details>
<summary>展开查看：Linux / macOS 启动方式与可选环境变量</summary>

### Linux / macOS 启动

```bash
git clone https://github.com/ZzkRua/RuaSecBox.git
cd RuaSecBox
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -B -m ruasecbox web --port 5050
```

### 常用可选环境变量

- `RUASECBOX_SECRET`：Flask Session 签名密钥；未设置时每次启动自动生成临时随机密钥，仅绑定本机回环 `127.0.0.1`。
- 本地脱敏扫描存档目录默认位于 `data/jobs/`（最多保留最近 20 次任务，已在 `.gitignore` 中排除），可直接在界面点击「清空历史」一键清除。

</details>

---

## 目录结构

```text
RuaSecBox/
├── start.bat                      # Windows 一键启动脚本（UTF-8 CRLF + 依赖检查）
├── pyproject.toml                 # 包元数据与 ruasecbox CLI 入口定义
├── requirements.txt               # 运行依赖清单（flask / requests / bs4 / openpyxl / python-docx / pypdf）
├── .github/workflows/ci.yml       # GitHub Actions 自动化单测与 CLI 冒烟检查
├── docs/images/                   # 首页、模块一与模块二空白工作台预览
├── ruasecbox/
│   ├── cli.py                     # 顶层 CLI 分发器（web / leak / sqli ...）
│   ├── core/                      # 首个模块的基础设施（后续模块按需抽取复用）
│   │   ├── models.py              # Finding / SourceReport / ScanResult（零明文字段）
│   │   ├── redactor.py            # 强制打码脱敏器
│   │   ├── http_client.py         # SafeHttpClient（白名单锁域、每跳拦截、按 Host 限速、共享 CookieJar）
│   │   └── reporter.py            # 终端 / Markdown / JSON 去重危害报告生成
│   ├── web/                       # 插件化本地 Web 工具箱外壳
│   │   ├── __init__.py            # Flask 应用工厂、CSRF、CSP 与安全响应头
│   │   ├── registry.py            # ToolMeta / ToolRegistry 动态工具注册表
│   │   ├── tasks.py               # 异步任务池、O(1) 增量快照、暂停热调速与脱敏历史存档
│   │   ├── templates/             # Jinja2 模板（严禁内联脚本与内联样式）
│   │   └── static/                # 翠绿主题样式与纯 textContent DOM 渲染脚本
│   └── modules/
│       ├── leak/                  # 模块一：敏感信息泄露审计
│       │   ├── validators.py      # 身份证 / 银行卡 / 手机号校验与掩码识别
│       │   ├── detector.py        # 3 类敏感字段识别 + ±60 字符交叉脱敏切片
│       │   ├── parsers.py         # 6 种格式纯内存解析 + 二进制魔数识别
│       │   ├── scanner.py         # 字节流与本地文件/目录扫描
│       │   ├── web_scanner.py     # 主域名发现 / 站群穿透 / 无后缀附件提取
│       │   ├── cli.py             # leak check / local / url 子命令
│       │   └── web.py             # /tools/leak/* 蓝图
│       └── sqli/                  # 模块二：Cookie 盲注（布尔/时间 + 管理员定位）
│           ├── engine.py          # 二分引擎（ask / get_length / get_char）
│           ├── names.py           # 管理员名单逐条判定
│           ├── union.py           # UNION 拖库解析与线索标注
│           ├── cli.py             # ruasecbox sqli run / names 子命令
│           └── web.py             # /tools/sqli/* 蓝图
└── tests/                         # 70 项单元测试、会话隔离测试与本地模拟站测试（全合成样本）
```

---

## 迭代路线

- **v0.1.0（首版发布）**：完成 `RuaSecBox` 插件化核心骨架与模块一 **`leak`（敏感信息泄露审计）**；打通主域名优先发现、8 线程并发按 Host 限速、死主机与 502/503/504 熔断、多类站群分页穿透、SHA-256 附件去重、4 页签分流过滤与默认折叠展示、批量弱脱敏高亮、5 类人工核验线索闭环及脱敏历史临时存档（43 项测试全部通过）。
- **v0.2.0（2026-12-11）**：新增模块二 `sqli`，明确审计类模块强制打码与利用类模块仅存内存的分层边界，CLI 与 Web 双入口协同。
- **v0.2.1（2026-12-13）**：统一首页、导航和工作台样式，修复部分勾选时相邻字段的上下文脱敏问题；模块二加入时间判据和管理员定位；网页任务按会话隔离，历史列表只返回摘要，支持遮挡敏感内容与清除本会话记录（70 项测试全部通过）。
- **后续方向**：继续遵循真实痛点驱动原则，在后续的学习、靶场练习与 SRC 挖掘中按需接入新模块（挂载于 `ruasecbox/modules/` 并注册至 `ToolRegistry`）。

---

## 许可与免责声明

本项目基于 [MIT License](LICENSE) 开源，仅用于合法授权的安全评估、授权靶场练习、SRC 漏洞挖掘与安全工程学习。**使用本工具对任何目标系统进行测试前，请务必确认已取得目标所有方的书面授权，并对工具输出的所有报告与操作行为承担全部责任。**
