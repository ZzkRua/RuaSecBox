# RuaSecBox

> 面向授权安全审计的模块化 Web 安全工具箱（Web + CLI 双入口）——首版内置敏感信息泄露审计模块，支持纯内存多格式文档解析与「未脱敏 / 批量弱脱敏 / 待人工核验」三路分流，全程强制打码零明文落盘。

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask 3.x](https://img.shields.io/badge/Flask-3.x-267453)
[![CI](https://github.com/ZzkRua/RuaSecBox/actions/workflows/ci.yml/badge.svg)](https://github.com/ZzkRua/RuaSecBox/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-blue)

> [!IMPORTANT]
> **仅限明确授权的资产审计与本地文档核查，严禁扫描未授权目标。**
> - **零明文设计**：`Finding` 不保存原始明文，界面、本地历史存档及导出报告一律强制打码；
> - **严守合规红线**：强制域内白名单与独立限速，遇验证码仅留痕交由人工确认，绝不提供绕过或爆破能力；
> - **本地安全边界**：默认仅监听 `127.0.0.1:5050`，启用 CSRF、严格 CSP 与 `textContent` 防 XSS 渲染。

---

## 为什么做 RuaSecBox

做授权资产排查和教育行业 SRC 测试时，最耗时间的往往不是高深漏洞，而是一些高频又枯燥的重复劳动——比如从层层翻页的通知公告里捞取无后缀附件、排查几十份 Excel / Word / PDF 中是否混进了未脱敏个人信息，或者确认某份名单到底有没有做有效打码。

我不想为了这些需求把工具写成“大而全却满屏误报、连自己都讲不清细节”的扫描器，因此以 **真实痛点驱动 + 插件化克制扩展** 搭了 `RuaSecBox`：

- **公共底座与业务解耦**：域内白名单 HTTP 客户端（`SafeHttpClient`）、强制脱敏器（`redactor`）、多格式报告器（`reporter`）和异步任务与持久历史管理（`tasks`）全部沉淀在 `core/` 与 `web/`；新需求只需在 `ruasecbox/modules/` 下新增插件即可自动接入工具箱。
- **不堆砌未验证的重型功能**：当前保持克制，不引入重型 OCR 引擎或高误报密钥正则；遇到无法直接解析的加密/验证码下载页、扫描件 PDF、旧版 Office 或压缩包，清晰留痕归类，把 95% 的定位筛选交给工具，把最后 5% 的取证确认还给人。

---

## 界面预览

### 工具箱首页：模块化工具注册表与本地安全边界

![RuaSecBox 工具箱首页](docs/images/home.png)

### 模块一工作台：本地扫描、去重危害量化、三类分流过滤与默认折叠展示

![RuaSecBox 敏感信息泄露审计工作台](docs/images/leak-workbench.png)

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
├── docs/images/                   # README 预览截图（全合成测试数据）
├── ruasecbox/
│   ├── cli.py                     # 顶层 CLI 分发器（web / leak ...）
│   ├── core/                      # 公共核心层（未来新模块直接复用）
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
│       └── leak/                  # 模块一：敏感信息泄露审计（引擎 / CLI / Web 蓝图）
└── tests/                         # 43 项单元测试与本地模拟站端到端测试（全合成样本）
```

---

## 迭代路线

- **v0.1.0（当前首版发布）**：完成 `RuaSecBox` 插件化核心骨架与模块一 **`leak`（敏感信息泄露审计）**；打通主域名优先发现、8 线程并发按 Host 限速、死主机与 502/503/504 熔断、多类站群分页穿透、SHA-256 附件去重、4 页签分流过滤与默认折叠展示、批量弱脱敏高亮、5 类人工核验线索闭环及脱敏历史临时存档（43 项测试全部通过）。
- **后续方向**：继续遵循真实痛点驱动原则，在后续授权审计中按需接入新模块（挂载于 `ruasecbox/modules/` 并注册至 `ToolRegistry`）。

---

## 许可与免责声明

本项目基于 [MIT License](LICENSE) 开源，仅用于合法授权的安全评估、公开信息脱敏核查与安全工程学习。**使用本工具对任何目标系统进行测试前，请务必确认已取得目标所有方的书面授权，并对工具输出的所有报告与操作行为承担全部责任。**
