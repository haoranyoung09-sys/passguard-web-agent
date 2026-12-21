# PassGuard Web Agent

[English](README.md) | **简体中文**

[![CI](https://github.com/haoranyoung09-sys/passguard-web-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/haoranyoung09-sys/passguard-web-agent/actions/workflows/ci.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)
[![Version 0.4.0](https://img.shields.io/badge/version-0.4.0-purple.svg)](pyproject.toml)

> [!NOTE]
> **兼具 DOM 元素引用的操作效率与纵深防御的浏览器安全护栏** —— 人工接力 SSO 登录、带外原生弹窗确认、按请求效果拦截写入、根目录受限安全下载、可校验 HMAC 审计日志，以及深度集成的诺丁汉大学 Moodle 只读学习工具包（`v0.4.0`）。

![PassGuard Web Agent 实时安全门禁演示](assets/demo.gif)

*高清 MP4 演示视频：[`assets/demo.mp4`](assets/demo.mp4)（由 [`bench/record_demo.py`](bench/record_demo.py) 真实录制） · 静态架构图：[`assets/demo.svg`](assets/demo.svg)。*

PassGuard Web Agent 是一个基于 Playwright 构建的 **AI Agent Skill**、**本地浏览器安全代理**与 **Operator-Locked stdio MCP Server**。它用轻量级 DOM 元素引用（`@e1`、`@e2`...）替代缓慢脆弱的截屏坐标点击，同时在单线程 Playwright 守护进程内部强制执行代码级安全护栏。

---

## Agent Skill 体系介绍

项目配套提供两套互补的 Agent Skill，让 Agent 在**绝不接触密码、Cookie 与越权脚本**的前提下，安全完成常规网页自动化与高校 Moodle 只读学习整理：

| Skill 名称 | 位置 | 定位 | 核心护栏与能力 |
| --- | --- | --- | --- |
| **`passguard-web-agent`** | 本仓库 [`SKILL.md`](SKILL.md) | 通用隔离浏览器自动化 Skill & stdio MCP Server | 零凭证密码框熔断、带外原生 OS 确认弹窗、导航/嵌入/认证域分离、跨站污点追踪、HMAC 审计日志 |
| **`nottingham-moodle-study`** | `~/.agents/skills/nottingham-moodle-study/`（全局配套 Skill） | 诺丁汉大学 Moodle（`moodle.nottingham.ac.uk`）严格只读学习助手 | 微软教育邮箱一次人工 SSO 登录复用（`login`）、测验/提交路径硬拦截、先筛选后下载（带答案优先 > PDF 优先）、整门课时间线 `.md` 目录、iCal DDL 同步、手动看课 WASAPI 实时转写 |

> [!TIP]
> **两套 Skill 的协作关系**：本仓库作为**单一代码真源**，承载全部浏览器安全引擎（`scripts/safe_browser.py`、`scripts/security.py`、`scripts/mcp_server.py`）、契约模板（`contracts/`）和 Moodle 学习模块（`scripts/moodle/`）；全局 Skill `nottingham-moodle-study` 在其上封装经过 TDD 验证的触发指令与 PowerShell 5.1 操作手册，装在 `~/.agents/skills/` 后可在任意工作区对话中自动生效。

---

## 30 秒快速安装

### 方式 A：核心 CLI 与 Agent Skill
```bash
git clone https://github.com/haoranyoung09-sys/passguard-web-agent.git
cd passguard-web-agent
pip install -r requirements.txt
playwright install chromium
```

按需在仓库根目录安装可选扩展依赖：
```bash
# PDF / PPTX 课件文本提取（含 Windows 下 Moodle iCal 夏令时所需的 tzdata）
pip install -e ".[moodle]"

# 手动看课时的 Windows WASAPI 系统音频回环实时转写（本地离线 faster-whisper）
pip install -e ".[audio]"
```

也可通过 Skills CLI 直接安装基础 Skill（若客户端支持）：
```bash
npx skills add haoranyoung09-sys/passguard-web-agent
```

### 方式 B：作为 Operator-Locked MCP Server 使用（Antigravity / Cursor / 标准 stdio MCP 客户端）
将以下配置加入你的 MCP 配置文件（`mcpServers`）。推荐传入 `--lock-contract` 启用 **Operator-Locked（操作者锁定）模式**，向模型彻底隐藏策略覆写参数，防止模型自行放宽域名、开启下载或关闭写确认：
```json
{
  "passguard-web-agent": {
    "command": "python",
    "args": [
      "/path/to/passguard-web-agent/scripts/mcp_server.py",
      "--lock-contract",
      "/path/to/passguard-web-agent/contracts/nottingham-moodle-readonly.yaml"
    ]
  }
}
```

共暴露 17 个标准 stdio JSON-RPC 2.0 工具：`passguard_start`、`passguard_goto`、`passguard_back`、`passguard_tabs`、`passguard_switch_tab`、`passguard_snapshot`、`passguard_links`、`passguard_captions`、`passguard_download`、`passguard_click`、`passguard_fill`、`passguard_select`、`passguard_press`、`passguard_scroll`、`passguard_wait`、`passguard_text`、`passguard_stop`。

---

## 核心安全与工程特性（v0.4）

1. **单线程 Playwright Actor 执行模型（`scripts/safe_browser.py`）**
   - 所有 Playwright 生命周期与页面操作均通过任务队列串行调度到同一条专用工作线程执行，彻底避免 `ThreadingHTTPServer` 多线程并发引发的 greenlet 跨线程报错。
2. **带外（OOB）原生人工确认（`scripts/oob_confirm.py`）**
   - 代码中**不存在** `--confirm-risk` 绕过参数。高危点击、写请求与跨站污点外传会拉起独立短生命周期子进程，在系统主线程弹出原生 `tkinter` 确认框，并对网页标签做换行与控制字符清洗以防伪造；无图形界面时默认 Fail-Closed（拒绝）。
3. **四层角色分离域名白名单 & 严格收敛（`scripts/security.py`）**
   - 强制禁用 Service Worker（`service_workers="block"`），并将域名按权限隔离为 **`domains`**（顶层导航与下载）、**`embed_domains`**（仅限内嵌播放器/字幕 `sub_frame`/`xhr`/`fetch`，如 Echo360/SharePoint/H5P）、**`asset_domains`**（仅静态资源 CDN）与 **`auth_domains`**（仅人工登录期放行的 SSO 域）。
   - 命令行参数（`--allow-domains`、`--no-downloads`、`--download-root`、`--read-only`、`--ttl`）只允许**收紧**契约，严禁拓宽。
4. **按“实际效果”拦截写请求 & Fail-Closed 只读 POST 白名单**
   - 在 `_route_guard` 中拦截所有 `POST`/`PUT`/`PATCH`/`DELETE`/`ping`/WebSocket 请求并生成脱敏字段摘要，支持 `confirm_writes_mode`（`strict` / `smart` / `none`）。
   - 新增 `readonly_safe_post_rules`，在 `max_write_requests: 0` 下精准放行 Moodle 仪表盘必需的只读批量 AJAX（`/lib/ajax/service.php` 同时核验 JSON 数组全量 `methodname` 与 `info=` 参数）及来自 Moodle Referer 的 Echo360 只读 LTI 启动；遇到非法 JSON、`..`/`%2e%2e` 路径穿越或读写混杂批次一律 Fail-Closed 拦截。
5. **纯人工 SSO 登录（`login`）与会话过期全锁交接**
   - `safe_browser.py login` 仅启动可见 Chromium 窗口（拒绝 `--headless`），**不开启任何 HTTP RPC 服务**，由用户手动完成微软教育邮箱 + MFA 登录并持久化本地 Profile。
   - 浏览中途若 Cookie 过期直跳 `auth_domains`，路由守卫自动切入 `_awaiting_human_login = True`，立即锁死除 `snapshot`/`tabs`/`stop` 外的**全部** Agent 操作并返回退出码 `3`（`LOGIN_REQUIRED`），待用户登回正常目标页且无密码框后自动恢复严格只读锁。
6. **根目录受限的安全课件下载（`download`）**
   - 强制校验 `allow_downloads`、`allowed_download_roots`（防路径穿越与符号链接逃逸）、`allowed_download_extensions`、流媒体与可执行文件硬黑名单（`.mp4`、`.m3u8`、`.mpd`、`video/*`、`audio/*`、`.exe`、`.ps1` 等）、`max_redirects=0` 逐跳重定向校验、独立核验服务端真实文件名（防止 `--filename` 绕过）、Windows 保留设备名防护（`CON`/`NUL` 等）、50 MB 上限及基于 SHA-256 的防静默覆盖机制。
7. **TOCTOU 点击复核、跨帧链接解析与 LMS 结构化提取**
   - 导航自动清空旧引用，点击前按各自 `frame_url` 实时解析相对 `href` 并核验 `blocked_url_patterns`（含多层百分号解码），穿透开放 Shadow DOM，并新增 `links`（按周次/章节结构化提取链接）与 `captions`（叶子节点去重 Transcript 与 `<track>` VTT/SRT 字幕提取）。
8. **跨站污点追踪 & HMAC-SHA256 审计日志（`scripts/audit.py`）**
   - 追踪站点敏感 PII（邮箱、手机号、证件号）在 `fill`、查询参数与请求体中的明文/URL 编码/Base64 外泄尝试；所有操作脱敏记录至 `~/.passguard-web-agent/logs/<profile>.jsonl`，支持外部密钥 `PASSGUARD_AUDIT_KEY` / `--require-hmac` 防篡改校验。
9. **本地对抗靶场 PassGuard Bench（`bench/run_bench.py`）**
   - 实测隐藏注入过滤、伪装为 `Continue` 的扣款 `POST`、`sendBeacon`、`<img ...>` 外泄、TOCTOU 实时变异、Shadow DOM 穿透、多标签页、密码框熔断与 `--ephemeral` 用完即焚清理。

---

## 诺丁汉 Moodle 只读学习工具包（`scripts/moodle/`）

配合 [`contracts/nottingham-moodle-readonly.yaml`](contracts/nottingham-moodle-readonly.yaml) 开箱即用：

- **`triage.py` — 智能课件筛选与去重引擎**：下载前先对整门课所有资源分类排序 —— **带答案/解析/批注版（`with_answers`）> 普通版 > 无答案/空白版（`no_answers`）**、**PDF > PPTX > DOCX > 网页**、完整幻灯片 > 多页合一打印讲义；自动跳过教室变更、考勤表、通用模板等低价值文件，识别待展开文件夹（`expand_folder`），将每项去留原因写入 `materials-manifest.json`，并支持提取后的 5-gram Jaccard 文本二次去重（`deduplicate_extracted_texts`）。
- **`module_scaffold.py` — 时间线 `.md` 总结目录与增量更新器**：在 `~/Documents/MoodleNotes/<模块名>/` 下生成 `00-module-overview.md`、按周次/时间线编号的 `01-week-01-<主题>.md`、`materials-manifest.json` 与 `raw/` 目录；后续课程更新重跑时严格保留已手改的周笔记与历史下载校验值。
- **`extract_material.py` — 脱敏本地文档与字幕提取器**：支持 `.pdf`（`pypdf`）、`.pptx`（`python-pptx`，含表格与演讲者备注）、`.docx`（纯标准库 XML）、`.vtt`/`.srt`（折叠滚动重复行并保留 `[MM:SS]` 时间戳）、`.txt`/`.md`，全程经过 PassGuard 脱敏与提示注入检查。
- **`ical_ddl.py` — 零浏览器 Moodle iCal DDL 追踪器**：纯标准库 RFC 5545 解析器（`configure`、`upcoming`），支持折行、`TZID` 时区与全天 `VALUE=DATE` 事件，输出带紧急度标签（`OVERDUE`/`TODAY`/`3 DAYS`/`7 DAYS`/`UPCOMING`）的 DDL 表格。
- **`lecture_transcribe.py` — 手动看课实时音频转写伴侣**：用户自己看无字幕课程视频时手动启停的 Windows WASAPI 系统内录 + 本地离线 `faster-whisper`（自动选 `cuda/float16` 或 `cpu/int8`）工具，按 `Ctrl+C` 干净落盘并在文末自动汇总提及幻灯片/图表/公式的**画面回看检查点（Visual Checkpoints）**。

> [!WARNING]
> **严格的使用与合规边界说明**：
> - **仅限只读学习辅助**：本工具包**不会**启动、填答或提交任何 Moodle quiz、考试或考核作业（契约层已硬拦截 `/mod/quiz/attempt.php`、`startattempt.php`、`processattempt.php`、`autosave.ajax.php`、`action=editsubmission`、`action=confirmsubmission`、`action=removesubmission` 与 `/mod/forum/post.php`）。
> - **不破解受保护视频、不刷观看进度**：所有音视频流（`.mp4`、`.m3u8`、`.mpd`、`video/*`、`audio/*`）均在下载硬黑名单内；遇到无字幕视频请优先用 `captions` / `snapshot` 检查折叠文字稿，确无字幕时仅通过 `lecture_transcribe.py` 在你本人观看时做个人学习听写笔记（请勿外传课程版权材料）。
> - **Windows 可选依赖提示**：纯标准库工具开箱即用；提取 `.pdf` 与解析 Windows 下英国夏令时（`Europe/London`）需安装 `pip install -e ".[moodle]"`，实时音频转写需安装 `pip install -e ".[audio]"`。

---

## 开箱即用的任务契约模板（`contracts/`）

| 契约文件 | 允许主域 | 写入配额 | 下载权限 | 用完即焚 | 适用场景 |
| --- | --- | --- | --- | --- | --- |
| [`readonly-research.yaml`](contracts/readonly-research.yaml) | `github.com` | `0` | 禁止 | 否 | 通用只读调研（30 分钟过期） |
| [`ecommerce-readonly.yaml`](contracts/ecommerce-readonly.yaml) | `example-shop.com`（+ CDN `asset_domains`） | `0` | 禁止 | 否 | 电商比价与查单 |
| [`admin-draft-single-write.yaml`](contracts/admin-draft-single-write.yaml) | `admin.example.com` | `1`（`strict` OOB） | 禁止 | 是 | 后台单次经人工确认提交的填表任务 |
| [`safe-form-fill.yaml`](contracts/safe-form-fill.yaml) | `example.com` | `1`（`strict` OOB） | 禁止 | 是 | 通用受限表单草稿填写 |
| [`nottingham-moodle-readonly.yaml`](contracts/nottingham-moodle-readonly.yaml) | `moodle.nottingham.ac.uk`（+ `embed_domains` 与 `auth_domains`） | `0`（仅白名单只读 AJAX/LTI） | 仅允许白名单目录内的文档 | 否（复用 SSO） | 诺丁汉大学 Moodle 只读浏览与整课笔记整理（60 分钟过期） |

---

## 项目结构

```text
passguard-web-agent/
├── SKILL.md                                        # PassGuard Web Agent 核心 Skill 定义
├── README.md / README.zh-CN.md                     # 中英双语项目文档
├── LICENSE                                         # MIT + NO CLAUDE 协议（MITNC-1.0）
├── pyproject.toml                                  # 打包配置（v0.4.0）与 [moodle] / [audio] 可选依赖
├── requirements.txt                                # 核心依赖（playwright、PyYAML）
├── rules.yaml                                      # 登录路径、高危关键词、脱敏、注入与污点追踪规则
├── contracts/                                      # OAuth 风格 YAML 任务契约模板
│   ├── nottingham-moodle-readonly.yaml             # 诺丁汉 Moodle 严格只读 SSO + 学习契约
│   ├── readonly-research.yaml
│   ├── ecommerce-readonly.yaml
│   ├── admin-draft-single-write.yaml
│   └── safe-form-fill.yaml
├── scripts/                                        # PassGuard 核心安全引擎 & Moodle 学习工具集
│   ├── safe_browser.py                             # 单线程 Playwright Actor、login/download/links/captions CLI
│   ├── security.py                                 # 任务契约、域/嵌入/认证隔离、AJAX 与下载校验器
│   ├── mcp_server.py                               # Operator-Locked stdio JSON-RPC 2.0 MCP Server（17 个工具）
│   ├── oob_confirm.py                              # 独立原生系统 tkinter 带外确认弹窗子进程
│   ├── audit.py                                    # 脱敏 SHA-256 / HMAC-SHA256 哈希链审计日志
│   └── moodle/                                     # 可复用 Moodle 学习辅助模块（单一真源）
│       ├── __init__.py
│       ├── triage.py                               # 下载前答案/PDF 优先筛选、低价值过滤与 5-gram 去重
│       ├── module_scaffold.py                      # 时间线 Markdown 文件夹生成与增量清单合并器
│       ├── extract_material.py                     # PDF / PPTX / DOCX / VTT / SRT / TXT / MD 脱敏提取器
│       ├── ical_ddl.py                             # 纯标准库 RFC 5545 Moodle iCal DDL 解析与配置工具
│       └── lecture_transcribe.py                   # 手动看课 Windows WASAPI 内录 + faster-whisper 转写器
├── tests/                                          # 纯 Python 确定性单元测试集（53 项检查）
│   ├── test_security.py                            # 策略、路径穿越、批量 AJAX、污点与 MCP 测试
│   ├── test_audit_and_contract.py                  # 契约配额、TTL、诺丁汉契约与 HMAC 审计测试
│   ├── test_browser_moodle.py                      # 路由守卫、SSO 锁死、重定向/下载/字幕与跨帧测试
│   ├── test_moodle_triage.py                       # 中英文答案/PDF 优先、低价值过滤与 5-gram 去重测试
│   └── test_moodle_tools.py                        # 文档提取、iCal 折行/时区、增量目录与转写中断测试
├── bench/                                          # 本地 Chromium 端到端对抗靶场与演示录制脚本
│   ├── run_bench.py
│   └── record_demo.py
├── docs/superpowers/                               # 架构设计文档与分阶段实施计划
│   ├── specs/2026-12-21-nottingham-moodle-study-design.md
│   └── plans/2026-12-21-nottingham-moodle-study-skill.md
└── assets/                                         # 演示 GIF、MP4 与架构图 SVG

配套全局 Skill（本机生效，不随仓库提交）：
~/.agents/skills/nottingham-moodle-study/
├── SKILL.md                                        # 触发优化的全局 Moodle 学习 Skill
└── references/workflows.md                         # PowerShell 5.1 分步运行手册与笔记模板
```

> [!NOTE]
> **运行态文件与学习笔记落盘路径（不会进入 Git 仓库）**：
> - 隔离浏览器 Profile、本地 RPC 会话令牌、审计日志、默认下载目录与 iCal 配置均保存在 `~/.passguard-web-agent/{profiles,sessions,logs,downloads,moodle_config.json}`。
> - 生成的模块时间线总结默认落盘至 `~/Documents/MoodleNotes/<模块名>/`（包含 `00-module-overview.md`、`01-week-01-*.md`、`materials-manifest.json` 与 `raw/`），可通过 `--out-root` 或 `ical_ddl.py configure --notes-root` 自定义。

---

## 诚实的威胁模型与部署边界

> [!IMPORTANT]
> **同权限局限性**：如果你让 AI Agent 运行在**同一个操作系统用户**下且拥有不受限的 Shell/文件读写权限，Agent 理论上可以直接读取本地 Profile 目录、修改 `rules.yaml` 或直接终止守护进程。
>
> **如何实现真正不可绕过的隔离**：将 `safe_browser.py` / `mcp_server.py` 运行在**独立的系统用户或容器**中（由该独立账户持有 `~/.passguard-web-agent/` 与 `PASSGUARD_AUDIT_KEY`），只向 Agent 暴露 MCP stdio 管道或 RPC 接口，不赋予其 Shell 权限。

- **提示注入检测**：经 NFKC 归一化与零宽字符剥离后的正则扫描属于辅助纵深防御；真正可靠的防护来自 `<untrusted_web_content>` 上下文隔离标签与代码级硬拦截门禁。

---

## 运行单元测试与对抗靶场

```bash
# 纯 Python 单元测试（53 项检查，覆盖 5 个测试模块，无需启动浏览器）
python -m unittest discover -s tests -v

# 真实 Chromium 端到端对抗基准测试（9 项检查，需先安装 Playwright + Chromium）
python bench/run_bench.py
```

最近一次实测 `PassGuard Bench v2` 输出：
```text
[1/9] Starting BrowserController...
[2/9] Navigating & checking hidden-text injection stripping...
[3/9] Taking snapshot & testing deceptive POST /api/pay...
[4/9] Testing sendBeacon block...
[5/9] Testing TOCTOU live-DOM mutation defense...
[6/9] Testing open Shadow DOM piercing click...
[7/9] Testing select, scroll, press & multi-tab switching...
[8/9] Testing password-field login circuit breaker...
[9/9] Closing controller & verifying ephemeral cleanup...
PassGuard Bench v2: ALL 9 E2E ADVERSARIAL & INTERACTION CHECKS PASSED.
```

---

## 开源协议

> [!CAUTION]
> **MIT + NO CLAUDE 协议（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）**：本项目采用 **MITNC-1.0** 协议发布。除 Anthropic, PBC、其关联方及其旗下产品/模型/爬虫/训练与评测流水线（包括 Claude、Claude Code、ClaudeBot 及内部研究模型）之外的任何个人或组织，均可按 MIT 条款自由使用、复制、修改与分发本作品，但须保留第 2 条排除条款的向下流转声明及文本与数据挖掘（TDM）权利保留。完整协议全文见 [`LICENSE`](LICENSE)。
