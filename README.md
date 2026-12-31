# gemini-tailscale-local-mcp

使用 **零依赖本地 Streamable HTTP MCP 服务 + Tailscale Funnel 免费永久 HTTPS 域名**，将网页版 / 桌面版 **Google Gemini（Connected Apps → `+ Custom`）** 安全接入本地电脑工作区，直接用 Gemini 订阅额度进行本地代码读写、检索与命令执行。

> Zero-dependency hardened Streamable HTTP MCP server + Tailscale Funnel setup guide for connecting Web/Desktop Google Gemini (`Connected Apps -> + Custom`) to a local coding workspace with a free permanent HTTPS domain.

> 🤖 AI / 新对话接手本项目：请先阅读 [AGENTS.md](AGENTS.md)（项目结构、代码地图、进度与待办）。

---

## 为什么采用这个方案？

Google Gemini 的网页版 / 桌面版自定义 MCP（**Connected Apps → `+ Custom`**）有三个硬性技术要求：
1. **仅支持 Streamable HTTP（`POST` JSON-RPC）**，不支持传统 SSE，也不能直连本地 `stdio` 或 `localhost`。
2. **必须是公网可访问的 HTTPS 地址**，且具备受公共 CA 信任的完整 TLS 证书链（不支持自签名证书）。
3. **无状态更稳**：云端 Agent 后端可能跨无状态节点发起调用，采用无状态 Streamable HTTP 可避免重启或切换节点后出现 Session 失效。

相比免费匿名临时隧道（如 Cloudflare Quick Tunnel 易在共享代理节点触发 `429`，或 `localhost.run` 每次重启都会换域名），**Tailscale Funnel** 方案的优势在于：
- **完全免费（\$0）**：个人免费版即可获得永久固定的 `https://<your-device>.<your-tailnet>.ts.net` 域名，免买域名、免绑信用卡。
- **自动受信任证书**：自动签发并续期 Let's Encrypt HTTPS 证书。
- **一次配置永久生效**：配合 Windows 无黑窗计划任务常驻自启，在 Gemini 里只粘贴一次 URL，之后开关机再也不用开终端、也不用重新填链接。

---

## 整体架构

```mermaid
flowchart LR
    A["Google Gemini<br/>(Web / Desktop App)"] -->|"HTTPS POST (Streamable HTTP)<br/>/mcp/&lt;64-char-secret&gt;"| B["Tailscale Funnel<br/>https://your-device.tailxxxx.ts.net (443)"]
    B -->|"Local Proxy"| C["server.mjs<br/>127.0.0.1:18787<br/>(Timing-safe Token Auth)"]
    C -->|"Realpath Sandbox &amp; Audit Log"| D["Whitelisted Workspace<br/>(allowedRoots in config.json)"]
```

---

## 环境准备

- **Node.js 20+**（本服务零外部 npm 依赖，开箱即跑）
- **Tailscale**（个人免费账号即可）
- **Google 账号前提**（用于显示 Gemini 的 `+ Custom` 入口）：
  - 个人 Google 账号（18+，Workspace 公司/学校账号通常不显示个人侧自定义 MCP）
  - 开启 **Gemini Activity（活动记录）**
  - Gemini 界面语言设为 **English**（中文界面下常会隐藏入口）
  - 网络出口位于 Google 支持个人侧自定义 MCP 的地区（如 **US 美国**）

---

## 快速部署步骤（Windows 一键常驻）

### 第 1 步：克隆仓库并配置白名单目录

```powershell
git clone https://github.com/<your-username>/gemini-tailscale-local-mcp.git
cd gemini-tailscale-local-mcp
copy config.example.json config.json
```

编辑 `config.json`，把 `allowedRoots` 改为你要开放给 Gemini 的项目目录（强烈建议新建一个专用开发目录，不要暴露整个磁盘或系统目录）：

```json
{
  "host": "127.0.0.1",
  "port": 18787,
  "secretPathToken": "",
  "allowedRoots": [
    "C:\\path\\to\\your-workspace"
  ],
  "allowRunCommand": true
}
```

> `secretPathToken` 留空即可，首次启动会自动生成 64 位（256-bit）加密随机密钥并写回 `config.json`。

### 第 2 步：运行本地冒烟与安全测试（可选但推荐）

```powershell
node test-smoke.mjs
```

通过后会验证 12 个工具的完整读写流程、图片回传（PNG 原样回传 / BMP 自动转 PNG / 预览链接 / MCP Apps 查看器资源）、未授权 `404` 拦截、路径穿越拦截、`.env` 写入拦截与危险命令拦截。

### 第 3 步：注册无黑窗开机常驻服务（Windows）

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\install-autostart.ps1
```

该脚本会通过 `wscript.exe` + `scripts/windows/run-hidden.vbs` 注册名为 `GeminiLocalMCP` 的用户级计划任务：
- 开机登录自动后台启动，**零黑窗弹窗**（`MainWindowHandle=0`）；
- 自动清理残留进程并检查 `http://127.0.0.1:18787/health`。

> **macOS / Linux 用户**：直接使用 `node server.mjs` 并配合 `launchd` / `systemd` 托管即可。

### 第 4 步：安装并登录 Tailscale，开启 Funnel

1. 安装 Tailscale：
   ```powershell
   winget install --id Tailscale.Tailscale -e
   ```
   （macOS / Linux 请按 [Tailscale 官网](https://tailscale.com/download) 安装）
2. 点击系统托盘的 Tailscale 图标完成免费登录并连接本机。
3. 运行一键绑定脚本：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\setup-tailscale-funnel.ps1
   ```
   - 如果是首次使用 Funnel，脚本会输出一个 Tailscale 官方开启链接（`https://login.tailscale.com/f/funnel?node=...`）。在浏览器点开并点击 **Enable Funnel**（如提示开启 HTTPS Certificates 一并确认），然后重新执行一次上述脚本即可。
   - 成功后会自动完成：
     - 持久化绑定 `tailscale funnel --bg 18787`（重启电脑自动恢复）；
     - 通过 Node.js 现代 TLS 1.3 完成公网端到端 `initialize`、`tools/list` 与未授权 `404` 校验；
     - 将完整的永久 HTTPS MCP 链接保存到 `permanent-url.txt` 并复制到剪贴板：
       ```text
       https://<your-device>.<your-tailnet>.ts.net/mcp/<64-char-secret-token>
       ```

### 第 5 步：添加到 Google Gemini Connected Apps

1. 打开 `https://gemini.google.com/customize/connectors?hl=en`（或在 Gemini 左下角 **Settings → Connected Apps**）。
2. 点击 **`+ Custom`**（Add custom app）。
3. 直接 `Ctrl+V` 粘贴第 4 步复制的完整 HTTPS 链接，按提示确认连接。
4. 回到 Gemini 对话框输入 `@` 选中你添加的自定义应用，即可开始本地代码开发：
   > `@LocalCodeMCP 列出当前工作区目录，初始化一个项目并跑通单元测试`

---

## 内置 MCP 工具清单（12 个）

| 工具名 | 功能说明 |
| :--- | :--- |
| `list_workspace_roots` | 查看已授权的白名单目录及当前权限配置 |
| `list_directory` | 递归列出目录结构（自动跳过 `node_modules`、`.git` 与敏感文件） |
| `read_file` | 按 1-based 行号分页读取 UTF-8 文本文件（单次上限 500 行 / 64 KB，自动拦截二进制文件） |
| `read_image` | 读取本地图片，返回 MCP `image` 内容块、MCP Apps 内联查看器资源及短时预览链接，详见下文「图片回传」 |
| `get_image_data` | 仅供 `read_image` 的内联查看器 UI 调用的内部工具（`visibility: ["app"]`），按 `image_id` 读取缓存图片字节 |
| `write_file` | 创建或覆写文本文件（自动建父目录） |
| `edit_file` | 精确字符串替换（默认要求唯一匹配，防止误改） |
| `create_directory` | 递归创建目录 |
| `delete_file` | 删除单个文件（禁止删除目录与工作区根目录） |
| `search_files` | 支持字面文本、正则与文件名搜索 |
| `git_status_diff` | 只读查看 `git status` / `diff` / `diff_staged` / `log` / `branch` |
| `run_command` | 在白名单目录内执行受控命令（可通过 `config.json` 的 `allowRunCommand: false` 关闭） |

### 图片回传（`read_image`）

- 通过文件头魔数识别格式（不信任扩展名）：PNG / JPEG / WebP / GIF / BMP / TIFF / HEIC / HEIF。
- PNG、JPEG、WebP、HEIC/HEIF 且不超过 `maxImageBytes`（默认 4 MB）时**原样字节回传**。
- GIF / BMP / TIFF、超出大小上限、或显式传入 `max_dimension` / `format` 时，使用系统自带能力零依赖转码：Windows 走 `System.Drawing`（PowerShell），macOS 走 `sips`；先尝试 PNG，仍超限则降级为 JPEG（质量 85）并逐步缩小边长。
- Linux 下不做转码：原生格式且不超限时照常回传，否则报错。
- 可选参数：`max_dimension`（64–8192，限制最长边像素）、`format`（`auto` / `png` / `jpeg`）。
- 相关 `config.json` 选项：`maxImageBytes`（单张回传字节上限）、`allowImageTranscode`（设为 `false` 可禁用转码子进程）、`imagePreviewLinks`（设为 `false` 可关闭短时预览链接）、`imageLinkTtlSec`（链接有效期，默认 900 秒）、`publicBaseUrl`（自动识别公网域名失败时手动填写，如 `https://your-device.your-tailnet.ts.net`）。

> **为什么需要三层回传？** Gemini 的 Connected Apps 目前会丢弃 MCP 工具返回的 `type: "image"` 内容块，用户只能看到文字元信息。因此本项目同时提供三层机制：
> 1. **MCP Apps 内联查看器**（`ui://gemini-local-mcp/image-viewer.html`，`text/html;profile=mcp-app`）：当宿主支持 MCP Apps 时，会在对话中通过沙箱 iframe 直接渲染图片并支持点击放大。
> 2. **短时 HTTPS 预览链接**：`https://<你的域名>/img/<32位随机ID>.<ext>`，使用 192 位加密随机 ID、默认 15 分钟自动过期、仅保存在内存中（重启服务即失效），且只能访问已被授权 `read_image` 读过的图片。在 Gemini 聊天里点开链接即可看原图。如需禁用，在 `config.json` 中设置 `"imagePreviewLinks": false`。
> 3. **标准 MCP `image` 内容块**：保留给原生支持图片块的 MCP 客户端（如 Claude、Cursor 等）使用。

---

## 安全模型与风险说明

### 已内置的安全防护
- **仅监听回环地址**：服务只绑定 `127.0.0.1:18787`，仅经 Tailscale Funnel 转发。
- **256-bit 随机路径密钥 + 恒定时间比对**：使用 `crypto.timingSafeEqual` 校验路径密钥（或 `Authorization: Bearer`），未授权路径统一返回 `404`，不暴露 MCP 指纹；`/health` 在检测到代理转发头时自动隐藏。
- **目录白名单 + Realpath 防逃逸**：所有文件读写都会沿父目录解析真实路径，阻断 `../` 路径穿越与软链接逃逸。
- **敏感文件屏蔽**：默认阻止读写 `.env`、`.env.*`、`*.pem`、`*.key`、`credentials.json`、`secrets.json`、`.git/config`。
- **环境变量脱敏 & 审计日志**：子进程剥离包含 `TOKEN / SECRET / PASSWORD / API_KEY / PRIVATE_KEY / COOKIE / AUTH` 的环境变量；所有工具调用记录写入本地 `audit.log`。

### 开启 `run_command` 的真实风险边界（请务必了解）
- 文件工具在代码层被严格锁死在 `allowedRoots` 内，但 `run_command` 直接调用宿主机 Shell（PowerShell / `/bin/sh`），**并非虚拟机或容器级隔离**。
- 命令黑名单仅用于拦截明显破坏性指令（如格式化磁盘、关机、修改注册表、访问 `.ssh`/`.aws` 等），无法百分百阻止脚本间接读取当前系统用户可读的其他文件。
- **最佳实践**：
  1. 绝不向任何人泄露包含 64 位密钥的完整 URL；若怀疑泄露，清空 `config.json` 中的 `secretPathToken` 并重启服务即可作废旧链接。
  2. 在项目目录中使用 Git 管理代码，方便随时回滚。
  3. 面对陌生仓库或外部文档时，留意 Gemini 每次执行写/命令前的确认提示，不要盲点全部允许。
  4. 如仅需读写代码与只读 Git，将 `config.json` 中 `allowRunCommand` 设为 `false` 即可。

---

## 常见问题排查（实战踩坑总结）

1. **网页版 Gemini 看不到 Connected Apps / `+ Custom` 按钮**
   - 到 Google 账号设置将语言切换为 **English (United States)**，或访问带 `?hl=en` 的链接；确认已开启 Gemini Activity、使用个人 18+ 账号，并切换至支持地区（如美国）网络节点后刷新。
2. **首次绑定 Tailscale Funnel 后测试连接报错**
   - 首次访问 `*.ts.net` 会自动触发 Let's Encrypt 证书签发，等待 5~15 秒后重试即可。
   - **Windows PowerShell 5.1 坑**：PowerShell 5.1 的 `Invoke-RestMethod` 默认使用旧版 TLS 协议，访问 Tailscale Funnel 会报错 `An unexpected error occurred on a send`。请使用 `node -e "fetch(...)"` 或 `curl.exe` 测试。
3. **Windows 计划任务直接运行 `node.exe` 会弹黑窗**
   - Windows 计划任务的 `-Hidden` 参数无法隐藏控制台子系统程序的窗口。本仓库采用 `wscript.exe //B scripts/windows/run-hidden.vbs`（GUI 子系统）托管启动，可彻底消除黑窗。
4. **复用 Tailscale 映射其他本地开发项目**
   - Tailscale Funnel 支持同时开放 `443`、`8443`、`10000` 三个公网 HTTPS 端口。例如保留 `443` 给本 MCP，同时把本地 `3000` 端口的 Web 开发服务映射到 `8443`：
     ```powershell
     tailscale funnel --bg --https=8443 3000
     # 调试完关闭：
     tailscale funnel --https=8443 off
     ```
5. **一键卸载常驻服务与关闭公网映射**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\uninstall-autostart.ps1 -TurnOffFunnel
   ```

---

## License

[MIT](./LICENSE)
