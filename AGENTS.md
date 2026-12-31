# AGENTS.md — 项目总结与交接指南

零依赖（Node.js ≥ 20，ESM，单文件 `server.mjs`）、加固过的无状态 Streamable HTTP MCP 服务，通过 Tailscale Funnel 把本地编码工作区暴露给 Web/Desktop Google Gemini 的 Connected Apps。

## 仓库结构与文件清单

- `server.mjs`：全部服务端逻辑（配置加载、路径与命令安全、12 个工具、JSON-RPC 2.0、HTTP 路由、图片转码与预览缓存）
- `image-viewer.html`：单文件 MCP Apps 内联图片查看器（内联 CSS/JS，手写 postMessage JSON-RPC 桥）
- `test-smoke.mjs`：零依赖冒烟与安全边界测试
- `config.example.json`：配置模板（运行态 `config.json` 已被 `.gitignore` 忽略，切勿提交）
- `scripts/windows/*.ps1|vbs`：Windows 隐藏启动、开机自启计划任务（`GeminiLocalMCP`）注册/卸载、Tailscale Funnel 绑定脚本
- `README.md`：用户部署与使用文档

> 若本地同时维护独立的线上运行目录（非本 git 仓库工作树），功能改动应先在本仓库完成并跑通测试，再同步到运行目录，切勿覆盖运行目录的 `config.json` 与本地自定义规则。

## 架构 / 请求路由

- 仅监听 `127.0.0.1:18787`（经 Tailscale Funnel 转发为公网 HTTPS）
- `POST /mcp/<64位hex token>`（或 `/mcp` + `Authorization: Bearer <token>`）：无状态 JSON-RPC 2.0，支持 batch；`GET` 返回 `405`、`DELETE` 返回 `204`；鉴权失败统一返回 `404`
- `GET /health`：仅本地开放，检测到反向代理转发头时隐藏
- `GET|HEAD /img/<32位id>.<ext>`：公开的短时图片预览链接，随机 ID 本身即凭证
- JSON-RPC 方法：`initialize`（声明 `tools` + `resources`）、`tools/list`、`tools/call`、`resources/list`、`resources/templates/list`、`resources/read`、`prompts/list`、`ping` 及各类 `notifications/*`

## 代码地图（`server.mjs`，按出现顺序）

- `loadOrInitConfig`：加载配置；缺 `secretPathToken` 或长度不足时自动生成 64 位 hex 并写回
- `assertAllowedPathSync`：沿父目录解析 `realpath` 防穿越/软链接逃逸，并拦截敏感文件
- `appendAudit` / `sanitizeEnv` / `runSubprocess(exe, args, cwd, timeoutMs, env)`：审计日志、子进程环境变量脱敏与超时控制
- 图片辅助函数：
  - `sniffImageMime`：按文件头魔数识别格式（不信任扩展名）
  - `WIN_TRANSCODE_PS` + `transcodeImage`：零依赖转码（Windows `System.Drawing`，macOS `sips`）
  - `putCachedImage` / `getCachedImage`：内存 `Map` 缓存（TTL 过期清理，最多 32 张）
  - `imageDimensions` / `extForMime`：解析 PNG/GIF/BMP/JPEG/WebP 宽高与 MIME 扩展名
  - `resolvePublicOrigin(req)`：优先 `config.publicBaseUrl`，其次校验后的 `x-forwarded-host` / `host`
- `TOOLS`：工具定义数组；`run_command` 仅在 `allowRunCommand` 为 `true` 时追加
- `executeTool(name, args, ctx)`：执行工具，返回纯文本字符串或 `{ content, structuredContent }`
- `handleJsonRpcMessage(msg, ctx)`：分发 JSON-RPC 并透传 `structuredContent`
- `http.createServer`：处理 CORS、`OPTIONS`、`/health`、`/img/<id>`、鉴权与 POST 批/单条请求

## 12 个内置工具

- `list_workspace_roots`：列出白名单根目录与权限配置
- `list_directory`：递归列目录（跳过忽略目录与敏感文件）
- `read_file`：分页读取 UTF-8 文本（500 行 / 64 KB）；遇到图片时提示改用 `read_image`
- `read_image`：读取本地图片并返回三层结果；参数 `path`（必填）、`max_dimension`（64–8192）、`format`（`auto` / `png` / `jpeg`）
- `get_image_data`：按 `image_id` 读取缓存图片 base64；设 `_meta.ui.visibility: ["app"]`，仅供查看器 UI 内部使用
- `write_file`：创建/覆写 UTF-8 文本文件（自动建父目录）
- `edit_file`：精确字符串替换（默认要求唯一匹配）
- `create_directory`：递归创建目录
- `delete_file`：删除单个文件（禁删目录与根目录）
- `search_files`：字面量 / 正则 / 文件名搜索
- `git_status_diff`：只读 `status` / `diff` / `diff_staged` / `log` / `branch`
- `run_command`：受控执行 Shell 命令（可由 `allowRunCommand: false` 关闭）

## 配置项（`config.json`，已 gitignore）

| 键名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `host` / `port` | `127.0.0.1` / `18787` | 监听地址与端口 |
| `secretPathToken` | 自动生成 64 位 hex | 路径密钥 / Bearer Token |
| `allowedRoots` | `["./workspace"]` | 允许访问的目录白名单 |
| `allowRunCommand` | `true` | 是否启用 `run_command` |
| `commandTimeoutSec` / `maxCommandTimeoutSec` | `30` / `120` | 命令默认与最大超时秒数 |
| `maxImageBytes` | `4194304` (4 MB) | 单张回传字节上限 |
| `allowImageTranscode` | `true` | 是否允许系统原生转码 |
| `imagePreviewLinks` | `true` | 是否生成 `/img/<id>` 短时预览链接 |
| `imageLinkTtlSec` | `900` | 预览链接有效秒数 |
| `publicBaseUrl` | `""` | 自动识别公网源失败时手动指定 |
| `blockedFileNames` / `blockedExtensions` / `ignoredDirs` | 见 `config.example.json` | 敏感文件与忽略目录清单 |

## 图片回传设计（重点）

2026-12-31 实测确认：Gemini Connected Apps 会丢弃 MCP 返回的 `type: "image"` 内容块，对话里仅剩文字元信息。因此 `read_image` 采用三层兜底：

1. **MCP Apps 内联查看器**：`ui://gemini-local-mcp/image-viewer.html`（MIME `text/html;profile=mcp-app`），协议版本 `2026-01-26`，手写 `postMessage` 桥；取图顺序：`content` 中的 `image` 块 → `tools/call get_image_data` → `previewUrl`；`resources/read` 会把公网 `https://` 源写入 `_meta.ui.csp.resourceDomains`
2. **短时 HTTPS 预览链接**：192 位加密随机 ID（32 字符 base64url），默认 15 分钟过期，仅存内存，重启即失效
3. **标准 MCP `image` 块**：保留给原生支持图片块的客户端

`structuredContent` 中**绝不**放 base64，防止撑爆模型上下文。

## 测试与运维命令

```powershell
# 冒烟与安全边界测试（临时配置 + 端口 18798）
npm test   # 必须输出: ALL SMOKE & SECURITY TESTS PASSED (12 tools verified)

# Windows 重启常驻服务（基于计划任务 GeminiLocalMCP，也可重新执行 install-autostart.ps1）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\install-autostart.ps1
Invoke-RestMethod http://127.0.0.1:18787/health   # 确认 tools: 12
```

公网验证：从 `permanent-url.txt` 读取 URL 调用 `read_image`，再对返回的 `previewUrl` 发 `GET`，确认状态 `200`、MIME 与字节数一致。

## 安全不变量（修改时不得破坏）

- 仅绑定回环地址；token 恒定时间比对，失败统一 `404`
- 所有文件操作经过 `allowedRoots` + `realpath` 校验，拦截敏感文件
- 子进程剥离含敏感关键词的环境变量；关键操作写入 `audit.log`
- 保留危险命令黑名单；`/img/` 仅返回 `read_image` 已授权缓存的图片
- 保持零 npm 依赖

## 进度与变更记录

- **v1.0.0**：首次开源发布，10 个基础工具与 Tailscale Funnel 指南
- **v1.1.0**：新增 `read_image`（魔数识别、零依赖转码）；`executeTool` 支持返回内容块数组
- **v1.2.0**：新增 MCP Apps 内联查看器、`get_image_data`、`/img/<id>` 短时预览链接与 `resources` 能力；`initialize` 审计新增 `uiExtension`/`clientCapabilities`，新增 `resource_read`、`image_link` 审计事件
- **当前状态（2026-12-31）**：已升级至 v1.2.0，冒烟测试与 Tailscale Funnel 公网端到端验证通过

## 待办 / 未决问题

- 待在 Gemini Connected Apps 中断开重连/刷新后实测 `read_image`，随后查看 `audit.log` 中 `initialize.uiExtension` 与是否有 `resource_read` 事件，确认 Gemini 是否支持 MCP Apps
- 若 Gemini 不支持 MCP Apps，短时预览链接是查看画面的唯一路径；如需让模型本身“看到”图片内容，可考虑增加文字描述或 OCR 摘要
- 已知限制：转 JPEG 会丢失透明通道（填白底）；Linux 不做转码；预览链接在过期前会保留在聊天记录中

## 给接手 AI 的省 token 建议

- 先读本文件即可掌握全局与当前进度
- `server.mjs` 约 1500 行，先按本文件「代码地图」中的函数名搜索/定位，再分段读取，避免整文件读
- 每次修改后务必运行 `npm test`（`node test-smoke.mjs`）验证
