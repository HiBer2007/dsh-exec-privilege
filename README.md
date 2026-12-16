# dsh-exec-privilege

> **0.2.0（DSH 0.3）**：选择改为**按会话**保存；安装时不再禁用
> `fs-sandbox` / `pwsh-sandbox`，而是原地装饰运行中的 `ctx.fs` / `ctx.shell`，
> 因此重载插件不会把会话管理器连同会话一起拆掉。确认框改用宿主
> `useDocumentPortal()` 挂到应用文档，窗口居中而不是输入框居中。

给 DSH Desktop 加一个「执行权限」选择器：模型发起的文件修改、终端等工具可以明确地以
**普通用户 / 管理员 / SYSTEM / TrustedInstaller** 身份执行，默认普通用户。按钮位于
输入框工具行中「完全权限」权限选择器的右侧，样式与文档工坊的「文档修改」按钮一致。

## 行为

- **默认普通用户**：以当前用户的中等完整性令牌执行；即使 DSH 本体是管理员，工具也不会
  继承管理员权限。管理员组在令牌中为 deny-only。
- **管理员 / SYSTEM / TrustedInstaller**：切换前必须由用户在专用的「执行权限」确认框中批准；
  模型只能通过专用工具 `request_exec_privilege` 发起请求，**不能自行批准或提权**。如果 DSH
  本体权限不足，通过 UAC（管理员）或 UAC + 计划任务（SYSTEM）/ SYSTEM 复制 TI 令牌
  （TrustedInstaller）启动独立执行器。执行器只监听本机回环地址，并用一次性随机令牌认证。
- 菜单列出所有级别；**不可达的级别灰显并给出原因**（例如非管理员账户、UAC 被禁用、
  TrustedInstaller 服务被禁用、Windows 无 root）。
- **SYSTEM / TrustedInstaller 下直接关闭工作区沙箱**：这两个级别的执行器在会话 0，Windows
  ACL runner 无法从那里创建受限进程，因此插件会把 `workspace-write` 强制改为
  `danger-full-access`，并同步改写会话的 `sandbox/mode` 事件；工作区写入不再可用，只保留
  **完全权限**和**只读**。客户端菜单与确认框会显示这一提示。切回管理员/普通用户后，
  workspace-write 恢复可选。
- 选择**按会话**保存：每个会话可以选不同级别，互不影响；未选择过的会话使用
  **普通用户**。调度器（worker）按级别共享，多个会话选同一级别时复用同一个执行器。
- 选择会持久化到 `~/.dsh/exec-privilege.json`；重启后**不会静默恢复**任何非普通用户级别：
  会话重新出现时，会在专用确认框中询问是否恢复；用户拒绝或超时则该会话保持普通用户。
- 切换对之后的工具调用生效：已经在运行的命令继续以旧级别跑完。
- 不再需要高权限时切回「普通用户」即可；执行器退出。

## 兼容性

- **DSH Desktop 0.3.0-rc.2（2026-12-15 实测）**：`exec-privilege` Host 行 active；
  `ctx.fs` / `ctx.shell` 原地路由生效；客户端按钮、宿主 portal 确认框、浏览器 Cookie
  鉴权、`/exec-privilege/state?sessionId=...` 均正常。
- 0.3 的 `apply_patch` 使用 `ctx.fs.patchText` / `deleteFile` / `moveFile` /
  `writeBytes`。本插件把这些修改操作一并路由到所选执行器；否则它们会在 Host 进程里以
  DSH 本体权限执行，绕过「普通用户 / SYSTEM / TI」的选择。

## 实现概要

| 组件 | 作用 |
|---|---|
| `index.js` | `execPrivilege` 服务、按会话的级别表、UAC/计划任务/TI 启动、`/exec-privilege/*` 路由 |
| `worker.cjs` | 以目标令牌运行的执行器：接受 shell 与 fs 请求，回连 Host 的随机端口 |
| `fs.js` | 原地装饰运行中的 `SandboxedFileSystem`，保留 read-only / workspace-write / full-access 路径策略，把读写转发给执行器 |
| `shell.js` | 原地装饰运行中的 `SandboxPwshExecutor`，保留沙箱 confine/denial 判定，把最终 argv 交给执行器运行 |
| `native.cjs` | Koffi Win32 绑定：SAFER 普通用户令牌、完整性级别、计划任务、TI 服务令牌复制 |
| `client.js` | composer 按钮、菜单、不可达原因、按会话状态、宿主 portal 确认框 |
| 专用工具 | `request_exec_privilege`：模型只发起请求，用户在专用确认框中决定 |

### 提权确认流程

1. 模型调用 `request_exec_privilege({ level, reason })`，工具只创建待确认请求并等待。
2. 客户端每 3 秒按 `sessionId` 轮询状态，看到本会话的 `pendingRequest` 后，通过
   `useDocumentPortal()` 在**整个窗口**中央显示专用确认框；用户也可在「执行权限」菜单里
   选择目标级别，效果相同。
3. 用户点「允许」或「拒绝」。`/exec-privilege/decision` 需要浏览器会话 Cookie；模型所在
   的 shell 没有该 Cookie，因此不能自己批准。
4. 只有批准后 Host 才调用 `setLevel(..., { approvedRequestId })` 启动/切换执行器；拒绝或
   5 分钟超时都不会提权。

### 安全边界

- `/exec-privilege/state`、`/request`、`/decision`、`/level`、`/selftest` 都经过 DSH
  `connection.requestRejection()` 校验，只接受已认证的浏览器会话。
- 模型只能通过 `request_exec_privilege` 创建请求；`setLevel` 对高于当前级别的目标强制要求
  一个已由用户批准过的请求 id。
- 这是本地用户级边界：能读取浏览器 Cookie 数据库的同账户进程仍可绕过。需要更强边界时，
  应把确认放到独立的低权限 UI 进程或使用 OS 级同意机制。

Host 本体不重启、不提权；只有工具执行走目标令牌。这样会话、附件、日志等仍由 DSH 本体
正常处理。

## 安装

把本目录加入 desktop profile（`link:` 依赖 + bundle）即可。补丁只插入
`exec-privilege` 这一行，**不会禁用或替换** `fs-sandbox` / `pwsh-sandbox`；插件在
`apply` 时原地装饰这两个服务，卸载时恢复原方法。客户端 bundle 由 profile 的
`dsh.client` 声明自动加载。

## 诊断

```powershell
# 状态：本体身份、当前选择、各级别可达性与原因（需要浏览器会话 Cookie）
Invoke-RestMethod "http://127.0.0.1:<port>/exec-privilege/state"

# 发起提升请求；随后在页面确认框中批准（模型不能批准）
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:<port>/exec-privilege/request" `
  -ContentType 'application/json' -Body '{"level":"admin","reason":"manual test"}'

# 端到端自检：真实调用 ctx.fs / ctx.shell，返回写入、读取、目录列表和 whoami
Invoke-RestMethod "http://127.0.0.1:<port>/exec-privilege/selftest"
```

`selftest` 不再接受 `level` / `consent` 参数；切换级别必须走专用确认。可附加
`sandbox=workspace-write&workspace=<绝对路径>` 验证沙箱组合。

## 已知限制

- **SYSTEM / TrustedInstaller 不运行工作区沙箱**：执行器目前在会话 0，Windows ACL 沙箱的
  restricted-token runner 从会话 0 的系统令牌创建进程会返回 Win32 740 或 `0xC0000142`。
  插件因此在选择了这两个级别时**直接关闭工作区沙箱**：把 `workspace-write` 强制改为
  `danger-full-access`，并同步会话的 `sandbox/mode`；只保留完全权限/只读。`read-only` 仍
  受只读围栏约束。NSudo 式「复制令牌 + `SetTokenInformation(TokenSessionId, 当前交互会话)`」
  已用 SYSTEM 探针验证可行，但尚未接入插件；接入前必须由用户明确批准一次 SYSTEM 测试。
- **插件自有子进程不经过本选择器**：只有走 `ctx.shell` 与 `ctx.fs` 的能力会被路由；直接
  调用 `ctx.subprocess` 的插件（例如文档工坊 CLI）仍以 DSH 本体权限运行。终端侧栏同样
  使用独立的终端 seam，不在本选择器范围内。
- **UAC 取消**会快速返回错误；如果 UAC 已通过但提升后的启动器失败，最多等待 60–90 秒
  超时并给出错误。
- **POSIX**：界面会显示 root 但默认不可达；当前实现只在 Windows 上完整验证。

## 安全说明

- 执行器通过一次性 256-bit 随机令牌认证，只绑定 `127.0.0.1`。
- 普通用户执行器的配置对当前用户可读（它没有比当前用户更高的权限）；管理员 / SYSTEM /
  TI 执行器的配置用 `icacls` 限制为 Administrators + SYSTEM 可读。
- 选择 SYSTEM / TrustedInstaller 是高风险管理操作：确认框要求勾选风险提示。
- 权限由 DSH 本体所在账户的 UAC 策略约束；本功能不会绕过 UAC、组策略或服务 ACL。

## 本地修改：窗口表面

原版把两个浮层的底色写进内联 `style`，其中确认框读 `--dsw-alias-bg-layer-1`、
菜单也读同一个令牌。装了壁纸 / 玻璃皮肤之后，宿主把**页面层**的该令牌清成半透明，
而皮肤只在它认得的 ARIA 浮层作用域里把令牌重声明为不透明底 ⇒ 这两个面既没有底色、
也没有毛玻璃，就成了「文字直接压在正文上」。

改法是把两个面交回宿主的样式契约，而不是自己涂一个颜色：

- **菜单**：改用宿主浮层材质 `--dsw-specific-menu`（浅 94% / 深 94% 近似不透明）
  + `--dsw-menu-backdrop-filter` + `--dsw-elevation-prominent`，并补 `role="menu"` /
  `menuitemradio` / `aria-expanded`。宿主自己的弹层用同一套令牌，所以皮肤不会去改它。
- **确认框**：卡片保留 `--dsw-alias-bg-layer-1`，但改为挂在 `role="dialog"` +
  `aria-modal="true"` 的作用域内 —— 这正是宿主 Modal 的契约，也是壁纸插件
  「第三方弹窗不透明底」开关（`floaterSolidBase`，默认开）的匹配范围
  （`[role="dialog"]` / `[aria-modal="true"]` / `role="alertdialog"`，并排除类名含
  `_dialog` 的宿主弹窗）。于是皮肤会按当前主题给它一层不透明地板，深浅色与换肤都跟得上。
- **遮罩**：`--dsw-specific-mask`（缺省仍是 `rgba(0,0,0,.55)`）；按宿主规范，模态遮罩
  只做半透明填充、不加背景模糊。
- **交互态**：hover / active / focus-visible / 选中态改由注入的样式表用
  `--dsw-alias-interactive-bg-hover`、`--dsw-alias-brand-primary` 等令牌表达，
  不再是一堆写死的灰。
- **位置与键盘**：确认框用宿主的 `useDocumentPortal()` 挂到应用文档（祖先若带
  `backdrop-filter` 会成为 `position: fixed` 的包含块，卡片就会被输入框尺寸裁掉），
  因此它在**整个窗口**居中；并按模态行为补上 Esc = 拒绝、进入时焦点落在「拒绝」上。

## 许可证

本项目采用 **OH IT'S HiBer'S SHIT 私有许可证（OIHS）版本 1.1**。OIHS 是私有、源码可用的许可证，不是开源许可证，不向公众授予使用许可。

除 OIHS 1.1 明确允许的情形外，任何使用均须取得单独的书面 OIHS-UAL；商业使用须取得明确允许商业使用的 UAL。官方发布的二进制发行文件可无需 UAL 用于非商业用途。贡献受 OIHS-CLA 管辖（参见 https://github.com/HiBer2007/OIHS）。

- 英文正式文本：[LICENSE](LICENSE)
- 中文译本：[LICENSE.CN](LICENSE.CN)

SPDX-License-Identifier: LicenseRef-OIHS-1.1
