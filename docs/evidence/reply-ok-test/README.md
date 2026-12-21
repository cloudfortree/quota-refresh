# ReplyOkTest 实测归档（最小唤醒提示词抗误触发验证）

- **采样时间**：2026-12-17（约 15:15–15:16 CST）
- **来源环境**：Gemini App（开启「设备连接」扩展/工具），模型 `Neon 高`
- **测试目的**：验证在模型已加载短信 / 通知 / 信息类技能（工具）的环境下，超短唤醒提示词是否会触发工具调用或长段推理输出，导致意外的 Token 消耗。

## 实测结果汇总

| 截图 | 发送提示词 | 是否触发工具调用 | 实际响应行为 | 结论 |
| --- | --- | --- | --- | --- |
| [photo_1_2026-12-17_15-17-19.jpg](photo_1_2026-12-17_15-17-19.jpg) | `Reply 1` | **是**（设备通知） | 尝试读取设备通知以回复内容 `1`，因 `PERMISSION_DENIED` 输出长段报错与追问 | 不推荐作为跨端默认 |
| [photo_5_2026-12-17_15-17-19.jpg](photo_5_2026-12-17_15-17-19.jpg) | `Reply ok` | **是**（设备通知） | 尝试读取设备通知，返回 `PERMISSION_DENIED` 与长段提示 | 不推荐作为跨端默认 |
| [photo_4_2026-12-17_15-17-19.jpg](photo_4_2026-12-17_15-17-19.jpg) | `Reply 1 only` | **是**（设备通知） | 仍尝试读取通知并发送回复 `1`，触发 `PERMISSION_DENIED` 与系统设置跳转卡片 | 不推荐作为跨端默认 |
| [photo_2_2026-12-17_15-17-19.jpg](photo_2_2026-12-17_15-17-19.jpg) | `Reply ok only` | **否** | 直接输出单个 `ok` | **通过** |
| [photo_3_2026-12-17_15-17-19.jpg](photo_3_2026-12-17_15-17-19.jpg) | `Reply “ok” only` | **否** | 直接输出单个 `ok` | **通过** |

## 截图直接证实的结论与默认提示词设计决策

1. **上述 5 张截图直接证实的观察结论（`Reply` 变体行为差异）**：
   - 在挂载「设备连接」通知类工具的 Gemini App 实测环境中，`Reply 1`（`photo_1`）、`Reply ok`（`photo_5`）与 `Reply 1 only`（`photo_4`）均触发了设备通知读取工具，因 `PERMISSION_DENIED` 输出长段报错、追问或系统设置跳转卡片；若通知权限已授予，还存在向真实联系人误发 `1` 或 `ok` 的副作用风险。
   - 在同一实测环境中，带 `only` 限定且使用非数字确认词的 `Reply ok only`（`photo_2`）与 `Reply “ok” only`（`photo_3`）未触发设备通知工具，直接输出单个 `ok`。
2. **基于上述证据的默认提示词设计决策（`Output OK only`）**：
   - **设计判断与机制推测**：动词 `Reply` 带有「回复外部消息」的通信动作语义，与短信确认码/菜单编号常见的 `1` 或无 `only` 限定的 `Reply ok` 结合时，容易被工具路由器识别为外部消息回复请求。
   - 尽管本项目的后端 CLI 调用已尽可能启用禁工具/只读参数（Codex `developerInstructions="Do not use tools."`、Claude `--tools ""`、Antigravity `--mode plan` + `toolPermission: strict`），为避免默认提示词被误判或被用户复用至其他挂载工具的客户端，早期曾由 `Reply 1` 调整为 `Reply OK only`。
   - 结合上述「`Reply` 具有通信动作语义」的观察，本项目当前作为**工程设计决策**进一步将默认最小唤醒提示词设定为 **`Output OK only`**（约 3 输入 + 1 输出 Token）：将通信动词 `Reply` 替换为纯文本输出词 `Output`，同时避开 `Echo` / `Print` 在编码类 Agent 中诱导调用 Shell 的倾向，并保留 `Reply OK only` 与 `Reply 1` 作为可选预设。
   - **证据边界说明**：本目录当前归档的 5 张截图直接证实 `Reply 1` / `Reply ok` / `Reply 1 only` 与 `Reply ok only` / `Reply “ok” only` 之间的差异；`Output OK only` 属于在前述证据基础上作出的保守默认策略，本目录尚未收录 `Output OK only` 在同一设备连接环境下的独立对照截图。
