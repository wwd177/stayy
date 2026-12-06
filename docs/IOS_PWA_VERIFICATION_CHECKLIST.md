# Stayy iOS Safari / Standalone PWA 真机验收清单

在将 `.env` 中的 `STAYY_FRONTEND_V2=true` 切流为默认前端前，请在真机 iPhone（Safari 与「添加到主屏幕」Standalone 模式）逐项完成以下验收：

## 1. 启停与灰度开关
- `.env` 设置 `STAYY_FRONTEND_V2=true` 启用 Vite V2 前端（`src/stayy/static_v2/`）。
- **瞬间回滚**：出现任何异常时将 `.env` 改回 `STAYY_FRONTEND_V2=false`（或执行 `python -m stayy.main --legacy-ui`）并重启 Stayy 即可切回原生单页版本 `src/stayy/static/index.html`。
- 运行 `python -m stayy.setup_wizard --doctor --json` 核对 `"frontend_ui_channel"` 与 `"v2_dist_ready"` 状态。

## 2. iOS Safari 与主屏幕 PWA 检查项
- [ ] **主屏启动与安全区**：`display: standalone` 启动无白屏，底部 Dock / 输入栏贴合 `env(safe-area-inset-bottom)` 且不被 Home 指示条遮挡。
- [ ] **键盘与视口锁定**：点击输入框触发 iOS 软键盘后，顶部 header 不被推离视口，`visualViewport` 收起键盘后零残余空白。
- [ ] **双阶段配对与单设备撤销**：扫码 `?pair=` 完成配对并切换主机；在电脑端撤销单台设备会话（`4001`）后立即断开且同伴设备保持在线。
- [ ] **Service Worker 跨版本刷新**：切换前后端渠道后在 Safari 下拉刷新或重开 PWA，确认未卡在旧版缓存。
- [ ] **二进制桌面操控**：打开「电脑实时操控」并开启「实时跟随」，确认画面流正常显示且头部显示 `P50/P95` 延迟徽标；开发者快捷键 (`Ctrl+Shift+P` / `Ctrl+S` / `Home` / `End`) 可正常发送。
- [ ] **语音隐私门禁 (R-005)**：未勾选同意书前绝不外传云端 STT；设置内一键撤回生效，本地语音播报 (`speechSynthesis`) 零外传。
- [ ] **大文件上传与图片鉴权重试**：选中图片/文件上传成功并在弱网或 Ticket 过期后自动恢复显示。
