# Stayy V2.0 灰度发布与真机替代验证手册

本手册固化 Stayy V2.0 的**三道独立放行门**（禁止打包同时变更），确保在零打断既有远控通道的前提下完成平滑切换与公开发布。

---

## 前置隔离核对（零冲突并行）

- Stayy 默认监听独立端口 **`8766`**（不与常见 `:8765` 旧版网关冲突），可在不停用既有服务的情况下并行启动对比验证。
- 若启用了自托管永久信标（`BEACON_ENABLED=true`），请确保 `BEACON_GIT_REMOTE` 指向独立仓库，避免覆盖旧服务的 `gh-pages`。

---

## 放行门 1：iOS 真机单任务等价替代验证（推荐先做）

1. **并行启动 Stayy（不改 `.env`、不关旧服务）**：
   - 方式 A（Windows 图形控制台）：双击桌面 **`Stayy.lnk`**，自动拉起 `:8766`、可选 Cloudflare HTTPS 隧道与一次性配对二维码。
   - 方式 B（命令行零侵入临时体验 V2 前端）：
     ```powershell
     .\.venv\Scripts\python.exe -X utf8 -u -m stayy.main --v2-ui
     ```
2. **在 iPhone 完成一条高频真实任务闭环**：
   - 选一条日常最高频操作（打开会话、发送只读分析请求、查看流式回复与 Git Diff、开启桌面 `3.2×` 光学放大镜与二进制流）；
   - 确认**仅执行一次**、消息/附件/桌面流均正常，并逐项对照 [IOS_PWA_VERIFICATION_CHECKLIST.md](IOS_PWA_VERIFICATION_CHECKLIST.md) 勾选核心项；
   - 停止 Stayy 后确认既有通道仍可随时接管。

---

## 放行门 2：推送与发布标签（独立操作）

确认本地工作区干净、零敏感文件且前后端测试全绿后再单独执行推送：

```powershell
git status -sb
git log origin/main..HEAD --oneline
git push origin main
```

真机验证满意后再按需打正式 Release 标签（如 `v2.0.0`）。

---

## 放行门 3：切换 V2 默认前端与退役旧服务（分步独立）

1. **切换 V2 前端为默认**（仅修改 1 行 `.env`，随时可改回 `false` 或启动 `--legacy-ui` 秒级回滚）：
   - 在 `.env` 中设置 `STAYY_FRONTEND_V2=true`，重启 Stayy 后运行自检：
     ```powershell
     .\.venv\Scripts\python.exe -X utf8 -m stayy.setup_wizard --doctor --json
     ```
     核对 `"frontend_ui_channel": "v2"` 与 `"v2_dist_ready": true`。
2. **连续稳定运行 1–2 天后再停用旧服务 / 计划任务**：
   - 停用前先导出旧计划任务 XML 留作回滚快照，确认单向切换无回退需求后再退役旧通道。
