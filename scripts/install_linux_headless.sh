#!/usr/bin/env bash
set -euo pipefail

# Stayy Linux Headless 安装与可选 systemd --user 自启配置脚本
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

PYTHON_BIN="${PYTHON_BIN:-python3}"
STAYY_PORT="${STAYY_PORT:-8766}"
STAYY_WORKSPACE="${STAYY_WORKSPACE:-${REPO_ROOT}}"

if [ ! -x ".venv/bin/python" ]; then
  echo "[Stayy] 正在创建 Linux 虚拟环境 (.venv)..."
  "${PYTHON_BIN}" -m venv .venv
fi

echo "[Stayy] 正在安装 Python 依赖..."
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e "${REPO_ROOT}"

if command -v npm >/dev/null 2>&1 && [ -f "frontend/package.json" ]; then
  echo "[Stayy] 正在构建 V2 前端 (src/stayy/static_v2)..."
  (cd frontend && npm ci && npm run build)
fi

.venv/bin/python -m stayy.setup_wizard --non-interactive --headless --workspace "${STAYY_WORKSPACE}" --port "${STAYY_PORT}"

# Fallback safeguard in case .env had STAYY_HEADLESS=false
if grep -q '^STAYY_HEADLESS=false' .env 2>/dev/null; then
  sed -i 's/^STAYY_HEADLESS=.*/STAYY_HEADLESS=true/' .env
fi

if command -v systemctl >/dev/null 2>&1; then
  UNIT_DIR="${HOME}/.config/systemd/user"
  mkdir -p "${UNIT_DIR}"
  cat > "${UNIT_DIR}/stayy.service" <<EOF
[Unit]
Description=Stayy Headless AI & Workspace Gateway
After=network-online.target

[Service]
Type=simple
WorkingDirectory="${REPO_ROOT}"
ExecStart="${REPO_ROOT}/.venv/bin/python" -X utf8 -m stayy.main --headless --port ${STAYY_PORT}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF
  echo "[Stayy] 已生成 systemd 用户服务单元: ${UNIT_DIR}/stayy.service"
  echo "[Stayy] 可使用以下命令启用自启: systemctl --user daemon-reload && systemctl --user enable --now stayy.service"
fi

echo "[Stayy] Linux Headless 初始化完成，直接测试启动: .venv/bin/python -X utf8 -m stayy.main --headless"
