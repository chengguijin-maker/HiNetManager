#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
UI_DIR="${HYNET_UI_DIR:-/home/jinchenggui/_rt/cache/hynet-manager/ui}"
WORK_DIR="${HYNET_WORK_DIR:-/home/jinchenggui/_rt/cache/hynet-manager}"
CONFIG_OUT="${HYNET_CONFIG:-/home/jinchenggui/_rt/tmp/hynet-manager/runtime-config.yaml}"
CTL_ADDR="${HYNET_CTL_ADDR:-127.0.0.1:19090}"
MIXED_PORT="${HYNET_MIXED_PORT:-17890}"
OFFICE_PORT="${HYNET_OFFICE_PORT:-17820}"
PLATFORM="${HYNET_PLATFORM:-wsl}"
SUB_CRED="${HYNET_SUB_CRED:-}"
DRY_RUN=0

usage() {
  cat <<'EOF'
用法: ./hynet/start-webui.sh [选项]

选项:
  --bin <path>         指定 hynet-manager / mihomo 可执行文件路径
  --config <path>      指定已有 YAML 配置文件（跳过自动生成）
  --platform <p>       生成配置的目标平台: wsl|windows（默认: wsl）
  --sub-cred <id>      可选：经 device-ctx cred-get 合并私有订阅
  --dry-run            仅生成配置并做启动前检查（含 -t 配置校验），不实际拉起进程
  -h, --help           显示帮助
EOF
}

BIN_PATH="${HYNET_BIN:-}"
CUSTOM_CONFIG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin) BIN_PATH="$2"; shift 2 ;;
    --config) CUSTOM_CONFIG="$2"; shift 2 ;;
    --platform) PLATFORM="$2"; shift 2 ;;
    --sub-cred) SUB_CRED="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 1 ;;
  esac
done

if [[ ! -f "${UI_DIR}/index.html" ]]; then
  echo "[error] WebUI 静态资源缺失: ${UI_DIR}/index.html" >&2
  exit 1
fi

if [[ -n "$CUSTOM_CONFIG" ]]; then
  CONFIG_PATH="$CUSTOM_CONFIG"
else
  GEN_ARGS=(
    --platform "$PLATFORM"
    --port-ctl "$CTL_ADDR"
    --port-mixed "$MIXED_PORT"
    --port-office "$OFFICE_PORT"
    --ui-dir "$UI_DIR"
    --out "$CONFIG_OUT"
  )
  if [[ -n "$SUB_CRED" ]]; then
    GEN_ARGS+=(--sub-cred "$SUB_CRED")
  fi
  node "${SCRIPT_DIR}/gen-config.mjs" "${GEN_ARGS[@]}"
  CONFIG_PATH="$CONFIG_OUT"
fi

if [[ -z "$BIN_PATH" ]]; then
  for candidate in \
    "${REPO_ROOT}/bin/hynet-manager" \
    "/home/jinchenggui/work/workspace/hynet-manager/bin/hynet-manager" \
    "/home/jinchenggui/_rt/tmp/hynet-manager/baseline-mihomo" \
    "$(command -v hynet-manager 2>/dev/null || true)" \
    "$(command -v mihomo 2>/dev/null || true)"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      BIN_PATH="$candidate"
      break
    fi
  done
fi

mkdir -p "$WORK_DIR"
export SAFE_PATHS="${UI_DIR}${SAFE_PATHS:+:${SAFE_PATHS}}"

echo "=========================================="
echo "HyNet Manager WebUI 启动信息"
echo "  WebUI 访问地址 : http://${CTL_ADDR}/ui/"
echo "  Mixed 代理端口 : 127.0.0.1:${MIXED_PORT}"
echo "  Office 专用端口: 127.0.0.1:${OFFICE_PORT}"
echo "  UI 静态目录    : ${UI_DIR}"
echo "  工作目录       : ${WORK_DIR}"
echo "  配置文件       : ${CONFIG_PATH}"
echo "  内核二进制     : ${BIN_PATH:-未找到}"
echo "=========================================="

if [[ "$DRY_RUN" -eq 1 ]]; then
  if [[ -n "$BIN_PATH" && -x "$BIN_PATH" ]]; then
    "$BIN_PATH" -t -d "$WORK_DIR" -f "$CONFIG_PATH"
  fi
  echo "[dry-run] 检查通过，未拉起核心进程。"
  exit 0
fi

if [[ -z "$BIN_PATH" || ! -x "$BIN_PATH" ]]; then
  echo "[error] 未找到可执行的 hynet-manager 二进制，请通过 --bin 指定或先执行 make hynet-linux。" >&2
  exit 1
fi

exec "$BIN_PATH" -d "$WORK_DIR" -f "$CONFIG_PATH"
