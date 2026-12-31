#!/system/bin/sh
# Controller for tsubasa-webui (local control panel for yamabiko sidecars)

export PATH="/data/adb/box_bll/bin:/system/bin:/system/xbin:/vendor/bin:/sbin:$PATH"

BOX_PATH="/data/adb/box_bll"
BOX_CONFIG="${BOX_PATH}/scripts/box.config"
if [ -f "${BOX_CONFIG}" ]; then
  # shellcheck disable=SC1090
  . "${BOX_CONFIG}"
fi

box_path="${box_path:-$BOX_PATH}"
run_path="${run_path:-${box_path}/run}"
CONF_DIR="${box_path}/tsubasa"
BIN="${box_path}/bin/tsubasa-webui"
SIDECAR="${box_path}/scripts/tsubasa-sidecar.sh"
YAMABIKO_BIN="${box_path}/bin/yamabiko"
CLASH_CFG="${box_path}/clash/config.yaml"
BOOT_SCRIPT="/data/adb/service.d/99-tsubasa-surfing.sh"
ENV_FILE="${CONF_DIR}/webui.env"

WEBUI_LISTEN="127.0.0.1:19300"
WEBUI_MEM_LIMIT="32MiB"
if [ -f "${ENV_FILE}" ]; then
  # shellcheck disable=SC1090
  . "${ENV_FILE}"
fi

PID_FILE="${run_path}/tsubasa-webui.pid"
LOG_FILE="${run_path}/tsubasa-webui.log"

get_pid() {
  if [ -f "${PID_FILE}" ]; then
    local pid
    pid=$(cat "${PID_FILE}" 2>/dev/null)
    if [ -n "${pid}" ] && [ -d "/proc/${pid}" ] && grep -q "tsubasa-webui" "/proc/${pid}/cmdline" 2>/dev/null; then
      echo "${pid}"
      return 0
    fi
  fi
  return 1
}

health_ok() {
  local url="http://${WEBUI_LISTEN}/healthz"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 2 "${url}" >/dev/null 2>&1 && return 0
  fi
  if [ -x "${box_path}/bin/busybox" ]; then
    "${box_path}/bin/busybox" wget -qO- -T 2 "${url}" >/dev/null 2>&1 && return 0
  elif command -v busybox >/dev/null 2>&1; then
    busybox wget -qO- -T 2 "${url}" >/dev/null 2>&1 && return 0
  fi
  local port hex
  port=$(echo "${WEBUI_LISTEN}" | awk -F: '{print $NF}')
  if [ -n "${port}" ]; then
    hex=$(printf '%04X' "${port}" 2>/dev/null)
    if [ -n "${hex}" ] && grep -q ":${hex} .* 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

start_panel() {
  mkdir -p "${run_path}"
  local pid i=0
  if pid=$(get_pid); then
    echo "[OK] tsubasa-webui already running (PID=${pid}, http://${WEBUI_LISTEN})"
    return 0
  fi
  if [ ! -x "${BIN}" ]; then
    echo "[ERR] missing executable: ${BIN}" >&2
    return 1
  fi
  [ -f "${LOG_FILE}" ] && mv -f "${LOG_FILE}" "${LOG_FILE}.bak" 2>/dev/null || true
  echo "[INFO] starting tsubasa-webui (listen=${WEBUI_LISTEN}, GOMEMLIMIT=${WEBUI_MEM_LIMIT})..."
  GOMEMLIMIT="${WEBUI_MEM_LIMIT}" nohup "${BIN}" \
    -listen "${WEBUI_LISTEN}" \
    -box-path "${box_path}" \
    -conf-dir "${CONF_DIR}" \
    -run-dir "${run_path}" \
    -yamabiko-bin "${YAMABIKO_BIN}" \
    -sidecar "${SIDECAR}" \
    -clash-config "${CLASH_CFG}" \
    -boot-script "${BOOT_SCRIPT}" \
    </dev/null >>"${LOG_FILE}" 2>&1 &
  pid=$!
  echo "${pid}" > "${PID_FILE}"

  while [ "${i}" -lt 30 ]; do
    if health_ok; then
      echo "[OK] tsubasa-webui ready (PID=${pid}, http://${WEBUI_LISTEN})"
      return 0
    fi
    if ! get_pid >/dev/null; then
      break
    fi
    sleep 0.2
    i=$((i + 1))
  done
  echo "[ERR] tsubasa-webui failed to start; recent log:" >&2
  tail -n 20 "${LOG_FILE}" 2>/dev/null >&2 || true
  return 1
}

stop_panel() {
  local pid waited=0
  if ! pid=$(get_pid); then
    rm -f "${PID_FILE}"
    echo "[OK] tsubasa-webui not running"
    return 0
  fi
  echo "[INFO] stopping tsubasa-webui (PID=${pid})..."
  kill "${pid}" 2>/dev/null || true
  while get_pid >/dev/null && [ "${waited}" -lt 20 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  if get_pid >/dev/null; then
    kill -9 "${pid}" 2>/dev/null || true
  fi
  rm -f "${PID_FILE}"
  echo "[OK] tsubasa-webui stopped"
}

status_panel() {
  local pid
  if pid=$(get_pid); then
    echo "[RUNNING] tsubasa-webui PID=${pid} http://${WEBUI_LISTEN}"
    awk '/VmRSS/ { printf "  RSS: %.2f MB\n", $2/1024; exit }' "/proc/${pid}/status" 2>/dev/null || true
    if health_ok; then
      echo "  [OK] healthz ok"
    else
      echo "  [WARN] healthz check failed"
    fi
    return 0
  fi
  echo "[STOPPED] tsubasa-webui (configured http://${WEBUI_LISTEN})"
  return 1
}

cmd="${1:-status}"
case "${cmd}" in
  start)   start_panel ;;
  stop)    stop_panel ;;
  restart) stop_panel; start_panel ;;
  status)  status_panel ;;
  logs)
    lines="${2:-60}"
    [ -f "${LOG_FILE}" ] && tail -n "${lines}" "${LOG_FILE}" || echo "[INFO] no log: ${LOG_FILE}"
    ;;
  *)
    echo "Usage: $0 {start|stop|restart|status|logs [lines]}"
    exit 1
    ;;
esac
