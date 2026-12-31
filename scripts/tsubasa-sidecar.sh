#!/system/bin/sh
# Multi-instance controller for yamabiko v314.03 sidecars alongside Surfing (TPROXY)
# Manages every /data/adb/box_bll/tsubasa/yamabiko-*.toml using box_user_group (root:net_admin)
# for CAP_NET_RAW (faketcp-auto) and TPROXY anti-loop bypass.

export PATH="/data/adb/box_bll/bin:/system/bin:/system/xbin:/vendor/bin:/sbin:$PATH"

BOX_PATH="/data/adb/box_bll"
BOX_CONFIG="${BOX_PATH}/scripts/box.config"
if [ -f "${BOX_CONFIG}" ]; then
  # shellcheck disable=SC1090
  . "${BOX_CONFIG}"
fi

box_path="${box_path:-$BOX_PATH}"
run_path="${run_path:-${box_path}/run}"
box_user_group="${box_user_group:-root:net_admin}"
BIN="${box_path}/bin/yamabiko"
CONF_DIR="${box_path}/tsubasa"
if [ -f "${CONF_DIR}/sidecar.env" ]; then
  # shellcheck disable=SC1090
  . "${CONF_DIR}/sidecar.env"
fi
MEM_LIMIT="${GOMEMLIMIT:-96MiB}"

find_busybox() {
  if [ -x "${box_path}/bin/busybox" ]; then
    echo "${box_path}/bin/busybox"
  elif command -v busybox >/dev/null 2>&1; then
    command -v busybox
  else
    echo ""
  fi
}

parse_port() {
  local conf="$1" key="$2"
  sed -n "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*\"[^\"]*:\([0-9][0-9]*\)\".*/\1/p" "${conf}" | head -n 1
}

get_pid() {
  local pid_file="$1"
  if [ -f "${pid_file}" ]; then
    local pid
    pid=$(cat "${pid_file}" 2>/dev/null)
    if [ -n "${pid}" ] && [ -d "/proc/${pid}" ] && grep -q "yamabiko" "/proc/${pid}/cmdline" 2>/dev/null; then
      echo "${pid}"
      return 0
    fi
  fi
  return 1
}

port_listening() {
  local port="$1" hex
  if command -v ss >/dev/null 2>&1 && ss -tln 2>/dev/null | grep -q ":${port} "; then
    return 0
  fi
  hex=$(printf '%04X' "${port}" 2>/dev/null)
  if [ -n "${hex}" ] && grep -q ":${hex} .* 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
    return 0
  fi
  return 1
}

wait_listen() {
  local pid_file="$1" port="$2" max_tries="${3:-40}" i=0
  while [ "${i}" -lt "${max_tries}" ]; do
    if port_listening "${port}"; then
      return 0
    fi
    if ! get_pid "${pid_file}" >/dev/null; then
      return 1
    fi
    sleep 0.25
    i=$((i + 1))
  done
  return 1
}

list_confs() {
  local target="${1:-}"
  if [ -n "${target}" ]; then
    if [ -f "${CONF_DIR}/yamabiko-${target}.toml" ]; then
      echo "${CONF_DIR}/yamabiko-${target}.toml"
    elif [ -f "${CONF_DIR}/${target}.toml" ]; then
      echo "${CONF_DIR}/${target}.toml"
    else
      echo "[ERR] config not found for node: ${target}" >&2
      return 1
    fi
    return 0
  fi
  for f in "${CONF_DIR}"/yamabiko-*.toml; do
    [ -f "${f}" ] && echo "${f}"
  done
}

start_one() {
  local conf="$1"
  local name pid_file log_file port bb pid
  name=$(basename "${conf}" .toml)
  pid_file="${run_path}/${name}.pid"
  log_file="${run_path}/${name}.log"
  port=$(parse_port "${conf}" "socks-listen")

  mkdir -p "${run_path}"
  if pid=$(get_pid "${pid_file}"); then
    echo "[OK] ${name} already running (PID=${pid}, port=${port})"
    return 0
  fi
  [ -x "${BIN}" ] || { echo "[ERR] missing executable: ${BIN}" >&2; return 1; }
  [ -n "${port}" ] || { echo "[ERR] no socks-listen port in ${conf}" >&2; return 1; }
  bb=$(find_busybox)
  [ -n "${bb}" ] || { echo "[ERR] busybox not found (needed for setuidgid ${box_user_group})" >&2; return 1; }

  [ -f "${log_file}" ] && mv -f "${log_file}" "${log_file}.bak" 2>/dev/null || true
  echo "[INFO] starting ${name} as ${box_user_group} (port=${port}, GOMEMLIMIT=${MEM_LIMIT})..."
  GOMEMLIMIT="${MEM_LIMIT}" nohup "${bb}" setuidgid "${box_user_group}" "${BIN}" -config "${conf}" </dev/null >>"${log_file}" 2>&1 &
  pid=$!
  echo "${pid}" > "${pid_file}"

  if wait_listen "${pid_file}" "${port}" 40; then
    echo "[OK] ${name} ready (PID=${pid}, SOCKS5 127.0.0.1:${port})"
    return 0
  fi
  echo "[ERR] ${name} failed to listen on 127.0.0.1:${port}; recent log:" >&2
  tail -n 25 "${log_file}" 2>/dev/null >&2 || true
  return 1
}

stop_one() {
  local conf="$1"
  local name pid_file pid waited=0
  name=$(basename "${conf}" .toml)
  pid_file="${run_path}/${name}.pid"
  if ! pid=$(get_pid "${pid_file}"); then
    rm -f "${pid_file}"
    echo "[OK] ${name} not running"
    return 0
  fi
  echo "[INFO] stopping ${name} (PID=${pid})..."
  kill "${pid}" 2>/dev/null || true
  while get_pid "${pid_file}" >/dev/null && [ "${waited}" -lt 20 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  if get_pid "${pid_file}" >/dev/null; then
    kill -9 "${pid}" 2>/dev/null || true
  fi
  rm -f "${pid_file}"
  echo "[OK] ${name} stopped"
}

status_one() {
  local conf="$1"
  local name pid_file port pid
  name=$(basename "${conf}" .toml)
  pid_file="${run_path}/${name}.pid"
  port=$(parse_port "${conf}" "socks-listen")
  if pid=$(get_pid "${pid_file}"); then
    echo "[RUNNING] ${name} PID=${pid} port=${port} $(stat -c 'uid=%u gid=%g' "/proc/${pid}" 2>/dev/null || true)"
    awk '/VmRSS/ { printf "  RSS: %.2f MB\n", $2/1024; exit }' "/proc/${pid}/status" 2>/dev/null || true
    return 0
  fi
  echo "[STOPPED] ${name} port=${port}"
  return 1
}

check_one() {
  local conf="$1"
  local name port ctrl bb
  name=$(basename "${conf}" .toml)
  port=$(parse_port "${conf}" "socks-listen")
  ctrl=$(parse_port "${conf}" "control")
  status_one "${conf}" || return 1
  if port_listening "${port}"; then
    echo "  [OK] listening on 127.0.0.1:${port}"
  else
    echo "  [ERR] 127.0.0.1:${port} not listening" >&2
    return 1
  fi
  if [ -S "${CONF_DIR}/${name}.sock" ]; then
    echo "  [OK] control socket ready: ${CONF_DIR}/${name}.sock"
  fi
  if [ -n "${ctrl}" ]; then
    bb=$(find_busybox)
    if command -v curl >/dev/null 2>&1; then
      echo "  [STATUS] $(curl -fsS --max-time 3 "http://127.0.0.1:${ctrl}/status" 2>/dev/null | tr '\n' ' ' | cut -c 1-240)"
    elif [ -n "${bb}" ]; then
      echo "  [STATUS] $("${bb}" wget -qO- -T 3 "http://127.0.0.1:${ctrl}/status" 2>/dev/null | tr '\n' ' ' | cut -c 1-240)"
    fi
  fi
}

cmd="${1:-status}"
target="${2:-}"
rc=0

if [ "${cmd}" = "logs" ]; then
  node="${2:-node1}"
  lines="${3:-50}"
  lf="${run_path}/yamabiko-${node}.log"
  [ -f "${lf}" ] && tail -n "${lines}" "${lf}" || echo "[INFO] no log: ${lf}"
  exit 0
fi

confs=$(list_confs "${target}") || exit 1
[ -n "${confs}" ] || { echo "[WARN] no yamabiko-*.toml in ${CONF_DIR}"; exit 0; }

for conf in ${confs}; do
  case "${cmd}" in
    start)   start_one "${conf}" || rc=1 ;;
    stop)    stop_one "${conf}" || rc=1 ;;
    restart) stop_one "${conf}"; start_one "${conf}" || rc=1 ;;
    status)  status_one "${conf}" || rc=1 ;;
    check)   check_one "${conf}" || rc=1 ;;
    *)
      echo "Usage: $0 {start|stop|restart|status|check|logs [node-id] [lines]}"
      exit 1
      ;;
  esac
done
exit "${rc}"
