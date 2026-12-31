#!/system/bin/sh
# Installer / Upgrader for tsubasa-webui v1.0.1 (preserves existing yamabiko-*.toml and Surfing config.yaml)
set -e

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERR] please run as root (su -c 'sh install-webui.sh')" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BOX_PATH="/data/adb/box_bll"
TSUBASA_DIR="${BOX_PATH}/tsubasa"
SERVICE_D="/data/adb/service.d"
BOOT_SCRIPT="${SERVICE_D}/99-tsubasa-surfing.sh"

if [ ! -d "${BOX_PATH}" ]; then
  echo "[ERR] ${BOX_PATH} not found. Is Surfing installed?" >&2
  exit 1
fi

mkdir -p "${BOX_PATH}/bin" "${BOX_PATH}/scripts" "${BOX_PATH}/run" "${TSUBASA_DIR}" "${SERVICE_D}"

# Stop existing webui if running
if [ -x "${BOX_PATH}/scripts/tsubasa-webui.sh" ]; then
  "${BOX_PATH}/scripts/tsubasa-webui.sh" stop || true
fi

cp -f "${PKG_DIR}/bin/tsubasa-webui" "${BOX_PATH}/bin/tsubasa-webui"
chmod 755 "${BOX_PATH}/bin/tsubasa-webui"

cp -f "${SCRIPT_DIR}/tsubasa-webui.sh" "${BOX_PATH}/scripts/tsubasa-webui.sh"
chmod 755 "${BOX_PATH}/scripts/tsubasa-webui.sh"

cp -f "${SCRIPT_DIR}/tsubasa-sidecar.sh" "${BOX_PATH}/scripts/tsubasa-sidecar.sh"
chmod 755 "${BOX_PATH}/scripts/tsubasa-sidecar.sh"

if [ ! -f "${TSUBASA_DIR}/webui.env" ]; then
  cat > "${TSUBASA_DIR}/webui.env" <<'ENV'
# Managed by tsubasa-webui
WEBUI_LISTEN="127.0.0.1:19300"
WEBUI_MEM_LIMIT="32MiB"
AUTOSTART_SIDECAR=1
AUTOSTART_WEBUI=1
ENV
  chmod 600 "${TSUBASA_DIR}/webui.env"
fi

cat > "${BOOT_SCRIPT}" <<'BOOT'
#!/system/bin/sh
(
  until [ "$(getprop sys.boot_completed)" = "1" ]; do
    sleep 3
  done
  sleep 5
  AUTOSTART_SIDECAR=1
  AUTOSTART_WEBUI=1
  if [ -f /data/adb/box_bll/tsubasa/webui.env ]; then
    . /data/adb/box_bll/tsubasa/webui.env
  fi
  if [ "${AUTOSTART_SIDECAR:-1}" = "1" ] && [ -x /data/adb/box_bll/scripts/tsubasa-sidecar.sh ]; then
    /data/adb/box_bll/scripts/tsubasa-sidecar.sh start
  fi
  if [ "${AUTOSTART_WEBUI:-1}" = "1" ] && [ -x /data/adb/box_bll/scripts/tsubasa-webui.sh ]; then
    /data/adb/box_bll/scripts/tsubasa-webui.sh start
  fi
) &
BOOT
chmod 755 "${BOOT_SCRIPT}"

echo "[INFO] installed version: $("${BOX_PATH}/bin/tsubasa-webui" -version 2>&1 || true)"

"${BOX_PATH}/scripts/tsubasa-webui.sh" restart
"${BOX_PATH}/scripts/tsubasa-webui.sh" status

echo ""
echo "[DONE] tsubasa-webui v1.0.1 is ready!"
echo "  Open on phone browser: http://127.0.0.1:19300"
echo "  Tip: Refresh page if already open (Hide-IP mode is ON by default)."
echo "  Note: Existing yamabiko-*.toml and Surfing config.yaml were NOT modified."
