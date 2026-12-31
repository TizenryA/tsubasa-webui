#!/system/bin/sh
# Uninstalls ONLY tsubasa-webui; keeps yamabiko sidecars and configs intact.
set -e

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERR] please run as root" >&2
  exit 1
fi

BOX_PATH="/data/adb/box_bll"
BOOT_SCRIPT="/data/adb/service.d/99-tsubasa-surfing.sh"

if [ -x "${BOX_PATH}/scripts/tsubasa-webui.sh" ]; then
  "${BOX_PATH}/scripts/tsubasa-webui.sh" stop || true
fi

rm -f "${BOX_PATH}/scripts/tsubasa-webui.sh"
rm -f "${BOX_PATH}/bin/tsubasa-webui"
rm -f "${BOX_PATH}/run/tsubasa-webui.pid" "${BOX_PATH}/run/tsubasa-webui.log" "${BOX_PATH}/run/tsubasa-webui.log.bak"
rm -f "${BOX_PATH}/tsubasa/webui.env"

if [ -f "${BOOT_SCRIPT}" ]; then
  cat > "${BOOT_SCRIPT}" <<'BOOT'
#!/system/bin/sh
(
  until [ "$(getprop sys.boot_completed)" = "1" ]; do
    sleep 3
  done
  sleep 5
  if [ -x /data/adb/box_bll/scripts/tsubasa-sidecar.sh ]; then
    /data/adb/box_bll/scripts/tsubasa-sidecar.sh start
  fi
) &
BOOT
  chmod 755 "${BOOT_SCRIPT}"
fi

echo "[DONE] tsubasa-webui removed. Yamabiko sidecars and configurations were kept untouched."
