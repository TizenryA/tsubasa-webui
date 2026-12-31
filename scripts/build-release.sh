#!/bin/sh
# Reproducible release builder for tsubasa-webui (linux/arm64 static binary)
set -e

VER="${1:-v1.0.1}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="${ROOT}/dist"
STAGE="${DIST}/tsubasa-webui-${VER}"
ZIP="${DIST}/tsubasa-webui-${VER}.zip"

cd "${ROOT}"

for f in scripts/tsubasa-sidecar.sh scripts/tsubasa-webui.sh scripts/install-webui.sh scripts/uninstall-webui.sh; do
  sh -n "${f}"
done

rm -rf "${STAGE}" "${ZIP}"
mkdir -p "${STAGE}/bin" "${STAGE}/scripts"

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "${STAGE}/bin/tsubasa-webui" .
chmod 755 "${STAGE}/bin/tsubasa-webui"

cp -f scripts/tsubasa-sidecar.sh scripts/tsubasa-webui.sh scripts/install-webui.sh scripts/uninstall-webui.sh "${STAGE}/scripts/"
chmod 755 "${STAGE}/scripts/"*.sh
cp -f README.md "${STAGE}/README.md"

(
  cd "${DIST}"
  zip -r -9 "tsubasa-webui-${VER}.zip" "tsubasa-webui-${VER}" >/dev/null
  sha256sum "tsubasa-webui-${VER}.zip" > SHA256SUMS.txt
)

echo "[OK] Built ${ZIP}"
cat "${DIST}/SHA256SUMS.txt"
