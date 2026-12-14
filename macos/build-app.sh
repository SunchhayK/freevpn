#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_NAME="FreeVPN"
APP_BUNDLE="${SCRIPT_DIR}/build/${APP_NAME}.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

cd "${SCRIPT_DIR}"
swift build -c release

BIN_DIR="$(swift build -c release --show-bin-path)"
BIN_PATH="${BIN_DIR}/FreeVPNMenu"

if [[ ! -x "${BIN_PATH}" ]]; then
  echo "Error: release binary not found at ${BIN_PATH}" >&2
  exit 1
fi

mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp -f "${BIN_PATH}" "${MACOS_DIR}/FreeVPNMenu"
chmod +x "${MACOS_DIR}/FreeVPNMenu"

# Ship the CLI inside the bundle so the app has a trusted fallback
# (Contents/Resources/us-proxy) instead of searching the filesystem for one.
REPO_ROOT="${SCRIPT_DIR}/.."
rm -rf "${RESOURCES_DIR}/us_proxy"
cp -f "${REPO_ROOT}/us-proxy" "${RESOURCES_DIR}/us-proxy"
chmod +x "${RESOURCES_DIR}/us-proxy"
rsync -a --exclude '__pycache__' --exclude '*.pyc' "${REPO_ROOT}/us_proxy" "${RESOURCES_DIR}/"

APP_VERSION="$(python3 -c 'import re, pathlib; m = re.search(r"__version__\s*=\s*\"([^\"]+)\"", pathlib.Path("../us_proxy/__init__.py").read_text()); print(m.group(1) if m else "3.5.0")' 2>/dev/null || echo "3.5.0")"
BUILD_NUMBER="$(git -C "${SCRIPT_DIR}/.." rev-list --count HEAD 2>/dev/null || echo "1")"

cat > "${CONTENTS_DIR}/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>FreeVPN</string>
    <key>CFBundleExecutable</key>
    <string>FreeVPNMenu</string>
    <key>CFBundleIdentifier</key>
    <string>com.usproxy.freevpn</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>FreeVPN</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUMBER}</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

codesign --force --sign - "${APP_BUNDLE}"
echo "Built ${APP_BUNDLE} (v${APP_VERSION}, build ${BUILD_NUMBER})"
