#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${PROJECT_DIR}/.." && pwd)"

VERSION="${1:-}"
if [[ -z "${VERSION}" ]]; then
  VERSION="$(awk -F'=' '/^version[[:space:]]*=/{gsub(/["[:space:]]/, "", $2); print $2; exit}' "${PROJECT_DIR}/Cargo.toml")"
  VERSION="${VERSION:-0.4.17}"
fi
VERSION="${VERSION#v}"
ARCH_RAW="$(uname -m)"
case "${ARCH_RAW}" in
  x86_64|amd64) DEB_ARCH="amd64" ;;
  aarch64|arm64) DEB_ARCH="arm64" ;;
  *) DEB_ARCH="${ARCH_RAW}" ;;
esac

BIN_PATH="${PROJECT_DIR}/target/release/tachyon"
if [[ ! -f "${BIN_PATH}" ]]; then
  echo "==> Building tachyon-desktop (release)..."
  cargo build --release --manifest-path "${PROJECT_DIR}/Cargo.toml"
fi

DIST_DIR="${ROOT_DIR}/dist"
STAGE_DEB="${DIST_DIR}/deb-stage"
rm -rf "${STAGE_DEB}"
mkdir -p "${STAGE_DEB}/DEBIAN"
mkdir -p "${STAGE_DEB}/usr/bin"
mkdir -p "${STAGE_DEB}/usr/share/applications"
mkdir -p "${STAGE_DEB}/usr/share/icons/hicolor/scalable/apps"
mkdir -p "${STAGE_DEB}/usr/share/polkit-1/actions"

cp "${BIN_PATH}" "${DIST_DIR}/tachyon-desktop-linux-${DEB_ARCH}"
chmod 0755 "${DIST_DIR}/tachyon-desktop-linux-${DEB_ARCH}"
cp "${BIN_PATH}" "${STAGE_DEB}/usr/bin/tachyon-desktop"
chmod 0755 "${STAGE_DEB}/usr/bin/tachyon-desktop"

cat > "${STAGE_DEB}/usr/share/applications/tachyon-desktop.desktop" << 'EOF'
[Desktop Entry]
Type=Application
Name=Tachyon
GenericName=Routing & Tunneling Client
Comment=Нативный клиент маршрутизации и туннелирования Tachyon (Desync)
Exec=/usr/bin/tachyon-desktop %u
Icon=tachyon-desktop
Terminal=false
Categories=Network;Security;VPN;
MimeType=x-scheme-handler/tachyon;
StartupWMClass=io.tachyon.desktop
EOF

cat > "${STAGE_DEB}/usr/share/icons/hicolor/scalable/apps/tachyon-desktop.svg" << 'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <rect width="256" height="256" rx="56" fill="#0B0B0D"/>
  <rect x="4" y="4" width="248" height="248" rx="52" fill="none" stroke="#26262B" stroke-width="4"/>
  <path d="M146 36L68 140h54l-12 80 78-104h-54L146 36z" fill="#6FD08C"/>
</svg>
EOF

cat > "${STAGE_DEB}/usr/share/polkit-1/actions/io.tachyon.desktop.policy" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>Tachyon</vendor>
  <vendor_url>https://github.com/Dushnilin/tachyon-desktop</vendor_url>
  <action id="io.tachyon.desktop.run-core">
    <description>Run Tachyon privileged network helper</description>
    <description xml:lang="ru">Запуск привилегированного сетевого модуля Tachyon</description>
    <message>Authentication is required to configure the Tachyon virtual network interface</message>
    <message xml:lang="ru">Для настройки виртуального сетевого интерфейса Tachyon требуются права администратора</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/bin/tachyon-desktop</annotate>
  </action>
</policyconfig>
EOF

INSTALLED_SIZE="$(du -sk "${STAGE_DEB}/usr" | awk '{print $1}')"
BASE_DEPS="libxkbcommon0, libxkbcommon-x11-0, libxcb1, libwayland-client0, libvulkan1 | mesa-vulkan-drivers, libcap2-bin, policykit-1"
DEB_DEPS="${BASE_DEPS}"
if command -v dpkg-shlibdeps >/dev/null 2>&1; then
  SHLIB_OUT="$(dpkg-shlibdeps -O "${STAGE_DEB}/usr/bin/tachyon-desktop" 2>/dev/null | sed -n 's/^shlibs:Depends=//p' || true)"
  if [[ -n "${SHLIB_OUT}" ]]; then
    DEB_DEPS="${SHLIB_OUT}, libcap2-bin, policykit-1"
  fi
fi

cat > "${STAGE_DEB}/DEBIAN/control" << EOF
Package: tachyon-desktop
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: ${DEB_DEPS}
Maintainer: Dushnilin <https://github.com/Dushnilin>
Description: Tachyon Routing & Tunneling Client (tachyon-core embedded)
 Нативный кроссплатформенный клиент Tachyon со встроенным движком tachyon-core,
 адаптивной десинхронизацией пакетов (Desync AdaptiveBrain) и маршрутизацией tachyon-lists.
EOF

cat > "${STAGE_DEB}/DEBIAN/postinst" << 'EOF'
#!/bin/sh
set -e
SETCAP_BIN=""
for cand in "$(command -v setcap 2>/dev/null || true)" /usr/sbin/setcap /sbin/setcap; do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
        SETCAP_BIN="$cand"
        break
    fi
done
if [ -n "$SETCAP_BIN" ] && [ -f /usr/bin/tachyon-desktop ]; then
    "$SETCAP_BIN" cap_net_admin,cap_net_raw+eip /usr/bin/tachyon-desktop || true
fi
exit 0
EOF
chmod 0755 "${STAGE_DEB}/DEBIAN/postinst"

cat > "${STAGE_DEB}/DEBIAN/prerm" << 'EOF'
#!/bin/sh
set -e
pkill -x tachyon-desktop >/dev/null 2>&1 || true
exit 0
EOF
chmod 0755 "${STAGE_DEB}/DEBIAN/prerm"

DEB_OUT="${DIST_DIR}/tachyon-desktop_${VERSION}_${DEB_ARCH}.deb"
dpkg-deb --build --root-owner-group "${STAGE_DEB}" "${DEB_OUT}"
echo "==> Created Debian package: ${DEB_OUT}"

# Also create portable .tar.gz with install.sh for Arch / Fedora / other distros
STAGE_TAR="${DIST_DIR}/tachyon-linux-${DEB_ARCH}"
rm -rf "${STAGE_TAR}"
mkdir -p "${STAGE_TAR}"
cp "${BIN_PATH}" "${STAGE_TAR}/tachyon-desktop"
cp "${STAGE_DEB}/usr/share/applications/tachyon-desktop.desktop" "${STAGE_TAR}/"
cp "${STAGE_DEB}/usr/share/icons/hicolor/scalable/apps/tachyon-desktop.svg" "${STAGE_TAR}/"
cp "${STAGE_DEB}/usr/share/polkit-1/actions/io.tachyon.desktop.policy" "${STAGE_TAR}/"

cat > "${STAGE_TAR}/install.sh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sudo install -Dm755 "${DIR}/tachyon-desktop" /usr/bin/tachyon-desktop
sudo install -Dm644 "${DIR}/tachyon-desktop.desktop" /usr/share/applications/tachyon-desktop.desktop
sudo install -Dm644 "${DIR}/tachyon-desktop.svg" /usr/share/icons/hicolor/scalable/apps/tachyon-desktop.svg
if [[ -d /usr/share/polkit-1/actions ]]; then
  sudo install -Dm644 "${DIR}/io.tachyon.desktop.policy" /usr/share/polkit-1/actions/io.tachyon.desktop.policy || true
fi
SETCAP_BIN=""
for cand in "$(command -v setcap 2>/dev/null || true)" /usr/sbin/setcap /sbin/setcap; do
  if [[ -n "${cand}" && -x "${cand}" ]]; then
    SETCAP_BIN="${cand}"
    break
  fi
done
if [[ -n "${SETCAP_BIN}" ]]; then
  sudo "${SETCAP_BIN}" cap_net_admin,cap_net_raw+eip /usr/bin/tachyon-desktop || true
fi
echo "Tachyon установлен в /usr/bin/tachyon-desktop (с правами CAP_NET_ADMIN для TUN и Desync)!"
EOF
chmod 0755 "${STAGE_TAR}/install.sh"

TAR_OUT="${DIST_DIR}/tachyon-linux-${DEB_ARCH}.tar.gz"
tar -C "${DIST_DIR}" -czf "${TAR_OUT}" "tachyon-linux-${DEB_ARCH}"
echo "==> Created portable tarball: ${TAR_OUT}"
