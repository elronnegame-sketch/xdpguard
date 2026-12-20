#!/usr/bin/env bash
# XDPGuard - desinstallation (ajouter --purge pour supprimer aussi /etc/xdpguard)
set -u
[ "$(id -u)" -eq 0 ] || { echo "lancer en root" >&2; exit 1; }

systemctl disable --now xdpguard 2>/dev/null
[ -x /usr/local/sbin/xdpguard ] && /usr/local/sbin/xdpguard stop 2>/dev/null
rm -f /etc/systemd/system/xdpguard.service /usr/local/sbin/xdpguard /etc/sysctl.d/90-xdpguard.conf
rm -rf /usr/local/lib/xdpguard /opt/xdpguard /sys/fs/bpf/xdpguard /run/xdpguard
systemctl daemon-reload
if [ "${1:-}" = "--purge" ]; then
    rm -rf /etc/xdpguard
    echo "Configuration supprimee."
else
    echo "Configuration conservee dans /etc/xdpguard (--purge pour la supprimer)."
fi
echo "XDPGuard desinstalle."
