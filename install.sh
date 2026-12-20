#!/usr/bin/env bash
# XDPGuard - installation en une commande sur Proxmox VE (8.x / 9.x)
#   bash <(curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/xdpguard/main/install.sh)
# Options :
#   --monitor        installe en mode "monitor" (compte sans bloquer)
#   --iface "eno1"   force la/les interface(s) a proteger
set -euo pipefail

REPO_URL="https://github.com/elronnegame-sketch/xdpguard.git"
SRC_DIR=/opt/xdpguard
LIB=/usr/local/lib/xdpguard
CONF_DIR=/etc/xdpguard
MODE=enforce
IFACES=""

RED=$'\e[31m'; GRN=$'\e[32m'; YLW=$'\e[33m'; BLD=$'\e[1m'; RST=$'\e[0m'
step() { echo; echo "${BLD}${GRN}==>${RST}${BLD} $*${RST}"; }
warn() { echo "${YLW}ATTENTION:${RST} $*"; }
die()  { echo "${RED}ERREUR:${RST} $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case $1 in
        --monitor) MODE=monitor ;;
        --iface) IFACES=${2:-}; shift ;;
        *) die "option inconnue: $1" ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || die "lancer en root (shell PVE)"

echo "${BLD}"
echo "  __  ______  ____   ____                     _ "
echo "  \\ \\/ /  _ \\|  _ \\ / ___|_   _  __ _ _ __ __| |"
echo "   \\  /| | | | |_) | |  _| | | |/ _\` | '__/ _\` |"
echo "   /  \\| |_| |  __/| |_| | |_| | (_| | | | (_| |"
echo "  /_/\\_\\____/|_|    \\____|\\__,_|\\__,_|_|  \\__,_|"
echo "        Anti-DDoS XDP pour Proxmox VE${RST}"

step "Verification du systeme"
if command -v pveversion >/dev/null; then
    echo "  $(pveversion)"
else
    warn "pveversion introuvable : ce n'est pas un hote Proxmox, on continue quand meme"
fi
KV=$(uname -r | cut -d. -f1-2)
if [ "$(printf '%s\n5.10\n' "$KV" | sort -V | head -1)" != "5.10" ]; then
    die "noyau $KV trop ancien (>= 5.10 requis)"
fi
echo "  noyau $(uname -r) OK"

step "Installation des dependances (clang, libbpf, bpftool...)"
export DEBIAN_FRONTEND=noninteractive
# Sans abonnement, les depots "enterprise" Proxmox renvoient 401 : ce n'est
# pas bloquant, les paquets necessaires viennent des depots Debian.
if ! apt-get update -qq 2>/tmp/xdpguard-apt.err; then
    if grep -q enterprise.proxmox.com /tmp/xdpguard-apt.err; then
        warn "depot Proxmox 'enterprise' inaccessible (pas d'abonnement) - ignore, on continue"
    else
        warn "apt-get update a signale des erreurs - on tente quand meme l'installation"
        sed 's/^/    /' /tmp/xdpguard-apt.err
    fi
fi
if ! apt-get install -y -qq clang llvm libbpf-dev bpftool python3 ethtool iproute2 git >/dev/null; then
    die "installation des paquets impossible. Si vous n'avez pas d'abonnement Proxmox, activez le depot
    'no-subscription' (Interface web > Noeud > Mises a jour > Depots) puis relancez."
fi
echo "  OK"

step "Recuperation des sources"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo /nonexistent)
if [ -f "$HERE/xdpguard.c" ]; then
    SRC=$HERE
    echo "  sources locales : $SRC"
else
    if [ -d "$SRC_DIR/.git" ]; then
        git -C "$SRC_DIR" pull -q --ff-only
    else
        rm -rf "$SRC_DIR"
        git clone -q --depth 1 "$REPO_URL" "$SRC_DIR"
    fi
    SRC=$SRC_DIR
    echo "  $REPO_URL -> $SRC"
fi

step "Compilation du programme XDP"
ARCH_INC=/usr/include/$(uname -m)-linux-gnu
mkdir -p "$LIB"
clang -O2 -g -Wall -target bpf -I"$ARCH_INC" \
    -c "$SRC/xdpguard.c" -o "$LIB/xdpguard.o"
echo "  $LIB/xdpguard.o"

step "Installation des fichiers"
install -m 0755 "$SRC/xdpguard" /usr/local/sbin/xdpguard
install -m 0644 "$SRC/helper.py" "$LIB/helper.py"
install -m 0644 "$SRC/xdpguard.service" /etc/systemd/system/xdpguard.service
install -m 0755 "$SRC/uninstall.sh" "$LIB/uninstall.sh"
mkdir -p "$CONF_DIR"

if [ -z "$IFACES" ]; then
    IFACES=$(/usr/local/sbin/xdpguard ifaces | tr '\n' ' ' | sed 's/ *$//')
fi
[ -n "$IFACES" ] || die "impossible de detecter l'interface reseau : relancer avec --iface <nic>"
echo "  interface(s) protegee(s) : ${BLD}$IFACES${RST}"

if [ ! -f "$CONF_DIR/xdpguard.conf" ]; then
    sed -e "s|^INTERFACES=.*|INTERFACES=\"$IFACES\"|" \
        -e "s|^MODE=.*|MODE=\"$MODE\"|" \
        "$SRC/xdpguard.conf" >"$CONF_DIR/xdpguard.conf"
    echo "  $CONF_DIR/xdpguard.conf cree"
else
    echo "  $CONF_DIR/xdpguard.conf existant conserve"
fi

if [ ! -f "$CONF_DIR/whitelist.txt" ]; then
    {
        echo "# IP/CIDR jamais filtrees (une par ligne). Generee a l'installation."
        echo "# Reseaux PRIVES de l'hote (cluster, corosync, ceph, stockage) :"
        ip -o addr show scope global | awk '{print $4}' | python3 -c '
import ipaddress, sys
seen = set()
for l in sys.stdin:
    n = ipaddress.ip_network(l.strip(), strict=False)
    if n.is_private and n not in seen:
        seen.add(n); print(n)'
        if [ -n "${SSH_CLIENT:-}" ]; then
            echo "# Votre IP d'administration (session SSH de l'installation) :"
            echo "${SSH_CLIENT%% *}"
        fi
    } >"$CONF_DIR/whitelist.txt"
    echo "  whitelist creee :"
    grep -v '^#' "$CONF_DIR/whitelist.txt" | sed 's/^/    /'
fi
[ -f "$CONF_DIR/blacklist.txt" ] || echo "# IP/CIDR toujours bloquees (une par ligne)" >"$CONF_DIR/blacklist.txt"

step "Optimisation du noyau (SYN cookies, files d'attente)"
cat >/etc/sysctl.d/90-xdpguard.conf <<'EOF'
# XDPGuard
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 65536
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 250000
net.ipv4.tcp_synack_retries = 2
EOF
sysctl -q -p /etc/sysctl.d/90-xdpguard.conf || true
echo "  OK"

step "Demarrage du service"
systemctl daemon-reload
systemctl enable -q xdpguard
systemctl restart xdpguard || { journalctl -u xdpguard -n 30 --no-pager; die "le service n'a pas demarre"; }
/usr/local/sbin/xdpguard status || true

echo
echo "${GRN}${BLD}XDPGuard est installe et actif.${RST}"
echo "  xdpguard top        -> trafic bloque en temps reel"
echo "  xdpguard help       -> toutes les commandes"
echo "  Desinstaller        -> bash $LIB/uninstall.sh"
