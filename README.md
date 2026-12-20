# XDPGuard — anti-DDoS XDP pour Proxmox VE

Filtre anti-DDoS basé sur **XDP/eBPF**, installable en une commande depuis le shell
Proxmox VE. Il s'attache directement à la carte réseau physique et jette les paquets
d'attaque **avant** la pile réseau Linux : l'hôte **et toutes les VMs/CT** derrière
les bridges `vmbrX` sont protégés.

En mode XDP natif, un seul cœur CPU traite plusieurs millions de paquets/s : de quoi
filtrer **jusqu'à 10 Gb/s (≈14,8 Mpps en petits paquets)** sur une carte compatible.

## Installation (shell PVE, en root)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/xdpguard/main/install.sh)
```

C'est tout. Le script :

1. installe `clang`, `libbpf-dev`, `bpftool`… ;
2. compile le programme XDP pour votre noyau ;
3. détecte la carte physique derrière `vmbr0` (bridge, bond, VLAN gérés) ;
4. met en **whitelist** vos réseaux privés (cluster, corosync, Ceph) et **votre IP SSH** ;
5. active les SYN cookies et règle le noyau ;
6. crée et démarre le service `xdpguard` (relancé à chaque boot).

Options :

```bash
# Tester sans rien bloquer (compte seulement)
bash <(curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/xdpguard/main/install.sh) --monitor
# Forcer l'interface
bash <(curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/xdpguard/main/install.sh) --iface "eno1 eno2"
```

## Ce qui est filtré

| Protection | Détail |
|---|---|
| Whitelist / blacklist | CIDR IPv4 + IPv6 (LPM trie, 260 000 entrées) |
| Limite par source | paquets/s par IP (IPv4) ou par /64 (IPv6) |
| SYN flood | SYN/s par source + SYN cookies noyau |
| UDP flood | UDP/s par source |
| Amplification / réflexion | DNS, NTP, memcached, SSDP, CLDAP, SNMP, chargen, WS-Discovery… |
| ICMP flood | ICMP/s par source (NDP IPv6 jamais limité) |
| Flags TCP invalides | NULL, XMAS, SYN+FIN, SYN+RST, FIN+RST |
| Paquets malformés | en-têtes tronqués, ports 0… |
| Fragments | limités, ou jetés (`DROP_FRAGMENTS=1`) |
| Ban automatique | toute source qui dépasse une limite est bannie N secondes |

Le trafic VLAN (802.1Q / QinQ) est analysé ; ARP, LLDP et autres protocoles L2 passent toujours.

## Commandes

```text
xdpguard status                     état, interfaces, compteurs
xdpguard top                        trafic bloqué en temps réel (pps)
xdpguard mode enforce|monitor|off   bloquer / compter seulement / désactiver
xdpguard set pps 200000             changer une limite à chaud (pps, syn, udp, icmp, amp, ban, frags)
xdpguard whitelist add 10.0.0.0/8
xdpguard blacklist add 203.0.113.0/24
xdpguard ban 198.51.100.7 3600
xdpguard unban 198.51.100.7
xdpguard bans                       bans actifs
xdpguard restart | stop
```

Configuration : `/etc/xdpguard/xdpguard.conf`, `whitelist.txt`, `blacklist.txt`, `ports.conf`.

### Règles par port (port de destination)

```text
xdpguard port-set 25565 tcp limit 500   # max 500 paquets/s par IP source vers 25565/tcp
xdpguard port-set 3306 all block        # jeter tout le trafic vers 3306 (tcp + udp)
xdpguard port-set 443 tcp allow         # exempter 443 des limites par source (pps, syn, udp)
xdpguard port-del 3306 all
xdpguard port-list
```

- `block` : tout paquet vers ce port est jeté (compteur `port_block`)
- `limit` : paquets/s **par IP source** vers ce port ; au-delà jeté (`port_limit`) + ban auto si `BAN_SECONDS > 0`
- `allow` : exempté des limites par source ; whitelist, blacklist et bans s'appliquent toujours

### API pour panneau / scripts

Code de sortie 0 = succès ; sinon code ≠ 0 et message lisible sur la dernière ligne de stderr.
Avec `--json`, seul du JSON est écrit sur stdout. Toute écriture est appliquée tout de suite
dans les maps BPF **et** sauvegardée dans `/etc/xdpguard/` (survit au redémarrage).

| Lecture | Exemple de sortie |
|---|---|
| `xdpguard status --json` | `{"loaded": true, "iface": "eno1", "attach": "native", "mode": 1}` |
| `xdpguard cfg-show --json` | `{"mode":1,"pps":100000,"syn":2000,...}` |
| `xdpguard stats --json` | `{"pass":0,...,"port_block":0,"port_limit":0}` |
| `xdpguard port-list --json` | `[{"port":25565,"proto":"tcp","action":"limit","pps":500}]` |
| `xdpguard lpm-list whitelist --json` | `["203.0.113.0/24"]` |
| `xdpguard bans --json` | `[{"ip":"198.51.100.7","expires_in":412}]` |

Écriture : `cfg-set <mode|pps|syn|udp|icmp|amp|ban_sec|drop_frag> <entier>`,
`port-set`, `port-del`, `lpm-add|lpm-del <whitelist|blacklist> <cidr>`, `ban <ip> [s]`, `unban <ip>`.

## Réglages conseillés

Les valeurs par défaut sont prudentes pour ne pas gêner du trafic légitime :

| Paramètre | Défaut | Remarque |
|---|---|---|
| `PPS_LIMIT` | 100 000 | ≈1,2 Gb/s par source. Augmentez si un client unique fait plus (backup, réplication). |
| `SYN_LIMIT` | 2 000 | nouvelles connexions/s par IP |
| `UDP_LIMIT` | 50 000 | baissez si vous n'hébergez ni jeu ni VoIP |
| `ICMP_LIMIT` | 200 | |
| `AMP_LIMIT` | 5 000 | réponses DNS/NTP/... par source |
| `BAN_SECONDS` | 60 | 0 pour désactiver |

Conseil : installez d'abord avec `--monitor`, regardez `xdpguard top` pendant quelques
heures, ajustez, puis `xdpguard mode enforce`.

## Pour vraiment tenir 10 Gb/s

- **Mode natif obligatoire** : `xdpguard status` doit afficher `xdpdrv`. Pilotes compatibles :
  Intel `ixgbe` (X520/X540/X550), `i40e` (X710/XL710), `ice` (E810), Mellanox `mlx4`/`mlx5`
  (ConnectX-3 à 7), Broadcom `bnxt_en`, `virtio_net`… En mode `xdpgeneric` le filtrage
  fonctionne mais sans les performances.
- MTU ≤ 3 000 sur la carte pour la plupart des pilotes en XDP natif (pas de jumbo frames 9000
  sur ixgbe/i40e).
- Plusieurs files RX (RSS) : `ethtool -l eno1` — le filtrage est réparti sur tous les cœurs.
- Le filtre ne peut pas protéger au-delà du **débit de votre lien** : une attaque de 40 Gb/s
  sur un port 10 Gb/s sature le lien en amont. Au-delà, il faut un filtrage chez l'hébergeur.
- Les floods SYN à IP **usurpées aléatoires** ne sont pas arrêtés par la limite par source ;
  c'est le rôle des SYN cookies activés par l'installeur.

## Notes Proxmox

- Le filtre s'applique sur la carte physique : il protège l'hôte, les VMs et les conteneurs.
- `ifreload -a` (appliquer la config réseau depuis l'interface PVE) ne retire pas XDP de la
  carte physique. Si vous changez de carte ou de bond : `xdpguard restart`.
- Les réseaux privés de l'hôte sont en whitelist : corosync/Ceph ne sont jamais limités.
- Ne bloque pas la GUI (8006) ni SSH tant que votre IP est en whitelist.

## Désinstallation

```bash
bash /usr/local/lib/xdpguard/uninstall.sh          # garde /etc/xdpguard
bash /usr/local/lib/xdpguard/uninstall.sh --purge  # supprime tout
```

## Licence

GPL-2.0
