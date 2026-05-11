#!/usr/bin/env bash
set -euo pipefail

# WireGuard One-Click for Ubuntu 24.04 / 26.04 LTS (kernel 6.x or 7.x)
# - Robust IP allocator (unique /32 per peer)
# - MSS clamping + MTU (default 1380) to avoid PMTU blackholes
# - UFW routing allowances (if UFW is active)
# - Fresh reinstall to wipe prior configs
# - Self update check (set WG_NO_UPDATE_CHECK=1 to silence)

WG_DIR="/etc/wireguard"
PEERS_DIR="$WG_DIR/peers"
KEYS_DIR="$WG_DIR/keys"
STATE_FILE="$WG_DIR/wg-manager.conf"
LOCK_FILE="$WG_DIR/.wg-manager.lock"

# Update-check configuration
SCRIPT_REPO_RAW="${WG_REPO_RAW:-https://raw.githubusercontent.com/HalfVulpes/OneClickWireguard/master/wg.sh}"
UPDATE_CACHE_FILE="$WG_DIR/.last-update-check"
UPDATE_CACHE_TTL=21600  # 6h

require_root() { [[ $EUID -eq 0 ]] || { echo "Please run as root (sudo)."; exit 1; }; }

acquire_lock() {
  mkdir -p "$WG_DIR"
  exec 200>"$LOCK_FILE"
  flock -n 200 || { echo "Another wg-manager run is in progress."; exit 1; }
}

detect_ubuntu() {
  if [[ ! -f /etc/os-release ]]; then
    echo "Warning: cannot detect OS; tested on Ubuntu 24.04 / 26.04 LTS." >&2
    return
  fi
  # shellcheck source=/dev/null
  . /etc/os-release
  if [[ "${ID:-}" != "ubuntu" ]]; then
    echo "Warning: not Ubuntu (detected ID=${ID:-?}); tested on 24.04/26.04 LTS; continuing..." >&2
    return
  fi
  case "${VERSION_ID:-}" in
    24.04|26.04) ;;  # supported LTS releases
    *) echo "Warning: tested on Ubuntu 24.04/26.04 LTS (detected ${VERSION_ID:-?}); continuing..." >&2 ;;
  esac
  # WireGuard has been in mainline since 5.6; warn only if kernel is older.
  local kver maj
  kver="$(uname -r 2>/dev/null || echo 0)"
  maj="${kver%%.*}"
  if [[ "$maj" =~ ^[0-9]+$ ]] && (( maj < 5 )); then
    echo "Warning: kernel $kver may be too old for in-tree WireGuard (needs 5.6+)." >&2
  fi
}

ensure_packages() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  apt-get install -y wireguard wireguard-tools qrencode iproute2 iptables curl
}

wan_if() { ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'; }

detect_wan_if_or_fail() {
  local w; w="$(wan_if)"
  [[ -n "$w" ]] || { echo "Could not detect a WAN interface (no IPv4 default route). Bring networking up first." >&2; exit 1; }
  printf '%s' "$w"
}

backup_conf() {
  [[ -f "$WG_DIR/$IFACE.conf" ]] || return 0
  install -m 600 "$WG_DIR/$IFACE.conf" "$WG_DIR/$IFACE.conf.bak"
}

sync_or_restart_iface() {
  if wg show "$IFACE" >/dev/null 2>&1 && command -v wg-quick >/dev/null 2>&1; then
    wg syncconf "$IFACE" <(wg-quick strip "$IFACE") && return 0
  fi
  systemctl restart "wg-quick@$IFACE"
}

self_path() {
  local f="${BASH_SOURCE[0]:-$0}"
  # Skip when launched via process substitution / pipes (no stable on-disk file).
  case "$f" in
    /dev/fd/*|/proc/self/fd/*|bash|-bash) return 1 ;;
  esac
  [[ -r "$f" ]] && printf '%s' "$f"
}

check_for_update() {
  local force="${1:-0}"
  [[ "${WG_NO_UPDATE_CHECK:-0}" == "1" ]] && return 0
  command -v curl >/dev/null 2>&1 || return 0
  command -v sha256sum >/dev/null 2>&1 || return 0

  local sp; sp="$(self_path)" || return 0
  [[ -n "$sp" ]] || return 0

  if [[ "$force" != "1" && -f "$UPDATE_CACHE_FILE" ]]; then
    local last now
    last="$(stat -c %Y "$UPDATE_CACHE_FILE" 2>/dev/null || echo 0)"
    now="$(date +%s)"
    (( now - last < UPDATE_CACHE_TTL )) && return 0
  fi

  local local_sha remote_body remote_sha
  local_sha="$(sha256sum "$sp" 2>/dev/null | awk '{print $1}')"
  [[ -n "$local_sha" ]] || return 0
  remote_body="$(curl -fsSL --max-time 5 "$SCRIPT_REPO_RAW" 2>/dev/null)" || return 0
  [[ -n "$remote_body" ]] || return 0
  remote_sha="$(printf '%s' "$remote_body" | sha256sum | awk '{print $1}')"

  mkdir -p "$WG_DIR" 2>/dev/null || true
  touch "$UPDATE_CACHE_FILE" 2>/dev/null || true

  if [[ "$local_sha" != "$remote_sha" ]]; then
    echo >&2
    echo "An update may be available for wg.sh." >&2
    echo "  Local:  $local_sha" >&2
    echo "  Remote: $remote_sha" >&2
    echo "  Source: $SCRIPT_REPO_RAW" >&2
    echo "  Refresh: curl -fsSLO \"$SCRIPT_REPO_RAW\" && chmod +x wg.sh" >&2
    echo "  (Set WG_NO_UPDATE_CHECK=1 to silence this notice.)" >&2
    echo >&2
  elif [[ "$force" == "1" ]]; then
    echo "wg.sh is up to date ($local_sha)."
  fi
}

enable_forwarding_persist() {
  mkdir -p /etc/sysctl.d
  cat >/etc/sysctl.d/99-wireguard.conf <<EOF
net.ipv4.ip_forward=1
EOF
  sysctl --system >/dev/null
}

save_settings() {
  mkdir -p "$WG_DIR"
  umask 077
  cat > "$STATE_FILE" <<EOF
IFACE="$IFACE"
SERVER_CIDR="$SERVER_CIDR"
SERVER_IP="$SERVER_IP"
PORT="$PORT"
DNS="$DNS"
ENDPOINT="$ENDPOINT"
MTU_VAL="$MTU_VAL"
WAN_IF="$WAN_IF"
EOF
  chmod 600 "$STATE_FILE"
}

load_settings() {
  if [[ -f "$STATE_FILE" ]]; then
    # shellcheck source=/dev/null
    source "$STATE_FILE"
  fi
}

cidr_ok_24() {
  local cidr="$1" a b c d
  [[ "$cidr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/24$ ]] || return 1
  IFS=./ read -r a b c d _ <<< "$cidr"
  for octet in "$a" "$b" "$c" "$d"; do
    ((octet >= 0 && octet <= 255)) || return 1
  done
  ((d > 0 && d < 255)) || return 1
  return 0
}
validate_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( "$1" >= 1 && "$1" <= 65535 )); }
validate_mtu() { [[ "$1" =~ ^[0-9]+$ ]] && (( "$1" >= 1280 && "$1" <= 1420 )); }
validate_username() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$ ]]; }

validate_endpoint() {
  local ep="$1"
  [[ -n "$ep" ]] || return 1
  # IPv4 dotted quad
  if [[ "$ep" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    local a b c d; IFS='.' read -r a b c d <<<"$ep"
    for o in "$a" "$b" "$c" "$d"; do ((o >= 0 && o <= 255)) || return 1; done
    return 0
  fi
  # IPv6 in brackets, e.g. [2001:db8::1]
  [[ "$ep" =~ ^\[[0-9a-fA-F:]+\]$ ]] && return 0
  # Hostname: labels 1-63 chars, alphanumeric with internal hyphens, dot-separated
  [[ "$ep" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]
}

validate_dns() {
  local dns="$1" item
  [[ -n "$dns" ]] || return 1
  IFS=',' read -ra items <<<"$dns"
  for item in "${items[@]}"; do
    item="${item//[[:space:]]/}"
    [[ -n "$item" ]] || return 1
    if [[ "$item" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
      local a b c d; IFS='.' read -r a b c d <<<"$item"
      for o in "$a" "$b" "$c" "$d"; do ((o >= 0 && o <= 255)) || return 1; done
      continue
    fi
    [[ "$item" =~ ^[0-9a-fA-F:]+$ ]] || return 1
  done
  return 0
}

extract_ip() { SERVER_IP="${1%/*}"; }

ensure_keys() {
  mkdir -p "$KEYS_DIR"; chmod 700 "$KEYS_DIR"
  if [[ ! -f "$KEYS_DIR/server_private" ]]; then umask 077; wg genkey > "$KEYS_DIR/server_private"; fi
  wg pubkey < "$KEYS_DIR/server_private" > "$KEYS_DIR/server_public"
  chmod 600 "$KEYS_DIR/server_private"; chmod 644 "$KEYS_DIR/server_public"
}

next_client_ip() {
  local o1 o2 o3 o4 prefix
  IFS='.' read -r o1 o2 o3 o4 <<< "$SERVER_IP"
  prefix="$o1.$o2.$o3."

  declare -A used=()
  used["$o4"]=1

  if [[ -f "$WG_DIR/$IFACE.conf" ]]; then
    while IFS= read -r ip; do
      [[ -z "$ip" ]] && continue
      IFS='.' read -r a b c d <<< "$ip"
      if [[ "$a.$b.$c." == "$prefix" ]]; then
        used["$d"]=1
      fi
    done < <(
      grep -E '^[[:space:]]*AllowedIPs[[:space:]]*=' "$WG_DIR/$IFACE.conf" \
        | sed -E 's/.*=[[:space:]]*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\/32.*/\1/'
    )
  fi

  local i
  for i in $(seq 2 254); do
    if [[ -z "${used[$i]+x}" ]]; then
      echo "${prefix}${i}"
      return 0
    fi
  done
  return 1
}

build_server_conf() {
  mkdir -p "$WG_DIR"
  [[ -n "${WAN_IF:-}" ]] || { echo "WAN_IF is empty; refusing to write a broken config." >&2; exit 1; }
  umask 077
  cat > "$WG_DIR/$IFACE.conf" <<EOF
[Interface]
Address = $SERVER_CIDR
ListenPort = $PORT
PrivateKey = $(cat "$KEYS_DIR/server_private")
MTU = $MTU_VAL
# NAT + forwarding + MSS clamp (IPv4). WAN baked in at install time.
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -o $WAN_IF -j MASQUERADE; iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT; iptables -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
PostDown = iptables -t nat -D POSTROUTING -o $WAN_IF -j MASQUERADE; iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT; iptables -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
EOF
  chmod 600 "$WG_DIR/$IFACE.conf"
}

maybe_open_ufw() {
  if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    local wif="${WAN_IF:-$(wan_if)}"
    ufw allow "$PORT/udp" || true
    if [[ -n "$wif" ]]; then
      # Make sure routed traffic is permitted across WG <-> WAN
      ufw route allow in on "$IFACE" out on "$wif" || true
      ufw route allow in on "$wif" out on "$IFACE" || true
    fi
    # Ensure forward policy is ACCEPT
    sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY="ACCEPT"/' /etc/default/ufw || true
    ufw reload || true
  fi
}

start_enable_iface() { systemctl enable "wg-quick@$IFACE" >/dev/null 2>&1 || true; systemctl restart "wg-quick@$IFACE"; }
stop_iface() { systemctl stop "wg-quick@$IFACE" 2>/dev/null || true; }

add_peer_block_to_server() {
  local username="$1" pub="$2" psk="$3" client_ip="$4"
  cat >> "$WG_DIR/$IFACE.conf" <<EOF

# BEGIN_PEER $username
[Peer]
# name = $username
PublicKey = $pub
PresharedKey = $psk
AllowedIPs = $client_ip/32
# END_PEER $username
EOF
}

create_client_conf() {
  local username="$1" priv="$2" psk="$3" client_ip="$4"
  local outdir="$PEERS_DIR/$username"
  mkdir -p "$outdir"; umask 077
  cat > "$outdir/$username.conf" <<EOF
[Interface]
PrivateKey = $priv
Address = $client_ip/32
DNS = $DNS
MTU = $MTU_VAL

[Peer]
PublicKey = $(cat "$KEYS_DIR/server_public")
PresharedKey = $psk
AllowedIPs = 0.0.0.0/0
Endpoint = $ENDPOINT:$PORT
PersistentKeepalive = 25
EOF
  chmod 600 "$outdir/$username.conf"
  echo "$outdir/$username.conf"
}

list_status() {
  load_settings
  echo "=== Interfaces ==="
  find "$WG_DIR" -maxdepth 1 -type f -name '*.conf' -printf '%f\n' 2>/dev/null || true
  echo; echo "=== wg show ==="
  if command -v wg >/dev/null 2>&1; then
    wg show || true
  else
    echo "WireGuard not installed yet."
  fi
  echo; echo "=== Users (peers) ==="
  if [[ -d "$PEERS_DIR" ]]; then
    find "$PEERS_DIR" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null
  else
    echo "(none)"
  fi
}

default_endpoint_guess() {
  local guess=""
  if command -v curl >/dev/null 2>&1; then
    if guess="$(curl -4 -fsSL https://checkip.amazonaws.com 2>/dev/null)"; then
      :
    elif guess="$(curl -4 -fsSL https://api.ipify.org 2>/dev/null)"; then
      :
    fi
  fi
  if [[ -z "$guess" ]] && guess="$(hostname -I 2>/dev/null | awk '{print $1}')"; then
    :
  fi
  guess="${guess//$'\n'/}"
  [[ -n "$guess" ]] || guess="example.com"
  printf '%s' "$guess"
}

install_flow() {
  echo "=== WireGuard Installer ==="
  while :; do
    read -rp "Interface name [wg0]: " IFACE; IFACE="${IFACE:-wg0}"
    [[ "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]] && break || echo "Interface name must start alphanumeric, max 15 chars."
  done
  while :; do
    read -rp "Server LAN /24 CIDR (e.g., 10.10.0.1/24): " SERVER_CIDR
    cidr_ok_24 "$SERVER_CIDR" && break || echo "Please enter a valid IPv4 /24 (not .0 or .255)."
  done
  extract_ip "$SERVER_CIDR"
  while :; do
    read -rp "Listen UDP port [51820]: " PORT_INPUT
    PORT="${PORT_INPUT:-51820}"
    validate_port "$PORT" && break || echo "Port must be 1-65535."
  done
  while :; do
    read -rp "Client DNS (e.g., 1.1.1.1,1.0.0.1) [1.1.1.1,1.0.0.1]: " DNS_INPUT
    DNS="${DNS_INPUT:-1.1.1.1,1.0.0.1}"
    validate_dns "$DNS" && break || echo "DNS must be a comma-separated list of IPv4/IPv6 addresses."
  done
  local endpoint_default; endpoint_default="$(default_endpoint_guess)"
  while :; do
    read -rp "Public endpoint (domain or IP) [$endpoint_default]: " ENDPOINT_INPUT
    ENDPOINT="${ENDPOINT_INPUT:-$endpoint_default}"
    validate_endpoint "$ENDPOINT" && break || echo "Endpoint must be a hostname, IPv4, or [IPv6]."
  done
  while :; do
    read -rp "Tunnel MTU (1280-1420) [1380]: " MTU_INPUT
    MTU_VAL="${MTU_INPUT:-1380}"
    validate_mtu "$MTU_VAL" && break || echo "MTU must be between 1280 and 1420."
  done

  echo "Installing packages..."; ensure_packages
  enable_forwarding_persist
  echo "Detecting WAN interface..."; WAN_IF="$(detect_wan_if_or_fail)"; echo "  WAN: $WAN_IF"
  echo "Generating server keys..."; ensure_keys
  echo "Writing server config..."; build_server_conf
  mkdir -p "$PEERS_DIR"

  echo "Saving settings..."; save_settings
  echo "Adjusting UFW (if active)..."; maybe_open_ufw

  echo "Starting interface..."; start_enable_iface

  echo; echo "✅ Install complete."
  echo "Interface: $IFACE  Address: $SERVER_CIDR  Port: $PORT  Endpoint: $ENDPOINT  MTU: $MTU_VAL  WAN: $WAN_IF"
  echo "Add a user with: sudo bash $0 add-user"
}

add_user() {
  load_settings
  [[ -n "${IFACE:-}" && -f "$WG_DIR/$IFACE.conf" ]] || { echo "Not configured. Run: sudo bash $0 install"; exit 1; }
  acquire_lock
  read -rp "New username (no spaces): " USERNAME
  [[ -n "$USERNAME" ]] || { echo "Username required."; exit 1; }
  validate_username "$USERNAME" || { echo "Username must start alphanumeric, max 31 chars, [A-Za-z0-9._-] only."; exit 1; }
  [[ ! -d "$PEERS_DIR/$USERNAME" ]] || { echo "User already exists."; exit 1; }

  echo "Allocating client IP in $SERVER_CIDR ..."
  CLIENT_IP="$(next_client_ip)" || { echo "Subnet appears full."; exit 1; }

  echo "Generating keys..."
  umask 077
  mkdir -p "$PEERS_DIR/$USERNAME"
  CLIENT_PRIV="$(wg genkey)"; CLIENT_PUB="$(printf '%s' "$CLIENT_PRIV" | wg pubkey)"; PSK="$(wg genpsk)"
  printf '%s\n' "$CLIENT_PRIV" > "$PEERS_DIR/$USERNAME/private"
  printf '%s\n' "$CLIENT_PUB"  > "$PEERS_DIR/$USERNAME/public"
  printf '%s\n' "$PSK"         > "$PEERS_DIR/$USERNAME/psk"
  chmod 600 "$PEERS_DIR/$USERNAME"/{private,psk}; chmod 644 "$PEERS_DIR/$USERNAME/public"

  echo "Backing up server config..."; backup_conf
  echo "Updating server config..."; add_peer_block_to_server "$USERNAME" "$CLIENT_PUB" "$PSK" "$CLIENT_IP"
  CFG_PATH="$(create_client_conf "$USERNAME" "$CLIENT_PRIV" "$PSK" "$CLIENT_IP")"

  echo "Applying config (hot)..."; sync_or_restart_iface
  echo; echo "✅ User added: $USERNAME  ($CLIENT_IP)"; echo "Client config: $CFG_PATH"
  echo "Show QR: sudo bash $0 show-qr $USERNAME"
}

remove_user() {
  load_settings
  acquire_lock
  local USERNAME="${1:-}"; [[ -n "$USERNAME" ]] || read -rp "Username to remove: " USERNAME
  [[ -n "$USERNAME" ]] || { echo "Username required."; exit 1; }
  validate_username "$USERNAME" || { echo "Invalid username."; exit 1; }
  [[ -d "$PEERS_DIR/$USERNAME" ]] || { echo "User '$USERNAME' not found."; exit 1; }
  [[ -f "$WG_DIR/$IFACE.conf" ]] || { echo "Server config missing."; exit 1; }

  echo "Backing up server config..."; backup_conf
  echo "Removing peer block from server config..."
  local tmpfile; tmpfile="$(mktemp)"
  awk -v u="$USERNAME" '
    BEGIN {skip=0}
    /^# BEGIN_PEER[[:space:]]+/ { if ($3==u) {skip=1; next} }
    /^# END_PEER[[:space:]]+/   { if ($3==u && skip==1) {skip=0; next} }
    skip==0 {print}
  ' "$WG_DIR/$IFACE.conf" > "$tmpfile"
  install -m 600 "$tmpfile" "$WG_DIR/$IFACE.conf"
  rm -f "$tmpfile"

  echo "Deleting peer files..."; rm -rf "${PEERS_DIR:?}/$USERNAME"
  echo "Applying config (hot)..."; sync_or_restart_iface
  echo "✅ Removed user: $USERNAME"
}

show_qr() {
  load_settings
  local USERNAME="${1:-}"; [[ -n "$USERNAME" ]] || read -rp "Username to show QR for: " USERNAME
  local cfg="$PEERS_DIR/$USERNAME/$USERNAME.conf"
  [[ -f "$cfg" ]] || { echo "Client config not found for '$USERNAME' at $cfg"; exit 1; }
  echo "=== $USERNAME QR ==="; qrencode -t ansiutf8 < "$cfg"; echo; echo "Config: $cfg"
}

reinstall() {
  echo "=== Fresh reinstall ==="
  # Hard-fail unless WG_DIR matches the expected literal path. Defense against accidental edits.
  [[ "$WG_DIR" == "/etc/wireguard" ]] || { echo "Refusing to wipe: WG_DIR is not /etc/wireguard ($WG_DIR)."; exit 1; }
  read -rp "This will STOP WireGuard and WIPE $WG_DIR. Continue? (yes/no): " ans
  [[ "$ans" == "yes" ]] || { echo "Aborted."; exit 0; }
  # Also stop any actively-running wg interfaces (covers cases without a unit file)
  if command -v wg >/dev/null 2>&1; then
    while IFS= read -r live_if; do
      [[ -n "$live_if" ]] || continue
      systemctl stop "wg-quick@$live_if" 2>/dev/null || true
      wg-quick down "$live_if" 2>/dev/null || true
    done < <(wg show interfaces 2>/dev/null | tr ' ' '\n')
  fi
  for unit in /etc/systemd/system/wg-quick@*.service /lib/systemd/system/wg-quick@*.service; do
    [[ -e "$unit" ]] || continue
    iface="$(basename "$unit" | sed -E 's/^wg-quick@([^\.]+)\.service$/\1/')"
    systemctl stop "wg-quick@$iface" 2>/dev/null || true
    systemctl disable "wg-quick@$iface" 2>/dev/null || true
  done
  rm -rf -- "${WG_DIR:?}"
  mkdir -p "$WG_DIR"
  chmod 700 "$WG_DIR"
  echo "Wiped $WG_DIR."
  install_flow
}

print_usage() {
  cat <<EOF
WireGuard One-Click Manager

Usage: sudo bash $0 <command>

Commands:
  install           Install & configure server (first run)
  reinstall         Fresh reinstall (stops, wipes /etc/wireguard, then runs install)
  list              List interfaces and users
  add-user          Add a new user (peer) with PSK
  remove-user [u]   Remove user/peer by name
  show-qr [u]       Show QR code for user's client config
  check-update      Force check for a newer wg.sh on the upstream repo

Environment:
  WG_NO_UPDATE_CHECK=1   Skip the automatic update check on each run
  WG_REPO_RAW=<url>      Override the raw script URL used for update checks

Examples:
  sudo bash $0 install
  sudo bash $0 add-user
  sudo bash $0 list
  sudo bash $0 remove-user alice
  sudo bash $0 show-qr alice
  sudo bash $0 reinstall
  sudo bash $0 check-update
EOF
}

main() {
  require_root; detect_ubuntu
  mkdir -p "$WG_DIR" "$PEERS_DIR" "$KEYS_DIR"
  local cmd="${1:-}"
  # Background (cached) update check on each invocation. Skip when the user is
  # explicitly forcing a check via the check-update subcommand to avoid a
  # double round-trip.
  if [[ "$cmd" != "check-update" ]]; then
    check_for_update 0 || true
  fi
  case "$cmd" in
    install) install_flow ;;
    reinstall) reinstall ;;
    list) list_status ;;
    add-user) add_user ;;
    remove-user) shift || true; remove_user "${1:-}" ;;
    show-qr) shift || true; show_qr "${1:-}" ;;
    check-update) check_for_update 1 ;;
    *) print_usage ;;
  esac
}

main "$@"
