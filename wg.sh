#!/usr/bin/env bash
set -euo pipefail

# WireGuard One-Click for Ubuntu 24.04 (kernel >= 6)
# - Robust IP allocator (unique /32 per peer)
# - MSS clamping + MTU (default 1380) to avoid PMTU blackholes
# - UFW routing allowances (if UFW is active)
# - Fresh reinstall to wipe prior configs

WG_DIR="/etc/wireguard"
PEERS_DIR="$WG_DIR/peers"
KEYS_DIR="$WG_DIR/keys"
STATE_FILE="$WG_DIR/wg-manager.conf"

require_root() { [[ $EUID -eq 0 ]] || { echo "Please run as root (sudo)."; exit 1; }; }

detect_ubuntu() {
  if [[ ! -f /etc/os-release ]]; then
    echo "Warning: cannot detect OS; tested on Ubuntu 24.04." >&2
    return
  fi
  if ! grep -qi "ubuntu" /etc/os-release || ! grep -qE '^VERSION_ID="24\.04' /etc/os-release; then
    echo "Warning: this was tested on Ubuntu 24.04; continuing..." >&2
  fi
}

ensure_packages() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  apt-get install -y wireguard wireguard-tools qrencode iproute2 iptables curl
}

wan_if() { ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'; }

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
EOF
  chmod 600 "$STATE_FILE"
}

load_settings() { [[ -f "$STATE_FILE" ]] && source "$STATE_FILE" || true; }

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
  umask 077
  cat > "$WG_DIR/$IFACE.conf" <<EOF
[Interface]
Address = $SERVER_CIDR
ListenPort = $PORT
PrivateKey = $(cat "$KEYS_DIR/server_private")
MTU = $MTU_VAL
# NAT + forwarding + MSS clamp (IPv4)
PostUp = sysctl -w net.ipv4.ip_forward=1; \
  iptables -t nat -A POSTROUTING -o \$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if (\$i=="dev"){print \$(i+1); exit}}') -j MASQUERADE; \
  iptables -A FORWARD -i %i -j ACCEPT; \
  iptables -A FORWARD -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT; \
  iptables -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
PostDown = iptables -t nat -D POSTROUTING -o \$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if (\$i=="dev"){print \$(i+1); exit}}') -j MASQUERADE; \
  iptables -D FORWARD -i %i -j ACCEPT; \
  iptables -D FORWARD -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT; \
  iptables -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
EOF
  chmod 600 "$WG_DIR/$IFACE.conf"
}

maybe_open_ufw() {
  if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    local wif; wif="$(wan_if)"
    ufw allow "$PORT/udp" || true
    # Make sure routed traffic is permitted across WG <-> WAN
    ufw route allow in on "$IFACE" out on "$wif" || true
    ufw route allow in on "$wif" out on "$IFACE" || true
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
  echo "=== Interfaces ==="; ls -1 "$WG_DIR"/*.conf 2>/dev/null | sed 's|.*/||' || true
  echo; echo "=== wg show ==="
  if command -v wg >/dev/null 2>&1; then
    wg show || true
  else
    echo "WireGuard not installed yet."
  fi
  echo; echo "=== Users (peers) ==="; [[ -d "$PEERS_DIR" ]] && ls -1 "$PEERS_DIR" || echo "(none)"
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
  read -rp "Interface name [wg0]: " IFACE; IFACE="${IFACE:-wg0}"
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
  read -rp "Client DNS (e.g., 1.1.1.1,1.0.0.1) [1.1.1.1,1.0.0.1]: " DNS; DNS="${DNS:-1.1.1.1,1.0.0.1}"
  local endpoint_default; endpoint_default="$(default_endpoint_guess)"
  read -rp "Public endpoint (domain or IP) [$endpoint_default]: " ENDPOINT; ENDPOINT="${ENDPOINT:-$endpoint_default}"
  while :; do
    read -rp "Tunnel MTU (1280-1420) [1380]: " MTU_INPUT
    MTU_VAL="${MTU_INPUT:-1380}"
    validate_mtu "$MTU_VAL" && break || echo "MTU must be between 1280 and 1420."
  done

  echo "Installing packages..."; ensure_packages
  enable_forwarding_persist
  echo "Generating server keys..."; ensure_keys
  echo "Writing server config..."; build_server_conf
  mkdir -p "$PEERS_DIR"

  echo "Saving settings..."; save_settings
  echo "Adjusting UFW (if active)..."; maybe_open_ufw

  echo "Starting interface..."; start_enable_iface

  echo; echo "✅ Install complete."
  echo "Interface: $IFACE  Address: $SERVER_CIDR  Port: $PORT  Endpoint: $ENDPOINT  MTU: $MTU_VAL"
  echo "Add a user with: sudo bash $0 add-user"
}

add_user() {
  load_settings
  [[ -n "${IFACE:-}" && -f "$WG_DIR/$IFACE.conf" ]] || { echo "Not configured. Run: sudo bash $0 install"; exit 1; }
  read -rp "New username (no spaces): " USERNAME
  [[ -n "$USERNAME" ]] || { echo "Username required."; exit 1; }
  [[ "$USERNAME" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "Use only letters, numbers, dots, underscores, or hyphens."; exit 1; }
  [[ ! -d "$PEERS_DIR/$USERNAME" ]] || { echo "User already exists."; exit 1; }

  echo "Allocating client IP in $SERVER_CIDR ..."
  CLIENT_IP="$(next_client_ip)" || { echo "Subnet appears full."; exit 1; }

  echo "Generating keys..."
  umask 077
  mkdir -p "$PEERS_DIR/$USERNAME"
  CLIENT_PRIV="$(wg genkey)"; CLIENT_PUB="$(printf '%s' "$CLIENT_PRIV" | wg pubkey)"; PSK="$(wg genpsk)"
  echo "$CLIENT_PRIV" > "$PEERS_DIR/$USERNAME/private"
  echo "$CLIENT_PUB"  > "$PEERS_DIR/$USERNAME/public"
  echo "$PSK"         > "$PEERS_DIR/$USERNAME/psk"
  chmod 600 "$PEERS_DIR/$USERNAME"/{private,psk}; chmod 644 "$PEERS_DIR/$USERNAME/public"

  echo "Updating server config..."; add_peer_block_to_server "$USERNAME" "$CLIENT_PUB" "$PSK" "$CLIENT_IP"
  CFG_PATH="$(create_client_conf "$USERNAME" "$CLIENT_PRIV" "$PSK" "$CLIENT_IP")"

  echo "Restarting interface..."; systemctl restart "wg-quick@$IFACE"
  echo; echo "✅ User added: $USERNAME  ($CLIENT_IP)"; echo "Client config: $CFG_PATH"
  echo "Show QR: sudo bash $0 show-qr $USERNAME"
}

remove_user() {
  load_settings
  local USERNAME="${1:-}"; [[ -n "$USERNAME" ]] || read -rp "Username to remove: " USERNAME
  [[ -n "$USERNAME" ]] || { echo "Username required."; exit 1; }
  [[ -d "$PEERS_DIR/$USERNAME" ]] || { echo "User '$USERNAME' not found."; exit 1; }
  [[ -f "$WG_DIR/$IFACE.conf" ]] || { echo "Server config missing."; exit 1; }

  echo "Removing peer block from server config..."
  local tmpfile; tmpfile="$(mktemp)"
  awk -v u="$USERNAME" '
    BEGIN {skip=0}
    /^# BEGIN_PEER[[:space:]]+/ { if ($3==u) {skip=1; next} }
    /^# END_PEER[[:space:]]+/   { if ($3==u) {skip=0; next} }
    skip==0 {print}
  ' "$WG_DIR/$IFACE.conf" > "$tmpfile"
  mv "$tmpfile" "$WG_DIR/$IFACE.conf"; chmod 600 "$WG_DIR/$IFACE.conf"

  echo "Deleting peer files..."; rm -rf "$PEERS_DIR/$USERNAME"
  echo "Restarting interface..."; systemctl restart "wg-quick@$IFACE"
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
  read -rp "This will STOP WireGuard and WIPE /etc/wireguard. Continue? (yes/no): " ans
  [[ "$ans" == "yes" ]] || { echo "Aborted."; exit 0; }
  # Stop all known WG interfaces
  for unit in /etc/systemd/system/wg-quick@*.service /lib/systemd/system/wg-quick@*.service; do
    [[ -e "$unit" ]] || continue
    iface="$(basename "$unit" | sed -E 's/^wg-quick@([^\.]+)\.service$/\1/')"
    systemctl stop "wg-quick@$iface" 2>/dev/null || true
    systemctl disable "wg-quick@$iface" 2>/dev/null || true
  done
  rm -rf "$WG_DIR"
  mkdir -p "$WG_DIR"
  echo "Wiped /etc/wireguard."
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

Examples:
  sudo bash $0 install
  sudo bash $0 add-user
  sudo bash $0 list
  sudo bash $0 remove-user alice
  sudo bash $0 show-qr alice
  sudo bash $0 reinstall
EOF
}

main() {
  require_root; detect_ubuntu
  mkdir -p "$WG_DIR" "$PEERS_DIR" "$KEYS_DIR"
  local cmd="${1:-}"
  case "$cmd" in
    install) install_flow ;;
    reinstall) reinstall ;;
    list) list_status ;;
    add-user) add_user ;;
    remove-user) shift || true; remove_user "${1:-}" ;;
    show-qr) shift || true; show_qr "${1:-}" ;;
    *) print_usage ;;
  esac
}

main "$@"
