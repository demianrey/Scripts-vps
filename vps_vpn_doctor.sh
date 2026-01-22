#!/usr/bin/env bash
set -euo pipefail

# vps_vpn_doctor_v2.sh
# Diagnóstico + corrección para VPS VPN (Xray/NGINX/WG/OpenVPN, etc.)
# - Detecta backend iptables (legacy vs nf_tables)
# - Detecta interfaz de salida real y configura MASQUERADE si falta
# - Habilita ip_forward si está en 0
# - Ajusta conntrack_max (new/old key) y timeouts si existen
# - Carga nf_conntrack si no está cargado
# - Swap opcional (solo si no hay y con --force-swap)
#
# Modo seguro: NO cambia nada. Usa --apply para aplicar.

APPLY=0
FORCE_SWAP=0
SWAP_SIZE="1G"
FORCE_LEGACY=0

CONNTRACK_MAX=262144
HASH_SIZE=65536
ESTABLISHED_TIMEOUT=1200
TIME_WAIT_TIMEOUT=30
CLOSE_WAIT_TIMEOUT=60
PORT_RANGE_MIN=10240
PORT_RANGE_MAX=65535
NOFILE_LIMIT=1048576

SYSCTL_FILE="/etc/sysctl.d/99-vpn-tuning.conf"

usage() {
  cat <<'EOF'
Uso:
  sudo bash vps_vpn_doctor_v2.sh                 # diagnóstico (no cambia nada)
  sudo bash vps_vpn_doctor_v2.sh --apply         # aplica mejoras recomendadas

Opcionales:
  --force-swap          Crea swapfile si NO hay swap (default: no)
  --swap-size 2G        Tamaño swapfile (default: 1G)
  --force-legacy        Cambia iptables/ip6tables a legacy (recomendado si quieres estandarizar)
  --conntrack-max N     (default: 262144)
  --hashsize N          (default: 65536) (aplica tras reboot)
EOF
}

log(){ echo -e "\n[+] $*"; }
ok(){ echo -e "[OK] $*"; }
warn(){ echo -e "[!] $*"; }

need_root() { [[ "${EUID}" -eq 0 ]] || { echo "Usa sudo/root."; exit 1; }; }
have_cmd(){ command -v "$1" >/dev/null 2>&1; }

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --apply) APPLY=1; shift ;;
      --force-swap) FORCE_SWAP=1; shift ;;
      --swap-size) SWAP_SIZE="${2:-1G}"; shift 2 ;;
      --force-legacy) FORCE_LEGACY=1; shift ;;
      --conntrack-max) CONNTRACK_MAX="${2:-262144}"; shift 2 ;;
      --hashsize) HASH_SIZE="${2:-65536}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) warn "Argumento desconocido: $1"; usage; exit 1 ;;
    esac
  done
}

virt_type() {
  if have_cmd systemd-detect-virt; then
    systemd-detect-virt || true
  else
    echo "unknown"
  fi
}

iptables_backend() {
  if ! have_cmd iptables; then
    echo "missing"
    return
  fi
  local v
  v="$(iptables -V 2>/dev/null || true)"
  if echo "$v" | grep -qi "nf_tables"; then
    echo "nf_tables"
  elif echo "$v" | grep -qi "legacy"; then
    echo "legacy"
  else
    echo "unknown"
  fi
}

default_iface() {
  # interfaz de salida real (la que tiene la ruta default)
  local dev
  dev="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
  echo "${dev:-}"
}

ensure_sysctl_line() {
  local key="$1" val="$2"
  mkdir -p /etc/sysctl.d
  touch "$SYSCTL_FILE"
  if grep -qE "^\s*${key}\s*=" "$SYSCTL_FILE"; then
    sed -i "s|^\s*${key}\s*=.*|${key}=${val}|g" "$SYSCTL_FILE"
  else
    echo "${key}=${val}" >> "$SYSCTL_FILE"
  fi
}

sysctl_has_key() {
  local key="$1"
  sysctl -a 2>/dev/null | grep -qE "^${key}\s*="
}

sysctl_read() {
  local key="$1"
  sysctl -n "$key" 2>/dev/null || echo ""
}

sysctl_set() {
  local key="$1" val="$2"
  sysctl -w "${key}=${val}" >/dev/null 2>&1
}

conntrack_key_mode() {
  # Devuelve "new" (net.netfilter.nf_conntrack_max) o "old" (net.nf_conntrack_max) o "none"
  if [[ -e /proc/sys/net/netfilter/nf_conntrack_max ]]; then
    echo "new"
  elif [[ -e /proc/sys/net/nf_conntrack_max ]]; then
    echo "old"
  else
    echo "none"
  fi
}

load_conntrack_module() {
  have_cmd modprobe || return 0
  modprobe nf_conntrack 2>/dev/null || true
}

ensure_swap() {
  if swapon --show | grep -q .; then
    ok "Swap activa."
    return 0
  fi
  if [[ "$FORCE_SWAP" -ne 1 ]]; then
    warn "No hay swap activa. (Usa --force-swap para crear swapfile)"
    return 0
  fi
  log "Creando swapfile ${SWAP_SIZE} en /swapfile"
  [[ -e /swapfile ]] && { warn "/swapfile ya existe; no lo sobreescribo."; return 0; }
  fallocate -l "${SWAP_SIZE}" /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=$(( ${SWAP_SIZE%G} * 1024 )) status=progress
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  grep -qE '^\s*/swapfile\s' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  ok "Swapfile creada y persistente."
}

report_basics() {
  log "Sistema"
  echo "Hostname:  $(hostname)"
  echo "Kernel:    $(uname -r)"
  echo "Virt:      $(virt_type)"
  echo "Iptables:  $(iptables_backend)"
  echo "Iface out: $(default_iface)"

  log "Disco"
  df -h || true

  log "Memoria"
  free -h || true

  log "Swap"
  swapon --show || echo "(sin swap activa)"

  log "Load"
  uptime || true
}

report_ulimit() {
  log "ulimit nofile"
  echo "ulimit -n: $(ulimit -n 2>/dev/null || echo "?")"
}

apply_ulimit() {
  log "Aplicando nofile=${NOFILE_LIMIT} (sesiones nuevas)"
  mkdir -p /etc/security/limits.d
  cat >/etc/security/limits.d/99-nofile.conf <<EOF
* soft nofile ${NOFILE_LIMIT}
* hard nofile ${NOFILE_LIMIT}
root soft nofile ${NOFILE_LIMIT}
root hard nofile ${NOFILE_LIMIT}
EOF
  ok "limits.d listo."
  # Si existe xray.service, lo ajusta
  if have_cmd systemctl && systemctl list-unit-files 2>/dev/null | grep -qE "^xray\.service"; then
    mkdir -p /etc/systemd/system/xray.service.d
    cat >/etc/systemd/system/xray.service.d/limits.conf <<EOF
[Service]
LimitNOFILE=${NOFILE_LIMIT}
EOF
    systemctl daemon-reload || true
    systemctl restart xray || true
    ok "LimitNOFILE aplicado a xray.service (si estaba)."
  fi
}

report_conntrack() {
  log "Conntrack"
  load_conntrack_module
  local mode; mode="$(conntrack_key_mode)"

  if [[ "$mode" == "none" ]]; then
    warn "No se ve nf_conntrack_max en /proc. (En KVM normalmente es módulo no cargado o algo raro del sistema.)"
    echo "Sugerido:"
    echo "  modprobe nf_conntrack"
    echo "  ls /proc/sys/net /proc/sys/net/netfilter"
    return 0
  fi

  local max_key count_key
  if [[ "$mode" == "new" ]]; then
    max_key="net.netfilter.nf_conntrack_max"
    count_key="net.netfilter.nf_conntrack_count"
  else
    max_key="net.nf_conntrack_max"
    count_key="net.nf_conntrack_count"
  fi

  local max count
  max="$(sysctl_read "$max_key")"
  count="$(sysctl_read "$count_key")"
  echo "count: ${count:-?}"
  echo "max:   ${max:-?}"

  if [[ -n "${max:-}" && -n "${count:-}" && "$max" =~ ^[0-9]+$ && "$count" =~ ^[0-9]+$ && "$max" -gt 0 ]]; then
    echo "uso:   $(( count * 100 / max ))%"
  fi

  log "dmesg conntrack"
  dmesg -T 2>/dev/null | egrep -i "conntrack|table full" | tail -10 || echo "(sin entradas recientes)"
}

apply_conntrack() {
  log "Aplicando tuning conntrack"
  load_conntrack_module

  local mode; mode="$(conntrack_key_mode)"
  if [[ "$mode" == "none" ]]; then
    warn "No puedo aplicar conntrack: no existe clave en /proc (posible limitación)."
    return 0
  fi

  local max_key
  if [[ "$mode" == "new" ]]; then
    max_key="net.netfilter.nf_conntrack_max"
  else
    max_key="net.nf_conntrack_max"
  fi

  if sysctl_set "$max_key" "$CONNTRACK_MAX"; then
    ensure_sysctl_line "$max_key" "$CONNTRACK_MAX"
    ok "${max_key}=${CONNTRACK_MAX}"
  else
    warn "No pude setear ${max_key} (restricción del sistema?)."
  fi

  # timeouts si existen
  for kv in \
    "net.netfilter.nf_conntrack_tcp_timeout_established=${ESTABLISHED_TIMEOUT}" \
    "net.netfilter.nf_conntrack_tcp_timeout_time_wait=${TIME_WAIT_TIMEOUT}" \
    "net.netfilter.nf_conntrack_tcp_timeout_close_wait=${CLOSE_WAIT_TIMEOUT}"
  do
    local k="${kv%%=*}" v="${kv#*=}"
    if sysctl_has_key "$k"; then
      sysctl_set "$k" "$v" && ensure_sysctl_line "$k" "$v" && ok "${k}=${v}" || true
    fi
  done

  # puertos efímeros
  if sysctl_has_key "net.ipv4.ip_local_port_range"; then
    sysctl -w "net.ipv4.ip_local_port_range=${PORT_RANGE_MIN} ${PORT_RANGE_MAX}" >/dev/null 2>&1 || true
    ensure_sysctl_line "net.ipv4.ip_local_port_range" "${PORT_RANGE_MIN} ${PORT_RANGE_MAX}"
    ok "net.ipv4.ip_local_port_range=${PORT_RANGE_MIN} ${PORT_RANGE_MAX}"
  fi

  sysctl --system >/dev/null 2>&1 || true
}

report_forward_nat() {
  log "Forward + NAT"

  echo "ip_forward: $(sysctl_read net.ipv4.ip_forward || echo "?")"
  echo
  echo "iptables -t nat (POSTROUTING):"
  iptables -t nat -L POSTROUTING -n -v || true

  echo
  echo "Ruta default:"
  ip route show default || true
}

ensure_ip_forward() {
  local cur
  cur="$(sysctl_read net.ipv4.ip_forward)"
  if [[ "$cur" == "1" ]]; then
    ok "ip_forward=1"
    return 0
  fi
  sysctl_set net.ipv4.ip_forward 1 || true
  ensure_sysctl_line net.ipv4.ip_forward 1
  ok "Habilitado net.ipv4.ip_forward=1"
}

nat_has_masquerade() {
  local out_if="$1"
  iptables -t nat -S POSTROUTING 2>/dev/null | grep -qE -- "-o ${out_if}\b.*-j MASQUERADE"
}

ensure_masquerade() {
  local out_if="$1"
  [[ -z "$out_if" ]] && { warn "No pude detectar interfaz de salida (default)."; return 1; }

  # Crea tabla nat si no existe (por si kernel raro)
  iptables -t nat -L >/dev/null 2>&1 || true

  if nat_has_masquerade "$out_if"; then
    ok "MASQUERADE ya existe para -o ${out_if}"
    return 0
  fi

  # Inserta al inicio para que aplique antes que otras reglas
  iptables -t nat -I POSTROUTING 1 -o "$out_if" -j MASQUERADE
  ok "Agregada regla: iptables -t nat -I POSTROUTING 1 -o ${out_if} -j MASQUERADE"
}

persist_iptables_if_possible() {
  if have_cmd dpkg && dpkg -s iptables-persistent >/dev/null 2>&1; then
    iptables-save > /etc/iptables/rules.v4
    ok "Reglas guardadas en /etc/iptables/rules.v4 (iptables-persistent)."
    return 0
  fi

  if have_cmd apt; then
    warn "Para persistir reglas tras reboot, instala iptables-persistent:"
    echo "  apt install -y iptables-persistent"
    echo "  iptables-save > /etc/iptables/rules.v4"
  else
    warn "No detecto apt. Persiste reglas según tu distro."
  fi
}

force_legacy() {
  [[ "$FORCE_LEGACY" -eq 1 ]] || return 0
  have_cmd update-alternatives || { warn "No existe update-alternatives"; return 0; }

  log "Forzando iptables/ip6tables a legacy (manual mode)"
  update-alternatives --set iptables /usr/sbin/iptables-legacy >/dev/null 2>&1 || true
  update-alternatives --set ip6tables /usr/sbin/ip6tables-legacy >/dev/null 2>&1 || true
  update-alternatives --set arptables /usr/sbin/arptables-legacy >/dev/null 2>&1 || true
  update-alternatives --set ebtables /usr/sbin/ebtables-legacy >/dev/null 2>&1 || true
  ok "iptables backend ahora: $(iptables_backend)"
}

apply_hashsize() {
  log "Configurando hashsize=${HASH_SIZE} (toma efecto tras reboot)"
  mkdir -p /etc/modprobe.d
  echo "options nf_conntrack hashsize=${HASH_SIZE}" > /etc/modprobe.d/nf_conntrack.conf
  if have_cmd update-initramfs; then
    update-initramfs -u || true
    ok "initramfs actualizado (reboot recomendado)."
  else
    warn "No existe update-initramfs. Aplica tras reboot/carga del módulo."
  fi
}

main() {
  need_root
  parse_args "$@"

  report_basics
  report_ulimit
  report_conntrack
  report_forward_nat

  if [[ "$APPLY" -ne 1 ]]; then
    log "Modo diagnóstico. Para aplicar: sudo bash $0 --apply"
    echo "Extras: --force-legacy  --force-swap --swap-size 1G"
    exit 0
  fi

  log "=== APLICANDO CAMBIOS ==="
  force_legacy
  ensure_swap
  ensure_ip_forward
  apply_conntrack
  apply_hashsize
  apply_ulimit

  # NAT/MASQUERADE según interfaz real
  local out_if
  out_if="$(default_iface)"
  if [[ -z "$out_if" ]]; then
    warn "No detecté interfaz default. No puedo aplicar MASQUERADE automático."
  else
    ensure_masquerade "$out_if"
    persist_iptables_if_possible
  fi

  log "=== POST-CHECK ==="
  report_conntrack
  report_forward_nat

  warn "Recomendado: reboot para aplicar hashsize al 100%."
}

main "$@"


apply_hashsize() {
  # Solo prepara para próximo arranque
  log "Configurando nf_conntrack hashsize=${HASH_SIZE} (toma efecto tras reboot)"
  mkdir -p /etc/modprobe.d
  echo "options nf_conntrack hashsize=${HASH_SIZE}" > /etc/modprobe.d/nf_conntrack.conf
  if have_cmd update-initramfs; then
    update-initramfs -u || true
    ok "initramfs actualizado. Recomendado reiniciar para aplicar hashsize."
  else
    warn "No existe update-initramfs en este sistema. Aplica al próximo load del módulo / reboot."
  fi
}

main() {
  need_root
  parse_args "$@"

  show_basics
  report_swap
  report_ulimit
  report_conntrack
  report_network_sockets
  report_firewall
  report_xray

  if [[ "$APPLY" -eq 1 ]]; then
    log "=== APLICANDO MEJORAS ==="
    apply_swap_if_needed
    apply_conntrack_tuning
    apply_hashsize
    apply_ulimit_tuning

    log "=== POST-CHECK ==="
    report_conntrack
    report_ulimit
    report_swap

    warn "Sugerencia: reinicia para que hashsize aplique al 100%: reboot"
  else
    log "Modo diagnóstico: no se aplicaron cambios."
    echo "Para aplicar mejoras: sudo bash $0 --apply"
    echo "Para crear swap si falta: sudo bash $0 --apply --force-swap"
  fi
}

main "$@"
