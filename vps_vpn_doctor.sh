#!/usr/bin/env bash
set -euo pipefail

# vps_vpn_doctor.sh
# Diagnóstico + tuning básico para VPS usada como VPN (Xray/V2Ray/SOCKS/WG)
# Modo seguro: sin cambios
# Modo apply: aplica sysctl/limits/hashsize y crea swap si falta (opcional)

APPLY=0
HASH_SIZE=65536
CONNTRACK_MAX=262144
ESTABLISHED_TIMEOUT=1200
TIME_WAIT_TIMEOUT=30
CLOSE_WAIT_TIMEOUT=60
PORT_RANGE_MIN=10240
PORT_RANGE_MAX=65535
NOFILE_LIMIT=1048576
SWAP_SIZE="1G"
FORCE_SWAP=0

usage() {
  cat <<'EOF'
Uso:
  sudo bash vps_vpn_doctor.sh            # Solo diagnóstico (no cambia nada)
  sudo bash vps_vpn_doctor.sh --apply    # Aplica mejoras recomendadas
Opcionales:
  --force-swap     Crea swapfile si NO hay swap (default: no)
  --swap-size 2G   Tamaño swapfile si se crea (default: 1G)
  --conntrack-max N   (default: 262144)
  --hashsize N        (default: 65536)
EOF
}

log(){ echo -e "\n[+] $*"; }
warn(){ echo -e "\n[!] $*"; }
ok(){ echo -e "\n[OK] $*"; }

need_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "Ejecuta como root: sudo bash $0 ..."
    exit 1
  fi
}

have_cmd(){ command -v "$1" >/dev/null 2>&1; }

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --apply) APPLY=1; shift ;;
      --force-swap) FORCE_SWAP=1; shift ;;
      --swap-size) SWAP_SIZE="${2:-1G}"; shift 2 ;;
      --conntrack-max) CONNTRACK_MAX="${2:-262144}"; shift 2 ;;
      --hashsize) HASH_SIZE="${2:-65536}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) warn "Argumento desconocido: $1"; usage; exit 1 ;;
    esac
  done
}

detect_virt() {
  local v="unknown"
  if have_cmd systemd-detect-virt; then
    v="$(systemd-detect-virt || true)"
    [[ -z "$v" ]] && v="none"
  elif [[ -f /proc/1/environ ]] && tr '\0' '\n' </proc/1/environ | grep -qi container; then
    v="container"
  fi
  echo "$v"
}

show_basics() {
  log "Sistema"
  echo "Hostname: $(hostname)"
  echo "Kernel:   $(uname -r)"
  echo "Uptime:   $(uptime -p 2>/dev/null || uptime)"
  echo "Virt:     $(detect_virt)"

  log "Disco (df -h)"
  df -h || true

  log "Memoria (free -h)"
  free -h || true

  log "CPU/Load (uptime)"
  uptime || true
}

conntrack_paths() {
  # Devuelve "new" si /proc/sys/net/netfilter/nf_conntrack_max existe
  # "old" si /proc/sys/net/nf_conntrack_max existe
  # "none" si ninguna
  if [[ -e /proc/sys/net/netfilter/nf_conntrack_max ]]; then
    echo "new"
  elif [[ -e /proc/sys/net/nf_conntrack_max ]]; then
    echo "old"
  else
    echo "none"
  fi
}

load_conntrack_module() {
  # Intenta cargar nf_conntrack si existe modprobe
  if have_cmd modprobe; then
    modprobe nf_conntrack 2>/dev/null || true
  fi
}

read_sysctl_value() {
  local key="$1"
  sysctl -n "$key" 2>/dev/null || echo ""
}

write_sysctl_kv() {
  local key="$1" val="$2"
  # Cambia en runtime
  sysctl -w "${key}=${val}" >/dev/null 2>&1 || return 1
  return 0
}

ensure_sysctl_conf_line() {
  local key="$1" val="$2"
  local f="/etc/sysctl.d/99-vpn-tuning.conf"
  mkdir -p /etc/sysctl.d
  if [[ -f "$f" ]] && grep -qE "^\s*${key}\s*=" "$f"; then
    sed -i "s|^\s*${key}\s*=.*|${key}=${val}|g" "$f"
  else
    echo "${key}=${val}" >> "$f"
  fi
}

report_conntrack() {
  log "Conntrack (seguimiento de conexiones)"

  local path; path="$(conntrack_paths)"
  if [[ "$path" == "none" ]]; then
    warn "No existe nf_conntrack_max en /proc. Posible OpenVZ/LXC/contenedor o kernel sin netfilter expuesto."
    echo "Prueba:"
    echo "  systemd-detect-virt"
    echo "  ls /proc/sys/net /proc/sys/net/netfilter"
    return 0
  fi

  local max_key count_key
  if [[ "$path" == "new" ]]; then
    max_key="net.netfilter.nf_conntrack_max"
    count_key="net.netfilter.nf_conntrack_count"
  else
    max_key="net.nf_conntrack_max"
    count_key="net.nf_conntrack_count"
  fi

  local max count
  max="$(read_sysctl_value "$max_key")"
  count="$(read_sysctl_value "$count_key")"

  if [[ -z "$max" || -z "$count" ]]; then
    warn "Conntrack no está accesible aún. Intentando cargar módulo nf_conntrack..."
    load_conntrack_module
    max="$(read_sysctl_value "$max_key")"
    count="$(read_sysctl_value "$count_key")"
  fi

  if [[ -z "$max" || -z "$count" ]]; then
    warn "No puedo leer conntrack. Probable limitación del proveedor/virtualización."
    return 0
  fi

  echo "conntrack_count: $count"
  echo "conntrack_max:   $max"

  # porcentaje
  if [[ "$max" =~ ^[0-9]+$ ]] && [[ "$count" =~ ^[0-9]+$ ]] && [[ "$max" -gt 0 ]]; then
    local pct=$(( count * 100 / max ))
    echo "Uso:            ${pct}%"
    if (( pct >= 80 )); then
      warn "Está alto (>=80%). Esto causa cortes: 'table full, dropping packet'."
    else
      ok "Uso de conntrack dentro de rango."
    fi
  fi

  log "Logs relacionados (dmesg)"
  dmesg -T 2>/dev/null | egrep -i "conntrack|table full" | tail -20 || echo "(sin entradas recientes)"
}

apply_conntrack_tuning() {
  local path; path="$(conntrack_paths)"
  if [[ "$path" == "none" ]]; then
    warn "No aplicar conntrack: no existe /proc sysctl de conntrack (posible OpenVZ/LXC)."
    return 0
  fi

  local max_key count_key
  if [[ "$path" == "new" ]]; then
    max_key="net.netfilter.nf_conntrack_max"
    count_key="net.netfilter.nf_conntrack_count"
  else
    max_key="net.nf_conntrack_max"
    count_key="net.nf_conntrack_count"
  fi

  log "Aplicando tuning conntrack (max=${CONNTRACK_MAX})"
  load_conntrack_module

  if write_sysctl_kv "$max_key" "$CONNTRACK_MAX"; then
    ok "Runtime: ${max_key}=${CONNTRACK_MAX}"
    ensure_sysctl_conf_line "$max_key" "$CONNTRACK_MAX"
  else
    warn "No pude setear ${max_key}. Probable restricción del sistema."
    return 0
  fi

  # timeouts (solo si existen llaves, varían según kernel)
  for kv in \
    "net.netfilter.nf_conntrack_tcp_timeout_established=${ESTABLISHED_TIMEOUT}" \
    "net.netfilter.nf_conntrack_tcp_timeout_time_wait=${TIME_WAIT_TIMEOUT}" \
    "net.netfilter.nf_conntrack_tcp_timeout_close_wait=${CLOSE_WAIT_TIMEOUT}"
  do
    local k="${kv%%=*}" v="${kv#*=}"
    if sysctl -a 2>/dev/null | grep -qE "^${k}\s*="; then
      if write_sysctl_kv "$k" "$v"; then
        ensure_sysctl_conf_line "$k" "$v"
        ok "Runtime: ${k}=${v}"
      else
        warn "No pude setear ${k}"
      fi
    fi
  done

  # puertos efímeros
  if sysctl -a 2>/dev/null | grep -qE "^net.ipv4.ip_local_port_range\s*="; then
    if write_sysctl_kv "net.ipv4.ip_local_port_range" "${PORT_RANGE_MIN} ${PORT_RANGE_MAX}" 2>/dev/null; then
      ensure_sysctl_conf_line "net.ipv4.ip_local_port_range" "${PORT_RANGE_MIN} ${PORT_RANGE_MAX}"
      ok "Runtime: net.ipv4.ip_local_port_range=${PORT_RANGE_MIN} ${PORT_RANGE_MAX}"
    else
      warn "No pude setear net.ipv4.ip_local_port_range"
    fi
  fi

  # aplicar persistente
  sysctl --system >/dev/null 2>&1 || sysctl -p >/dev/null 2>&1 || true

  log "Verificación"
  echo "max:   $(read_sysctl_value "$max_key")"
  echo "count: $(read_sysctl_value "$count_key")"
}

report_ulimit() {
  log "Límites de archivos (ulimit nofile)"
  local cur
  cur="$(ulimit -n 2>/dev/null || echo "")"
  echo "ulimit -n (sesión actual): ${cur:-desconocido}"
  if [[ -n "$cur" ]] && [[ "$cur" =~ ^[0-9]+$ ]] && [[ "$cur" -lt 65535 ]]; then
    warn "Está bajo para VPN. Recomendado >= 65535 (ideal 1048576 para Xray)."
  else
    ok "Parece suficiente para la sesión actual."
  fi
}

apply_ulimit_tuning() {
  log "Aplicando límites nofile en /etc/security/limits.d/99-nofile.conf"
  mkdir -p /etc/security/limits.d
  cat >/etc/security/limits.d/99-nofile.conf <<EOF
* soft nofile ${NOFILE_LIMIT}
* hard nofile ${NOFILE_LIMIT}
root soft nofile ${NOFILE_LIMIT}
root hard nofile ${NOFILE_LIMIT}
EOF
  ok "Es persistente para sesiones nuevas (re-login)."

  # systemd overrides (si existe xray.service)
  if systemctl list-unit-files 2>/dev/null | grep -qE "^xray\.service"; then
    log "Detectado xray.service: aplicando LimitNOFILE=${NOFILE_LIMIT}"
    mkdir -p /etc/systemd/system/xray.service.d
    cat >/etc/systemd/system/xray.service.d/limits.conf <<EOF
[Service]
LimitNOFILE=${NOFILE_LIMIT}
EOF
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl restart xray >/dev/null 2>&1 || true
    ok "Override aplicado y xray reiniciado (si estaba instalado)."
  else
    warn "No detecto xray.service (si usas otro unit/nombre, ajusta manualmente)."
  fi
}

report_swap() {
  log "Swap"
  swapon --show || echo "(sin swap activa)"
}

apply_swap_if_needed() {
  if swapon --show | grep -q .; then
    ok "Ya tienes swap activa."
    return 0
  fi
  if [[ "$FORCE_SWAP" -ne 1 ]]; then
    warn "No hay swap activa. Si quieres que el script cree swapfile, usa --force-swap"
    return 0
  fi

  log "Creando swapfile (${SWAP_SIZE}) en /swapfile"
  if [[ -e /swapfile ]]; then
    warn "/swapfile ya existe. No lo sobreescribo."
    return 0
  fi
  fallocate -l "${SWAP_SIZE}" /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=$(( ${SWAP_SIZE%G} * 1024 )) status=progress
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  grep -qE '^\s*/swapfile\s' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  ok "Swapfile creada y persistente."
}

report_firewall() {
  log "Firewall"
  if have_cmd ufw; then
    echo "UFW: $(ufw status 2>/dev/null | head -1 || true)"
  fi
  if have_cmd firewall-cmd; then
    echo "firewalld: $(firewall-cmd --state 2>/dev/null || true)"
  fi
  echo "Sugerencia: si tienes SOCKS/VPN público, limita por IP o rate-limit del puerto."
}

report_network_sockets() {
  log "Sockets/Conexiones (vista rápida)"
  if have_cmd ss; then
    ss -s || true
  elif have_cmd netstat; then
    netstat -s | head -50 || true
  else
    echo "Instala iproute2 (ss) para mejores métricas."
  fi
}

report_xray() {
  log "Xray (si existe)"
  if systemctl list-unit-files 2>/dev/null | grep -qE "^xray\.service"; then
    systemctl status xray --no-pager -l || true
    echo
    echo "Últimos logs:"
    journalctl -u xray --since "30 minutes ago" --no-pager | tail -200 || true
  else
    echo "No detecto xray.service. (ok si usas otro nombre o docker)"
  fi
}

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
