#!/usr/bin/env bash
set -euo pipefail

# vps_vpn_doctor_menu.sh
# Menú interactivo de diagnóstico + acciones recomendadas para VPS VPN.

# Defaults (ajustables)
CONNTRACK_MAX_DEFAULT=262144
HASH_SIZE_DEFAULT=65536
NOFILE_DEFAULT=1048576
SWAP_SIZE_DEFAULT="1G"
SYSCTL_FILE="/etc/sysctl.d/99-vpn-tuning.conf"

# Runtime vars
CONNTRACK_MAX="$CONNTRACK_MAX_DEFAULT"
HASH_SIZE="$HASH_SIZE_DEFAULT"
NOFILE_LIMIT="$NOFILE_DEFAULT"
SWAP_SIZE="$SWAP_SIZE_DEFAULT"

# ===== Helpers =====
c_green(){ printf "\033[32m%s\033[0m" "$*"; }
c_yellow(){ printf "\033[33m%s\033[0m" "$*"; }
c_red(){ printf "\033[31m%s\033[0m" "$*"; }
c_blue(){ printf "\033[34m%s\033[0m" "$*"; }

log(){ echo -e "\n$(c_blue "[+]") $*"; }
ok(){ echo -e "$(c_green "[OK]") $*"; }
warn(){ echo -e "$(c_yellow "[!]") $*"; }
bad(){ echo -e "$(c_red "[X]") $*"; }

need_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    bad "Ejecuta como root: sudo bash $0"
    exit 1
  fi
}

have_cmd(){ command -v "$1" >/dev/null 2>&1; }

pause(){ read -r -p "Enter para continuar..." _; }

# ===== Detection =====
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
  ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'
}

conntrack_key_mode() {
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

sysctl_read() { sysctl -n "$1" 2>/dev/null || echo ""; }
sysctl_has_key() { sysctl -a 2>/dev/null | grep -qE "^$1\s*="; }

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

# ===== Read current state =====
# These globals get filled by diagnose()
HOST=""; KERNEL=""; VIRT=""; IPT_BACKEND=""; IFACE_OUT=""
DISK_LINE=""; MEM_SUM=""; SWAP_SUM=""; LOAD_LINE=""
NOFILE_CUR=""; IP_FORWARD=""; CT_MODE=""; CT_MAX=""; CT_COUNT=""
NAT_HAS_RULE=0; NAT_RULE_LINE=""; NAT_POST_PKTS="0"

diagnose() {
  load_conntrack_module

  HOST="$(hostname)"
  KERNEL="$(uname -r)"
  VIRT="$(virt_type)"
  IPT_BACKEND="$(iptables_backend)"
  IFACE_OUT="$(default_iface || true)"

  DISK_LINE="$(df -h / 2>/dev/null | tail -1 || true)"
  MEM_SUM="$(free -h 2>/dev/null | awk '/Mem:/ {print $2" total, "$3" used, "$7" avail"}' || true)"
  SWAP_SUM="$(free -h 2>/dev/null | awk '/Swap:/ {print $2" total, "$3" used, "$4" free"}' || true)"
  LOAD_LINE="$(uptime 2>/dev/null || true)"

  NOFILE_CUR="$(ulimit -n 2>/dev/null || echo "")"
  IP_FORWARD="$(sysctl_read net.ipv4.ip_forward)"

  CT_MODE="$(conntrack_key_mode)"
  if [[ "$CT_MODE" == "new" ]]; then
    CT_MAX="$(sysctl_read net.netfilter.nf_conntrack_max)"
    CT_COUNT="$(sysctl_read net.netfilter.nf_conntrack_count)"
  elif [[ "$CT_MODE" == "old" ]]; then
    CT_MAX="$(sysctl_read net.nf_conntrack_max)"
    CT_COUNT="$(sysctl_read net.nf_conntrack_count)"
  else
    CT_MAX=""; CT_COUNT=""
  fi

  # NAT rule check: MASQUERADE for default iface
  NAT_HAS_RULE=0
  NAT_RULE_LINE=""
  NAT_POST_PKTS="0"

  if have_cmd iptables && [[ -n "${IFACE_OUT}" ]]; then
    # Look for MASQUERADE in POSTROUTING for the iface
    if iptables -t nat -S POSTROUTING 2>/dev/null | grep -qE -- "-o ${IFACE_OUT}\b.*-j MASQUERADE"; then
      NAT_HAS_RULE=1
    fi
    NAT_RULE_LINE="$(iptables -t nat -L POSTROUTING -n -v 2>/dev/null | grep -E "MASQUERADE" | head -n 1 || true)"
    # If we got a line, first column is pkts
    if [[ -n "$NAT_RULE_LINE" ]]; then
      NAT_POST_PKTS="$(echo "$NAT_RULE_LINE" | awk '{print $1}' | tr -d '[:space:]' || echo "0")"
    fi
  fi
}

# ===== Reporting =====
print_summary() {
  diagnose
  echo
  echo "================ VPS VPN Doctor (Menú) ================"
  echo "Host:        $HOST"
  echo "Kernel:      $KERNEL"
  echo "Virt:        $VIRT"
  echo "Iptables:    $IPT_BACKEND"
  echo "Iface out:   ${IFACE_OUT:-"(no detectada)"}"
  echo
  echo "Disco (/):   $DISK_LINE"
  echo "RAM:         ${MEM_SUM:-"(sin datos)"}"
  echo "Swap:        ${SWAP_SUM:-"(sin datos)"}"
  echo "Ulimit -n:   ${NOFILE_CUR:-"?"}"
  echo "ip_forward:  ${IP_FORWARD:-"?"}"
  echo
  if [[ "$CT_MODE" == "none" ]]; then
    echo "Conntrack:   (no expuesto en /proc aún)"
  else
    echo "Conntrack:   count=${CT_COUNT:-"?"}  max=${CT_MAX:-"?"}"
  fi
  echo "NAT:         MASQUERADE=${NAT_HAS_RULE}  (pkts=${NAT_POST_PKTS})"
  echo "======================================================="
}

recommendations() {
  diagnose
  echo
  log "Recomendaciones detectadas automáticamente:"

  # Swap
  local swap_total swap_used
  swap_total="$(free -b | awk '/Swap:/ {print $2}')"
  swap_used="$(free -b | awk '/Swap:/ {print $3}')"
  if [[ "$swap_total" -eq 0 ]]; then
    bad "No hay SWAP. Recomendado crear swapfile (${SWAP_SIZE})."
  else
    ok "Swap presente."
  fi

  # ip_forward
  if [[ "${IP_FORWARD:-0}" != "1" ]]; then
    bad "ip_forward está en 0. Habilítalo (net.ipv4.ip_forward=1)."
  else
    ok "ip_forward=1."
  fi

  # iptables backend
  if [[ "$IPT_BACKEND" == "nf_tables" ]]; then
    warn "iptables está en nf_tables. Si quieres estandarizar como otra VPS, cambia a legacy."
  else
    ok "iptables legacy (estable para reglas clásicas)."
  fi

  # NAT
  if [[ -z "${IFACE_OUT}" ]]; then
    bad "No pude detectar la interfaz default. No puedo recomendar NAT exacto."
  else
    if [[ "$NAT_HAS_RULE" -ne 1 ]]; then
      bad "No hay MASQUERADE para ${IFACE_OUT}. Recomendado: iptables -t nat -A POSTROUTING -o ${IFACE_OUT} -j MASQUERADE"
    else
      ok "MASQUERADE para ${IFACE_OUT} presente."
    fi
  fi

  # Conntrack
  if [[ "$CT_MODE" == "none" ]]; then
    warn "No se detecta conntrack en /proc. Intentar modprobe nf_conntrack o revisar limitaciones."
  else
    if [[ -n "${CT_MAX}" && "${CT_MAX}" =~ ^[0-9]+$ && "${CT_MAX}" -lt 65536 ]]; then
      bad "conntrack_max bajo (${CT_MAX}). Recomendado subir a ${CONNTRACK_MAX}."
    else
      ok "conntrack_max parece OK (${CT_MAX})."
    fi
  fi

  # nofile
  if [[ -n "${NOFILE_CUR}" && "${NOFILE_CUR}" =~ ^[0-9]+$ && "${NOFILE_CUR}" -lt 65535 ]]; then
    warn "ulimit -n bajo (${NOFILE_CUR}). Recomendado >=65535 (ideal ${NOFILE_LIMIT})."
  else
    ok "ulimit -n OK."
  fi

  echo
}

# ===== Actions =====
create_swap() {
  diagnose
  local swap_total
  swap_total="$(free -b | awk '/Swap:/ {print $2}')"
  if [[ "$swap_total" -ne 0 ]]; then
    ok "Ya hay swap. No hago cambios."
    return
  fi

  log "Creando swapfile ${SWAP_SIZE} en /swapfile"
  if [[ -e /swapfile ]]; then
    warn "/swapfile ya existe; no lo sobreescribo."
    return
  fi
  fallocate -l "${SWAP_SIZE}" /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=$(( ${SWAP_SIZE%G} * 1024 )) status=progress
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  grep -qE '^\s*/swapfile\s' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  ok "Swap creada y persistente."
}

enable_ip_forward() {
  log "Habilitando net.ipv4.ip_forward=1"
  sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
  ensure_sysctl_line net.ipv4.ip_forward 1
  sysctl --system >/dev/null 2>&1 || true
  ok "ip_forward aplicado."
}

set_conntrack_max() {
  load_conntrack_module
  diagnose
  log "Ajustando conntrack_max a ${CONNTRACK_MAX}"
  local key=""
  if [[ "$CT_MODE" == "new" ]]; then
    key="net.netfilter.nf_conntrack_max"
  elif [[ "$CT_MODE" == "old" ]]; then
    key="net.nf_conntrack_max"
  else
    warn "No hay clave conntrack en /proc. Intento cargar módulo..."
    load_conntrack_module
    CT_MODE="$(conntrack_key_mode)"
    if [[ "$CT_MODE" == "new" ]]; then key="net.netfilter.nf_conntrack_max"; fi
    if [[ "$CT_MODE" == "old" ]]; then key="net.nf_conntrack_max"; fi
  fi

  if [[ -z "$key" ]]; then
    bad "No pude aplicar conntrack_max (clave no disponible)."
    return
  fi

  sysctl -w "${key}=${CONNTRACK_MAX}" >/dev/null 2>&1 || { bad "No pude setear ${key}"; return; }
  ensure_sysctl_line "$key" "$CONNTRACK_MAX"

  # timeouts si existen
  for kv in \
    "net.netfilter.nf_conntrack_tcp_timeout_established=1200" \
    "net.netfilter.nf_conntrack_tcp_timeout_time_wait=30" \
    "net.netfilter.nf_conntrack_tcp_timeout_close_wait=60"
  do
    local k="${kv%%=*}" v="${kv#*=}"
    if sysctl_has_key "$k"; then
      sysctl -w "${k}=${v}" >/dev/null 2>&1 || true
      ensure_sysctl_line "$k" "$v"
    fi
  done

  sysctl --system >/dev/null 2>&1 || true
  ok "Conntrack tuning aplicado."
}

set_hashsize() {
  log "Configurando hashsize=${HASH_SIZE} (toma efecto tras reboot)"
  mkdir -p /etc/modprobe.d
  echo "options nf_conntrack hashsize=${HASH_SIZE}" > /etc/modprobe.d/nf_conntrack.conf
  if have_cmd update-initramfs; then
    update-initramfs -u || true
    ok "initramfs actualizado. Recomendado reiniciar."
  else
    warn "No existe update-initramfs. Aplica tras reboot/carga del módulo."
  fi
}

apply_masquerade() {
  diagnose
  if ! have_cmd iptables; then
    bad "iptables no está instalado."
    return
  fi
  if [[ -z "${IFACE_OUT}" ]]; then
    bad "No detecté interfaz default (ip route default)."
    return
  fi
  if iptables -t nat -S POSTROUTING | grep -qE -- "-o ${IFACE_OUT}\b.*-j MASQUERADE"; then
    ok "MASQUERADE ya existe para ${IFACE_OUT}."
    return
  fi
  log "Agregando MASQUERADE para salida por ${IFACE_OUT}"
  iptables -t nat -I POSTROUTING 1 -o "${IFACE_OUT}" -j MASQUERADE
  ok "Regla añadida."

  warn "Para persistir tras reboot (Debian/Ubuntu):"
  echo "  apt install -y iptables-persistent"
  echo "  iptables-save > /etc/iptables/rules.v4"
}

switch_to_legacy() {
  if ! have_cmd update-alternatives; then
    bad "update-alternatives no disponible."
    return
  fi
  log "Cambiando iptables/ip6tables a legacy (manual mode)"
  update-alternatives --set iptables /usr/sbin/iptables-legacy >/dev/null 2>&1 || true
  update-alternatives --set ip6tables /usr/sbin/ip6tables-legacy >/dev/null 2>&1 || true
  update-alternatives --set arptables /usr/sbin/arptables-legacy >/dev/null 2>&1 || true
  update-alternatives --set ebtables /usr/sbin/ebtables-legacy >/dev/null 2>&1 || true
  ok "Backend iptables ahora: $(iptables_backend)"
  warn "Si tenías reglas en nft, no se migran. Revisa NAT luego."
}

set_nofile() {
  log "Aplicando nofile=${NOFILE_LIMIT} (sesiones nuevas)"
  mkdir -p /etc/security/limits.d
  cat >/etc/security/limits.d/99-nofile.conf <<EOF
* soft nofile ${NOFILE_LIMIT}
* hard nofile ${NOFILE_LIMIT}
root soft nofile ${NOFILE_LIMIT}
root hard nofile ${NOFILE_LIMIT}
EOF
  ok "limits.d listo."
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

apply_all_recommended() {
  recommendations
  echo
  read -r -p "¿Aplicar TODO lo recomendado automáticamente? (y/N): " ans
  [[ "${ans,,}" == "y" ]] || { warn "Cancelado."; return; }

  diagnose

  # 1) Swap si no hay
  if [[ "$(free -b | awk '/Swap:/ {print $2}')" -eq 0 ]]; then
    create_swap
  fi

  # 2) ip_forward
  if [[ "${IP_FORWARD:-0}" != "1" ]]; then
    enable_ip_forward
  fi

  # 3) conntrack max si bajo o vacío
  load_conntrack_module
  diagnose
  if [[ "$CT_MODE" != "none" ]] && [[ -n "${CT_MAX}" && "${CT_MAX}" =~ ^[0-9]+$ ]] && [[ "${CT_MAX}" -lt 65536 ]]; then
    set_conntrack_max
  elif [[ "$CT_MODE" == "none" ]]; then
    warn "Conntrack no disponible; omitiendo ajuste."
  fi

  # 4) NAT si falta
  diagnose
  if [[ "$NAT_HAS_RULE" -ne 1 ]] && [[ -n "${IFACE_OUT}" ]]; then
    apply_masquerade
  fi

  ok "Acciones recomendadas aplicadas."
}

# ===== Menu =====
settings_menu() {
  while true; do
    echo
    echo "---- Configuración actual ----"
    echo "1) conntrack_max = ${CONNTRACK_MAX}"
    echo "2) hashsize      = ${HASH_SIZE}"
    echo "3) nofile        = ${NOFILE_LIMIT}"
    echo "4) swap size     = ${SWAP_SIZE}"
    echo "0) volver"
    read -r -p "Elige opción: " opt
    case "$opt" in
      1) read -r -p "Nuevo conntrack_max: " v; [[ "$v" =~ ^[0-9]+$ ]] && CONNTRACK_MAX="$v" ;;
      2) read -r -p "Nuevo hashsize: " v; [[ "$v" =~ ^[0-9]+$ ]] && HASH_SIZE="$v" ;;
      3) read -r -p "Nuevo nofile: " v; [[ "$v" =~ ^[0-9]+$ ]] && NOFILE_LIMIT="$v" ;;
      4) read -r -p "Nuevo swap size (ej 1G,2G): " v; [[ -n "$v" ]] && SWAP_SIZE="$v" ;;
      0) return ;;
      *) echo "Opción inválida" ;;
    esac
  done
}

main_menu() {
  while true; do
    print_summary
    echo
    echo "================= MENÚ ================="
    echo "1) Diagnóstico completo (detalle)"
    echo "2) Ver recomendaciones (en base al diagnóstico)"
    echo "3) Aplicar TODO lo recomendado (seguro y guiado)"
    echo "---- Acciones puntuales ----"
    echo "4) Crear swap (si falta)"
    echo "5) Habilitar ip_forward"
    echo "6) Ajustar conntrack_max/timeouts"
    echo "7) Configurar hashsize (requiere reboot)"
    echo "8) Agregar NAT MASQUERADE (según interfaz default)"
    echo "9) Cambiar iptables a legacy (si estás en nf_tables)"
    echo "10) Aumentar nofile (limits + xray.service si existe)"
    echo "---- Otros ----"
    echo "11) Configurar valores (conntrack_max/hashsize/nofile/swap)"
    echo "0) Salir"
    echo "========================================"
    read -r -p "Elige opción: " opt
    case "$opt" in
      1)
        diagnose
        log "Detalle:"
        echo "iptables -V:"; iptables -V 2>/dev/null || true
        echo
        echo "ip route:"; ip route || true
        echo
        echo "iptables -t nat -L -n -v:"; iptables -t nat -L -n -v || true
        echo
        echo "dmesg conntrack:"; dmesg -T 2>/dev/null | egrep -i "conntrack|table full" | tail -20 || echo "(sin entradas)"
        pause
        ;;
      2) recommendations; pause ;;
      3) apply_all_recommended; pause ;;
      4) create_swap; pause ;;
      5) enable_ip_forward; pause ;;
      6) set_conntrack_max; pause ;;
      7) set_hashsize; pause ;;
      8) apply_masquerade; pause ;;
      9) switch_to_legacy; pause ;;
      10) set_nofile; pause ;;
      11) settings_menu ;;
      0) echo "Bye"; exit 0 ;;
      *) echo "Opción inválida"; pause ;;
    esac
  done
}

need_root
main_menu
