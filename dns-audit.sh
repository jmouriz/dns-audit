#!/usr/bin/env bash
set -u

DOMAIN="${1:-}"
SELECTORS_CSV="${2:-default,selector1,selector2,google,k1,mail,dkim}"
DIG="${DIG:-dig}"

if [[ -z "$DOMAIN" ]]; then
  echo "Uso: $0 dominio [selectores_csv]"
  exit 1
fi

if ! command -v "$DIG" >/dev/null 2>&1; then
  echo "Error: no se encontró 'dig'"
  exit 1
fi

IFS=',' read -r -a DKIM_SELECTORS <<< "$SELECTORS_CSV"

MAIL_EXPECTED=0
MAIL_HAS_MX=0
MAIL_MX_HOSTS=()

if [[ -t 1 ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'
else
  C_RESET=''
  C_BOLD=''
  C_RED=''
  C_GREEN=''
  C_YELLOW=''
  C_BLUE=''
fi

ok() {
  printf '%s%s[OK]%s   %s\n' "$C_BOLD" "$C_GREEN" "$C_RESET" "$*"
}

warn() {
  printf '%s%s[WARN]%s %s\n' "$C_BOLD" "$C_YELLOW" "$C_RESET" "$*"
}

fail() {
  printf '%s%s[FAIL]%s %s\n' "$C_BOLD" "$C_RED" "$C_RESET" "$*"
}

info() {
  printf '%s%s[INFO]%s %s\n' "$C_BOLD" "$C_BLUE" "$C_RESET" "$*"
}

lower() {
  tr '[:upper:]' '[:lower:]'
}

print_dns_block() {
  printf '%s\n' "$1" | lower | sed 's/^/       /'
}

print_raw_block() {
  printf '%s\n' "$1" | sed 's/^/       /'
}

trim_dot() {
  local s="$1"
  printf '%s\n' "${s%.}"
}

load_mx_hosts() {
  local mx_list host

  MAIL_MX_HOSTS=()
  mx_list="$(resolve_rr "$DOMAIN" MX)"

  while read -r mx; do
    [[ -z "$mx" ]] && continue
    host="$(awk '{print $2}' <<<"$mx")"
    host="$(trim_dot "$host" | lower)"
    [[ -n "$host" ]] && MAIL_MX_HOSTS+=("$host")
  done <<< "$mx_list"
}

resolve_rr() {
  local name="$1" type="$2"
  "$DIG" +time=2 +tries=1 +short "$name" "$type" 2>/dev/null \
    | sed '/^;/d' \
    | sed '/^[[:space:]]*$/d'
}

resolve_a() {
  local name="$1"
  resolve_rr "$name" A | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || true
}

resolve_aaaa() {
  local name="$1"
  resolve_rr "$name" AAAA | grep -E '^[0-9A-Fa-f:]+$' || true
}

resolve_ptr() {
  local ip="$1"
  "$DIG" +time=2 +tries=1 +short -x "$ip" 2>/dev/null \
    | sed '/^;/d' \
    | sed '/^[[:space:]]*$/d'
}

find_txt_record_by_prefix() {
  local name="$1"
  local prefix_regex="$2"

  resolve_rr "$name" TXT \
    | tr -d '"' \
    | grep -Ei "^[[:space:]]*${prefix_regex}" \
    | head -n1
}

has_answer() {
  local name="$1" type="$2"
  [[ -n "$(resolve_rr "$name" "$type")" ]]
}

get_cert_info_tls() {
  local host="$1" port="$2"

  echo | openssl s_client \
    -connect "$host:$port" \
    -servername "$host" 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates 2>/dev/null
}

get_cert_info_starttls_smtp() {
  local host="$1" port="$2"

  echo | openssl s_client \
    -starttls smtp \
    -connect "$host:$port" \
    -servername "$host" 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates 2>/dev/null
}

check_certificates() {
  info "Verificando certificados TLS"

  local hosts=() host out

  if [[ "${#MAIL_MX_HOSTS[@]}" -gt 0 ]]; then
    hosts=("${MAIL_MX_HOSTS[@]}")
  else
    hosts=("mail.$DOMAIN")
    warn "No hay MX para usar como referencia; probando con mail.$DOMAIN"
  fi

  for host in "${hosts[@]}"; do
    out="$(get_cert_info_starttls_smtp "$host" 25)"
    if [[ -n "$out" ]]; then
      ok "$host:25 STARTTLS certificado OK"
      printf '%s\n' "$out" | sed 's/^/       /'
    else
      warn "$host:25 STARTTLS no disponible o falló"
    fi

    out="$(get_cert_info_starttls_smtp "$host" 587)"
    if [[ -n "$out" ]]; then
      ok "$host:587 STARTTLS certificado OK"
      printf '%s\n' "$out" | sed 's/^/       /'
    else
      warn "$host:587 STARTTLS no disponible o falló"
    fi

    out="$(get_cert_info_tls "$host" 465)"
    if [[ -n "$out" ]]; then
      ok "$host:465 TLS certificado OK"
      printf '%s\n' "$out" | sed 's/^/       /'
    else
      warn "$host:465 TLS no disponible o falló"
    fi

    out="$(get_cert_info_tls "$host" 993)"
    if [[ -n "$out" ]]; then
      ok "$host:993 TLS certificado OK"
      printf '%s\n' "$out" | sed 's/^/       /'
    else
      warn "$host:993 TLS no disponible o falló"
    fi

    out="$(get_cert_info_tls "$host" 443)"
    if [[ -n "$out" ]]; then
      ok "$host:443 HTTPS certificado OK"
      printf '%s\n' "$out" | sed 's/^/       /'
    else
      warn "$host:443 HTTPS no disponible o falló"
    fi
  done
}

check_record_exists() {
  local name="$1" type="$2" label="${3:-$name $type}"
  local out

  case "$type" in
    A)    out="$(resolve_a "$name")" ;;
    AAAA) out="$(resolve_aaaa "$name")" ;;
    PTR)  out="$(resolve_ptr "$name")" ;;
    *)    out="$(resolve_rr "$name" "$type")" ;;
  esac

  if [[ -n "$out" ]]; then
    ok "$label existe"
    case "$type" in
      NS|MX|CNAME|SRV|PTR)
        print_dns_block "$out"
        ;;
      *)
        print_raw_block "$out"
        ;;
    esac
    return 0
  else
    warn "$label no existe"
    return 1
  fi
}

check_txt_contains() {
  local name="$1" needle="$2" label="$3"
  local txt
  txt="$(resolve_rr "$name" TXT | tr -d '"')"
  if grep -qi "$needle" <<<"$txt"; then
    ok "$label encontrado"
    printf '%s\n' "$txt" | sed 's/^/       /'
    return 0
  else
    warn "$label no encontrado"
    [[ -n "$txt" ]] && printf '%s\n' "$txt" | sed 's/^/       /'
    return 1
  fi
}

check_tlsa() {
  info "Verificando TLSA"
  local names=("_443._tcp.autodiscover.$DOMAIN")
  local host name out

  if [[ "${#MAIL_MX_HOSTS[@]}" -gt 0 ]]; then
    for host in "${MAIL_MX_HOSTS[@]}"; do
      names+=(
        "_25._tcp.$host"
        "_465._tcp.$host"
        "_587._tcp.$host"
        "_993._tcp.$host"
        "_443._tcp.$host"
      )
    done
  else
    names+=(
      "_25._tcp.mail.$DOMAIN"
      "_465._tcp.mail.$DOMAIN"
      "_587._tcp.mail.$DOMAIN"
      "_993._tcp.mail.$DOMAIN"
      "_443._tcp.mail.$DOMAIN"
    )
    warn "No hay MX para usar como referencia; probando TLSA sobre mail.$DOMAIN"
  fi

  for name in "${names[@]}"; do
    out="$(resolve_rr "$name" TLSA)"
    if [[ -n "$out" ]]; then
      ok "$name TLSA existe"
      printf '%s\n' "$out" | sed 's/^/       /'
    else
      warn "$name TLSA no existe"
    fi
  done
}

check_spf() {
  info "Verificando SPF"

  local spf
  spf="$(find_txt_record_by_prefix "$DOMAIN" 'v=spf1([[:space:]]|$)')"

  if [[ -n "$spf" ]]; then
    ok "SPF encontrado en $DOMAIN"
    printf '       %s\n' "$spf"
    MAIL_EXPECTED=1
    return 0
  fi

  if [[ "$MAIL_HAS_MX" -eq 1 ]]; then
    fail "No se encontró SPF en TXT de $DOMAIN"
  else
    warn "No se encontró SPF en TXT de $DOMAIN, pero tampoco hay MX"
  fi

  return 1
}

check_dmarc() {
  info "Verificando DMARC"

  local name="_dmarc.$DOMAIN"
  local dmarc
  dmarc="$(find_txt_record_by_prefix "$name" 'v=dmarc1([[:space:];]|$)')"

  if [[ -n "$dmarc" ]]; then
    ok "DMARC encontrado en $name"
    printf '       %s\n' "$dmarc"
    MAIL_EXPECTED=1
    return 0
  fi

  if [[ "$MAIL_HAS_MX" -eq 1 ]]; then
    fail "No se encontró DMARC en $name"
  else
    warn "No se encontró DMARC en $name, pero tampoco hay MX"
  fi

  return 1
}

check_dkim() {
  info "Verificando DKIM con selectores conocidos"
  local found=0
  local selector name txt
  for selector in "${DKIM_SELECTORS[@]}"; do
    name="${selector}._domainkey.$DOMAIN"
    txt="$(resolve_rr "$name" TXT | tr -d '"')"
    if grep -qi 'v=DKIM1' <<<"$txt"; then
      ok "DKIM encontrado: selector '$selector'"
      printf '%s\n' "$txt" | sed 's/^/       /'
      found=1
    fi
  done

  if [[ "$found" -eq 0 ]]; then
    warn "No se encontró DKIM con los selectores probados"
    warn "Esto no prueba que DKIM no exista, solo que no apareció con esos selectores"
  fi
}

check_mx_and_ptr() {
  info "Verificando MX y PTR"
  local mx_list mx host ips ip ptr

  mx_list="$(resolve_rr "$DOMAIN" MX)"
  if [[ -z "$mx_list" ]]; then
    warn "No hay registros MX"
    MAIL_HAS_MX=0
    return 1
  fi

  MAIL_HAS_MX=1
  MAIL_EXPECTED=1

  ok "MX encontrados"
  printf '%s\n' "$mx_list" | sed 's/^/       /'

  while read -r mx; do
    [[ -z "$mx" ]] && continue
    host="$(awk '{print $2}' <<<"$mx")"
    host="$(trim_dot "$host")"

    ips="$(
      {
        resolve_a "$host"
        resolve_aaaa "$host"
      } | sed '/^$/d'
    )"

    if [[ -z "$ips" ]]; then
      fail "El MX $host no resuelve A/AAAA"
      continue
    fi

    ok "El MX $host resuelve:"
    printf '%s\n' "$ips" | sed 's/^/       /'

    while read -r ip; do
      [[ -z "$ip" ]] && continue
      ptr="$(resolve_ptr "$ip" | head -n1)"
      if [[ -n "$ptr" ]]; then
        ptr_host="$(trim_dot "$ptr" | lower)"
        ok "PTR para $ip -> $ptr_host"
      else
        warn "Sin PTR para $ip"
      fi
    done <<< "$ips"
  done <<< "$mx_list"

  return 0
}

check_basic_mail_hosts() {
  info "Verificando hosts comunes"
  check_record_exists "$DOMAIN" SOA "$DOMAIN SOA"
  check_record_exists "$DOMAIN" NS  "$DOMAIN NS"
  check_record_exists "$DOMAIN" A   "$DOMAIN A"
  check_record_exists "$DOMAIN" AAAA "$DOMAIN AAAA"
  check_record_exists "mail.$DOMAIN" A "mail.$DOMAIN A"
  check_record_exists "mail.$DOMAIN" AAAA "mail.$DOMAIN AAAA"
  check_record_exists "autoconfig.$DOMAIN" A "autoconfig.$DOMAIN A"
  check_record_exists "autoconfig.$DOMAIN" AAAA "autoconfig.$DOMAIN AAAA"
  check_record_exists "autodiscover.$DOMAIN" A "autodiscover.$DOMAIN A"
  check_record_exists "autodiscover.$DOMAIN" AAAA "autodiscover.$DOMAIN AAAA"
  check_record_exists "autoconfig.$DOMAIN" CNAME "autoconfig.$DOMAIN CNAME"
  check_record_exists "autodiscover.$DOMAIN" CNAME "autodiscover.$DOMAIN CNAME"
}

check_srv() {
  info "Verificando SRV comunes"
  local srv_records=(
    "_submission._tcp.$DOMAIN"
    "_imap._tcp.$DOMAIN"
    "_imaps._tcp.$DOMAIN"
    "_pop3._tcp.$DOMAIN"
    "_pop3s._tcp.$DOMAIN"
    "_autodiscover._tcp.$DOMAIN"
    "_carddav._tcp.$DOMAIN"
    "_caldav._tcp.$DOMAIN"
  )

  local name
  for name in "${srv_records[@]}"; do
    check_record_exists "$name" SRV "$name SRV"
  done
}

main() {
  info "Auditor DNS para: $DOMAIN"
  load_mx_hosts
  echo

  check_basic_mail_hosts
  echo

  check_mx_and_ptr
  echo

  check_spf
  echo

  check_dmarc
  echo

  check_dkim
  echo

  check_srv
  echo

  check_tlsa
  echo

  check_certificates
  echo

  info "Fin del análisis"
}

main
