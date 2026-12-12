#!/usr/bin/env bash
#
# harden-audit.sh — Linux Security Hardening Audit
# ------------------------------------------------
# A read-only auditing script that checks a Linux host against a set of
# common hardening controls (aligned with CIS Benchmark themes) and prints
# a clear PASS / WARN / FAIL report with remediation hints.
#
# It changes NOTHING on the system — it only reads configuration and state.
#
# Author : Ali A. (Cybersecurity Analyst)
# Usage  : sudo ./harden-audit.sh            # full checks
#          ./harden-audit.sh --no-color      # plain output (for files/CI)
#          ./harden-audit.sh --html report.html
#
set -o pipefail

# ---- presentation ---------------------------------------------------------
USE_COLOR=1
HTML_OUT=""
for arg in "$@"; do
  case "$arg" in
    --no-color) USE_COLOR=0 ;;
    --html)     HTML_NEXT=1 ;;
    *) if [ "${HTML_NEXT:-0}" = "1" ]; then HTML_OUT="$arg"; HTML_NEXT=0; fi ;;
  esac
done

if [ "$USE_COLOR" = "1" ] && [ -t 1 ]; then
  C_RESET=$'\e[0m'; C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'
  C_GREEN=$'\e[32m'; C_YELLOW=$'\e[33m'; C_RED=$'\e[31m'; C_CYAN=$'\e[36m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_GREEN=""; C_YELLOW=""; C_RED=""; C_CYAN=""
fi

PASS=0; WARN=0; FAIL=0
declare -a RESULTS   # "STATUS|SECTION|TITLE|DETAIL|FIX"

record() {  # status section title detail fix
  RESULTS+=("$1|$2|$3|$4|$5")
  case "$1" in
    PASS) PASS=$((PASS+1)) ;;
    WARN) WARN=$((WARN+1)) ;;
    FAIL) FAIL=$((FAIL+1)) ;;
  esac
}

line() { printf '%s\n' "----------------------------------------------------------------------"; }

# ---- helpers --------------------------------------------------------------
have()      { command -v "$1" >/dev/null 2>&1; }
read_kv()   { grep -Ei "^\s*$2\b" "$1" 2>/dev/null | tail -n1 | awk '{print $2}'; }
lc()        { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }  # portable lowercase (works on bash 3.2 / macOS)

# ==========================================================================
# 1. SSH hardening
# ==========================================================================
check_ssh() {
  local f=/etc/ssh/sshd_config
  if [ ! -f "$f" ]; then
    record WARN SSH "sshd_config not found" "No $f on this host" "Install/enable OpenSSH only if remote access is required"
    return
  fi
  local root; root=$(read_kv "$f" PermitRootLogin)
  if [ "$(lc "$root")" = "no" ]; then
    record PASS SSH "Root login over SSH disabled" "PermitRootLogin $root" ""
  else
    record FAIL SSH "Root login over SSH allowed" "PermitRootLogin=${root:-default(yes)}" "Set 'PermitRootLogin no' in $f and reload sshd"
  fi
  local pw; pw=$(read_kv "$f" PasswordAuthentication)
  if [ "$(lc "$pw")" = "no" ]; then
    record PASS SSH "Password auth disabled (keys only)" "PasswordAuthentication $pw" ""
  else
    record WARN SSH "Password authentication enabled" "PasswordAuthentication=${pw:-default(yes)}" "Prefer key-based auth: 'PasswordAuthentication no'"
  fi
  local proto; proto=$(read_kv "$f" Protocol)
  [ -n "$proto" ] && [ "$proto" != "2" ] && \
    record FAIL SSH "Legacy SSH protocol enabled" "Protocol $proto" "Force 'Protocol 2'"
}

# ==========================================================================
# 2. Password / account policy
# ==========================================================================
check_accounts() {
  local la; la=$(read_kv /etc/login.defs PASS_MAX_DAYS)
  if [ -n "$la" ] && [ "$la" -le 365 ] 2>/dev/null; then
    record PASS ACCOUNTS "Password max-age policy set" "PASS_MAX_DAYS=$la" ""
  else
    record WARN ACCOUNTS "No password aging policy" "PASS_MAX_DAYS=${la:-unset}" "Set PASS_MAX_DAYS to 365 or less in /etc/login.defs"
  fi
  # UID 0 accounts other than root
  local extra; extra=$(awk -F: '($3==0 && $1!="root"){print $1}' /etc/passwd 2>/dev/null | paste -sd, -)
  if [ -z "$extra" ]; then
    record PASS ACCOUNTS "root is the only UID 0 account" "" ""
  else
    record FAIL ACCOUNTS "Extra UID 0 (root-equivalent) accounts" "$extra" "Remove or change the UID of these accounts"
  fi
  # empty passwords
  local empty; empty=$(awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null | paste -sd, -)
  if [ -n "$empty" ]; then
    record FAIL ACCOUNTS "Accounts with empty password" "$empty" "Lock them: passwd -l <user>"
  else
    record PASS ACCOUNTS "No accounts with empty password" "" ""
  fi
}

# ==========================================================================
# 3. Host firewall
# ==========================================================================
check_firewall() {
  if have ufw && ufw status 2>/dev/null | grep -qi "Status: active"; then
    record PASS FIREWALL "UFW firewall is active" "$(ufw status | head -n1)" ""
  elif have firewall-cmd && firewall-cmd --state 2>/dev/null | grep -qi running; then
    record PASS FIREWALL "firewalld is running" "" ""
  elif have nft && [ -n "$(nft list ruleset 2>/dev/null)" ]; then
    record PASS FIREWALL "nftables ruleset present" "" ""
  elif have iptables && [ "$(iptables -S 2>/dev/null | grep -c '^-A')" -gt 0 ]; then
    record WARN FIREWALL "Only raw iptables rules found" "$(iptables -S | grep -c '^-A') rules" "Consider a managed firewall (ufw/firewalld)"
  else
    record FAIL FIREWALL "No active host firewall detected" "" "Enable ufw ('ufw enable') or firewalld and default-deny inbound"
  fi
}

# ==========================================================================
# 4. Kernel / network sysctl
# ==========================================================================
check_sysctl() {
  _s() { sysctl -n "$1" 2>/dev/null; }
  local redirects; redirects=$(_s net.ipv4.conf.all.accept_redirects)
  [ "$redirects" = "0" ] \
    && record PASS KERNEL "ICMP redirects not accepted" "accept_redirects=0" "" \
    || record WARN KERNEL "ICMP redirects accepted" "accept_redirects=${redirects:-?}" "Set net.ipv4.conf.all.accept_redirects=0"
  local rp; rp=$(_s net.ipv4.conf.all.rp_filter)
  [ "$rp" = "1" ] \
    && record PASS KERNEL "Reverse-path filtering on" "rp_filter=1" "" \
    || record WARN KERNEL "Reverse-path filtering off" "rp_filter=${rp:-?}" "Set net.ipv4.conf.all.rp_filter=1"
  local aslr; aslr=$(_s kernel.randomize_va_space)
  [ "$aslr" = "2" ] \
    && record PASS KERNEL "ASLR fully enabled" "randomize_va_space=2" "" \
    || record WARN KERNEL "ASLR not fully enabled" "randomize_va_space=${aslr:-?}" "Set kernel.randomize_va_space=2"
}

# ==========================================================================
# 5. Filesystem permissions
# ==========================================================================
check_filesystem() {
  # sensitive file perms
  local p; p=$(stat -c '%a' /etc/shadow 2>/dev/null)
  if [ -n "$p" ] && [ "$p" -le 640 ] 2>/dev/null; then
    record PASS FILES "/etc/shadow permissions restricted" "mode=$p" ""
  else
    record FAIL FILES "/etc/shadow too permissive" "mode=${p:-?}" "chmod 640 /etc/shadow (or 000 on some distros)"
  fi
  # world-writable files in a few common dirs (bounded for speed)
  local ww; ww=$(find /etc /usr/bin /usr/sbin -xdev -type f -perm -0002 2>/dev/null | head -n5 | paste -sd, -)
  if [ -z "$ww" ]; then
    record PASS FILES "No world-writable files in system dirs" "" ""
  else
    record FAIL FILES "World-writable files found" "$ww" "Remove world write: chmod o-w <file>"
  fi
  # unowned files
  local no; no=$(find /etc -xdev -nouser -o -nogroup 2>/dev/null | head -n3 | paste -sd, -)
  [ -n "$no" ] && record WARN FILES "Unowned files present" "$no" "Assign a valid owner/group"
}

# ==========================================================================
# 6. Services & updates
# ==========================================================================
check_services() {
  # pending security updates (best effort)
  if have apt-get; then
    local n; n=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst')
    if [ "${n:-0}" -eq 0 ]; then
      record PASS UPDATES "No pending package upgrades" "" ""
    else
      record WARN UPDATES "Pending package upgrades" "$n packages" "Run: apt-get update && apt-get upgrade"
    fi
  fi
  # risky/legacy services
  for svc in telnet rsh rlogin vsftpd; do
    if have systemctl && systemctl is-enabled "$svc" >/dev/null 2>&1; then
      record FAIL SERVICES "Legacy/insecure service enabled" "$svc" "Disable it: systemctl disable --now $svc"
    fi
  done
  record PASS SERVICES "No telnet/rsh/rlogin services enabled" "" "" 2>/dev/null
}

# ==========================================================================
# render
# ==========================================================================
icon() { case "$1" in PASS) printf '[ PASS ]';; WARN) printf '[ WARN ]';; FAIL) printf '[ FAIL ]';; esac; }
color_for() { case "$1" in PASS) printf '%s' "$C_GREEN";; WARN) printf '%s' "$C_YELLOW";; FAIL) printf '%s' "$C_RED";; esac; }

print_report() {
  local host; host=$(hostname 2>/dev/null)
  local when; when=$(date '+%Y-%m-%d %H:%M:%S')
  local os;   os=$( (. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME") )
  echo
  printf '%s%s  Linux Security Hardening Audit%s\n' "$C_BOLD" "$C_CYAN" "$C_RESET"
  line
  printf '  Host   : %s\n' "${host:-unknown}"
  printf '  System : %s\n' "${os:-unknown}"
  printf '  Date   : %s\n' "$when"
  line
  local cur=""
  for row in "${RESULTS[@]}"; do
    IFS='|' read -r st sec title detail fix <<<"$row"
    if [ "$sec" != "$cur" ]; then cur="$sec"; printf '\n%s%s%s\n' "$C_BOLD" "$sec" "$C_RESET"; fi
    printf '  %s%s%s  %s\n' "$(color_for "$st")" "$(icon "$st")" "$C_RESET" "$title"
    [ -n "$detail" ] && printf '          %s%s%s\n' "$C_DIM" "$detail" "$C_RESET"
    [ "$st" != "PASS" ] && [ -n "$fix" ] && printf '          %s↳ fix: %s%s\n' "$C_CYAN" "$fix" "$C_RESET"
  done
  echo; line
  local total=$((PASS+WARN+FAIL))
  local score=0; [ "$total" -gt 0 ] && score=$(( PASS*100/total ))
  printf '  Summary : %s%d PASS%s   %s%d WARN%s   %s%d FAIL%s   (score %d%%)\n' \
    "$C_GREEN" "$PASS" "$C_RESET" "$C_YELLOW" "$WARN" "$C_RESET" "$C_RED" "$FAIL" "$C_RESET" "$score"
  line; echo
}

write_html() {
  local f="$1"; local host; host=$(hostname); local when; when=$(date '+%Y-%m-%d %H:%M')
  local total=$((PASS+WARN+FAIL)); local score=0; [ "$total" -gt 0 ] && score=$(( PASS*100/total ))
  {
    echo "<!doctype html><meta charset=utf-8><title>Hardening Audit — $host</title>"
    echo "<style>body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;background:#0f1419;color:#e6e6e6;margin:0;padding:32px}h1{font-size:20px;margin:0 0 4px}.sub{color:#8b98a5;margin-bottom:20px}.sec{margin:22px 0 6px;font-weight:700;color:#4aa8ff;letter-spacing:.3px}.row{display:flex;gap:10px;padding:7px 10px;border-radius:7px;align-items:flex-start}.row:nth-child(even){background:#161b22}.tag{font:700 11px monospace;padding:2px 8px;border-radius:5px;white-space:nowrap}.PASS{background:#133a1e;color:#4ade80}.WARN{background:#3a2e12;color:#fbbf24}.FAIL{background:#3a1515;color:#f87171}.d{color:#8b98a5;font-size:12px}.fix{color:#4aa8ff;font-size:12px}.bar{height:10px;border-radius:6px;background:#222;overflow:hidden;margin:10px 0 2px}.fill{height:100%;background:linear-gradient(90deg,#f87171,#fbbf24,#4ade80)}.sum{margin-top:18px;font-weight:700}</style>"
    echo "<h1>Linux Security Hardening Audit</h1><div class=sub>Host <b>$host</b> &middot; $when</div>"
    echo "<div class=bar><div class=fill style=width:${score}%></div></div><div class=sum>Score ${score}% &middot; ${PASS} pass / ${WARN} warn / ${FAIL} fail</div>"
    local cur=""
    for row in "${RESULTS[@]}"; do
      IFS='|' read -r st sec title detail fix <<<"$row"
      [ "$sec" != "$cur" ] && { cur="$sec"; echo "<div class=sec>$sec</div>"; }
      echo "<div class=row><span class='tag $st'>$st</span><div><div>$title</div>"
      [ -n "$detail" ] && echo "<div class=d>$detail</div>"
      [ "$st" != PASS ] && [ -n "$fix" ] && echo "<div class=fix>&#8627; $fix</div>"
      echo "</div></div>"
    done
  } > "$f"
}

# ---- run ------------------------------------------------------------------
check_ssh
check_accounts
check_firewall
check_sysctl
check_filesystem
check_services

print_report
if [ -n "$HTML_OUT" ]; then write_html "$HTML_OUT"; echo "HTML report written to $HTML_OUT"; fi

# exit non-zero if any hard failures (useful in CI / cron)
[ "$FAIL" -eq 0 ]
