#!/usr/bin/env bash
# ioc-check.sh v0.0.3 — read-only аудит VPS по IOC инцидента AdminVPS (15–16.12.2026).
# Ничего не меняет в системе. Только чтение.
#   Локально:   sudo bash ioc-check.sh
#   Удалённо:   ssh root@HOST 'bash -s' < ioc-check.sh > "ioc_HOST_$(date +%F_%H%M).log" 2>&1
#   Своя дата:  SINCE=2026-12-10 sudo -E bash ioc-check.sh
# Код выхода: 0 — явных находок нет, 1 — есть [!], 2 — не root.
set -uo pipefail
export LC_ALL=C

IOC_RE='45\.128\.206\.69|192\.159\.101\.185'
SINCE="${SINCE:-2026-12-14}"
FOUND=0

if [[ -t 1 ]]; then R=$'\e[1;31m' G=$'\e[1;32m' Y=$'\e[1;33m' C=$'\e[1;36m' N=$'\e[0m'
else R='' G='' Y='' C='' N=''; fi
hdr()  { printf '\n%s== %s ==%s\n' "$C" "$*" "$N"; }
bad()  { printf '%s[!] %s%s\n' "$R" "$*" "$N"; FOUND=1; }
warn() { printf '%s[?] %s%s\n' "$Y" "$*" "$N"; }
ok()   { printf '%s[ok] %s%s\n' "$G" "$*" "$N"; }
step() { printf '%s  … %s%s\n' "$Y" "$*" "$N" >&2; }  # прогресс в stderr
have() { command -v "$1" >/dev/null 2>&1; }

[[ $EUID -eq 0 ]] || { echo "Нужен root: sudo bash $0" >&2; exit 2; }
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)

printf 'Хост: %s | %s | ядро %s | SINCE=%s\n' "$(hostname)" \
  "$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-?}")" "$(uname -r)" "$SINCE"

# ---------------------------------------------------------------------------
hdr "0. Покрытие логов (если логи начинаются позже 15.12 — проверка по ним неполная)"
for f in /var/log/auth.log* /var/log/secure*; do
  [[ -f $f ]] && printf '  %-28s %s\n' "$f" "$(zcat -f "$f" 2>/dev/null | head -n1 | cut -c1-32)"
done
have journalctl && printf '  journal: с %s, размер: %s\n' \
  "$(journalctl -q --no-pager -o short-iso 2>/dev/null | head -n1 | cut -d' ' -f1)" \
  "$(journalctl --disk-usage 2>/dev/null | grep -oE '[0-9.]+[KMGT]' | head -n1)"
for f in /var/log/wtmp /var/log/btmp; do
  [[ -f $f && ! -s $f ]] && warn "$f пустой — возможна зачистка"
done

# ---------------------------------------------------------------------------
hdr "1. IOC IP в логах, wtmp/btmp, соединениях, firewall"
hits=$(
  zgrep -hE "$IOC_RE" /var/log/auth.log* /var/log/secure* 2>/dev/null
  if have journalctl; then
    step "journal с $SINCE (на слабом VPS может занять пару минут)"
    timeout 300 journalctl -q --no-pager --since "$SINCE" -o short-iso 2>/dev/null | grep -E "$IOC_RE"
    [[ ${PIPESTATUS[0]} -eq 124 ]] && printf '%s[?] journal: таймаут 300с — результат неполный%s\n' "$Y" "$N" >&2
  fi
  for f in /var/log/wtmp* /var/log/btmp*; do
    [[ -f $f && $f != *.gz ]] || continue
    step "$f ($(du -h "$f" | cut -f1))"
    timeout 180 last -aiF -f "$f" 2>/dev/null | grep -E "$IOC_RE" | sed "s|^|[$f] |"
  done
  ss -tnpH 2>/dev/null | grep -E "$IOC_RE" | sed 's/^/[ss] /'
  have nft && nft list ruleset 2>/dev/null | grep -E "$IOC_RE" | sed 's/^/[nft] /'
  have iptables-save && iptables-save 2>/dev/null | grep -E "$IOC_RE" | sed 's/^/[iptables] /'
)
if [[ -n $hits ]]; then
  bad "Найдены IOC IP:"; printf '%s\n' "$hits" | sort -u | head -n 200
else
  ok "IOC IP не найдены"
fi

# ---------------------------------------------------------------------------
hdr "2. Успешные SSH-входы — все IP должны быть твоими"
{
  if compgen -G '/var/log/auth.log*' >/dev/null || compgen -G '/var/log/secure*' >/dev/null; then
    zgrep -h 'Accepted ' /var/log/auth.log* /var/log/secure* 2>/dev/null
  elif have journalctl; then
    journalctl -q --no-pager --since "$SINCE" 2>/dev/null | grep 'Accepted '
  fi
} | grep -oE 'Accepted [a-z-]+ for [^ ]+ from [0-9a-fA-F:.]+' | sort | uniq -c | sort -rn | head -n 50
echo "--- last с $SINCE:"
last -aiF -s "$SINCE" 2>/dev/null | head -n 40

# ---------------------------------------------------------------------------
hdr "3. authorized_keys всех пользователей ([!] = ctime после $SINCE)"
"$SSHD" -T 2>/dev/null | grep -iE '^(authorizedkeysfile|authorizedkeyscommand) '
declare -A seen=()
while IFS=: read -r user _ _ _ _ home _; do
  for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    [[ -f $f && -z ${seen[$f]:-} ]] || continue
    seen[$f]=1
    printf '%s [%s] mtime=%s ctime=%s\n' "$f" "$user" \
      "$(stat -c %y "$f" | cut -d. -f1)" "$(stat -c %z "$f" | cut -d. -f1)"
    keys=$(ssh-keygen -lf "$f" 2>/dev/null)
    printf '%s\n' "${keys:-(ключей нет)}" | sed 's/^/    /'
    if [[ -n $(find "$f" -newerct "$SINCE" 2>/dev/null) ]]; then
      bad "изменён после $SINCE: $f"
    fi
  done
done < <(getent passwd)

# ---------------------------------------------------------------------------
hdr "4. Пользователи и привилегии"
while read -r l; do bad "UID 0 не root: $l"; done < <(awk -F: '$3==0 && $1!="root"' /etc/passwd)
echo "--- пользователи с login shell:"
awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print "  "$1" uid="$3" home="$6" shell="$7}' /etc/passwd
echo "--- группы sudo/wheel/admin:"
getent group sudo wheel admin 2>/dev/null | sed 's/^/  /'
echo "--- sudoers (без комментариев):"
grep -rhvE '^\s*(#|$)' /etc/sudoers /etc/sudoers.d 2>/dev/null | sed 's/^/  /'

# ---------------------------------------------------------------------------
hdr "5. Изменённые после $SINCE файлы доступа/автозапуска (ctime; апдейты дают шум)"
changed=$(
  find /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d \
       /etc/ssh /etc/pam.d /etc/ld.so.preload /etc/ld.so.conf.d /etc/rc.local \
       /etc/profile /etc/profile.d /etc/bash.bashrc /etc/environment \
       /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly \
       /var/spool/cron /etc/systemd/system /etc/init.d /etc/update-motd.d \
       -xdev -newerct "$SINCE" -printf '%CY-%Cm-%Cd %CH:%CM  %p\n' 2>/dev/null
  find /root /home -maxdepth 5 \( -name '.bashrc' -o -name '.profile' -o -name '.bash_profile' \
       -o -name '.bash_logout' -o -name '.zshrc' -o -path '*/.config/systemd/*' \) \
       -newerct "$SINCE" -printf '%CY-%Cm-%Cd %CH:%CM  %p\n' 2>/dev/null
)
if [[ -n $changed ]]; then
  warn "Если это менял не ты / не apt — разбирать:"; printf '%s\n' "$changed" | sort
else
  ok "изменений нет"
fi
if [[ -s /etc/ld.so.preload ]]; then bad "/etc/ld.so.preload не пуст:"; cat /etc/ld.so.preload; fi

# ---------------------------------------------------------------------------
hdr "6. Cron и systemd timers"
grep -HvE '^\s*(#|$)' /etc/crontab /etc/cron.d/* 2>/dev/null
for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do
  [[ -f $f ]] || continue
  echo "--- $f"; grep -vE '^\s*(#|$)' "$f"
done
have systemctl && systemctl list-timers --all --no-pager 2>/dev/null

# ---------------------------------------------------------------------------
hdr "7. Сессии, процессы, сеть"
w 2>/dev/null
echo "--- установленные TCP-соединения:"
ss -tnp state established 2>/dev/null
echo "--- слушающие порты:"
ss -tulpn 2>/dev/null
echo "--- топ CPU:"
ps -eo pid,ppid,user,%cpu,%mem,etime,cmd --sort=-%cpu 2>/dev/null | head -n 15
# (deleted) бывает и легитимно после apt upgrade без рестарта сервиса
for p in /proc/[0-9]*; do
  exe=$(readlink "$p/exe" 2>/dev/null) || continue
  case $exe in /tmp/*|/var/tmp/*|/dev/shm/*)
    bad "PID ${p#/proc/} запущен из временного каталога: $exe" ;; esac
  [[ $exe == *' (deleted)' ]] && warn "PID ${p#/proc/} работает из удалённого бинаря: $exe ($(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-100))"
done
# Исполняемые файлы в tmp — эвристика: сборки (dkms, git-исходники) дают шум, поэтому [?] по папкам.
tmpx=$(find /tmp /var/tmp /dev/shm -xdev -type f -perm /111 -not -path '*/.git/*' 2>/dev/null)
if [[ -n $tmpx ]]; then
  warn "исполняемые файлы во временных каталогах (кол-во по папкам):"
  printf '%s\n' "$tmpx" | awk -F/ '{print "/"$2"/"$3}' | sort | uniq -c | sed 's/^/    /'
  while IFS= read -r f; do
    [[ $(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n') == 7f454c46 ]] && warn "  ELF-бинарь: $f"
  done <<<"$tmpx"
fi

# ---------------------------------------------------------------------------
hdr "8. Целостность бинарей из пакетов"
verify=''
step "проверка пакетов (1–5 минут)"
if have dpkg; then
  verify=$(dpkg --verify 2>/dev/null | awk '$2!="c"' | grep -E ' /(usr/)?(s?bin|lib)')
elif have rpm; then
  verify=$(rpm -Va 2>/dev/null | awk '$2!="c"' | grep -E ' /(usr/)?(s?bin|lib)')
else
  warn "нет dpkg/rpm — пропуск"
fi
if [[ -n $verify ]]; then bad "Изменённые/отсутствующие файлы пакетов:"; printf '%s\n' "$verify"
elif have dpkg || have rpm; then ok "бинари пакетов не изменены"; fi

# ---------------------------------------------------------------------------
hdr "9. Текущая конфигурация sshd и firewall"
"$SSHD" -T 2>/dev/null | grep -iE '^(port|listenaddress|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|allowusers|allowgroups) '
have ufw && ufw status verbose 2>/dev/null

# ---------------------------------------------------------------------------
hdr "Итог"
if (( FOUND )); then
  bad "Есть находки — разбирай пункты с [!]"; exit 1
else
  ok "Явных индикаторов нет. Пункты [?] просмотри глазами. Учти: root-доступ позволяет почистить логи."
  exit 0
fi
