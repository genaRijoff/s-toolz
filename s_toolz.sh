#!/usr/bin/env bash
# s_toolz.sh (2tools) — Ubuntu 24.04 Secure Bootstrap
# v1.2.6 — v1.2.5 + чистый summary в режимах без SSH-ввода.
#
# Запуск — ТОЛЬКО из файла (curl | bash и sudo bash <(curl) не работают):
#   curl -fsSLo s_toolz.sh https://raw.githubusercontent.com/genaRijoff/s-toolz/<commit-sha>/s_toolz.sh
#   sudo bash s_toolz.sh
#
# Changelog v1.2.6:
#   ! summary: в режимах без SSH-ввода (--netfix-only, --unattended-only,
#     --hardening-only) печатались пустые User/Port/IP/Key, строка
#     "Connect: ssh -p @<ip>" и нерелевантный sshd exposure
#
# Changelog v1.2.5:
#   + netfix: находит и правит off-link IPv6-шлюз в netplan — причину
#     таймаута systemd-networkd-wait-online.service (120 с на каждой
#     загрузке) на VPS, где шаблон хостера задаёт шлюз вне префикса
#     интерфейса без on-link: true
#   + Флаги: --netfix-only, --netfix-apply, --no-netfix; --check --netfix-only
#     работает как чистая диагностика, ничего не меняя
#   = остальное поведение идентично v1.2.4
#
# Changelog v1.2.4:
#   ! MOTD: штатные скрипты не отключались — `chmod -x` под umask 077 оставлял
#     x у группы/остальных (-rw-r-xr-x), run-parts от root их запускал → chmod a-x
#   ! MOTD: 50-landscape-sysinfo (симлинк) отключается через debconf landscape-common
#
# Changelog v1.2.3:
#   ! Убраны личные дефолты логина/порта: спрашиваются при запуске, либо
#     --user/--port, либо env BOOTSTRAP_USER/BOOTSTRAP_PORT (как раньше)
#   + Запуск не из файла (curl | bash, bash -c) → понятная ошибка вместо
#     "BASH_SOURCE[0]: unbound variable"
#   + Подсказка "Restore:" — абсолютный путь к скрипту через sudo bash
#     (при bash <(curl ...) — плейсхолдер вместо несуществующего /dev/fd/63)
#
# Changelog v1.2.2:
#   ! SIGHUP (обрыв SSH) вызывает откат SSH (раньше — только EXIT, без отката);
#     die() больше не прерывается повторным сигналом
#   ! sshd: проверка эффективного AllowUsers (накапливается из ВСЕХ файлов) и
#     Match-блоков через sshd -T -C; добавлен AuthenticationMethods publickey
#   ! setup_user: authorized_keys пишется от имени пользователя (runuser) —
#     нет chown/записи от root по подменённому symlink (эскалация до root)
#   ! validate_username: только UID_MIN..UID_MAX из login.defs (отсекает nobody=65534)
#   ! do_restore: созданные файлы не удалялись (фильтр /* резал все абсолютные пути),
#     .created и *.tar.gz копировались в /; маркер .created теперь создаётся всегда;
#     удаление только по allowlist; проверка root; UFW открывает восстановленный порт
#   ! dry-run: не падает (новый пользователь, confirm_ssh), не удаляет файлы,
#     не обнуляет apt-лог, не перезагружает сервер
#   + pipefail + `| grep -q`: убраны ложные срабатывания (confirm_ssh → откат, unattended)
#   + cloud-init rc=2 (recoverable errors, cloud-init >= 23.4) больше не валит bootstrap
#   + логи создаются без следования symlink (/var/log на Ubuntu = root:syslog 0775)
#   + снимки /etc/ssh и /etc/fail2ban делаются ДО изменений; без приватных host-ключей
#   + MOTD показывает "System restart required"; ключ без управляющих символов;
#     JSON-экранирование fingerprint; удаление `limit 22/tcp`; подсказка IdentitiesOnly
#   = CLI, пути и формат конфигов — как в v1.2.1
#
# Changelog v1.2.1:
#   + setup_motd: chmod 0755 "$MOTD_SCRIPT" после MOTDEOF (страховка +x)
#   + do_restore: обязателен .created; фильтр .. и абсолютных путей
#   + confirm_ssh: при --yes проверка sshd -T порта (защита от lockout)
#   + log_init: убрана двойная запись в $MAIN_LOG
#   + main: --check для hardening-only/unattended-only до case
#   + parse_args: --port валидируется сразу
#   = поведение без флагов идентично v1.2.0

set -Eeuo pipefail

readonly SCRIPT_VERSION="1.2.6"

# ── Дефолты ──────────────────────────────────────────────────────────────────
# Без зашитых значений: публичный скрипт не должен выдавать логин/порт твоих серверов
DEFAULT_USERNAME="${BOOTSTRAP_USER:-}"
DEFAULT_SSH_PORT="${BOOTSTRAP_PORT:-}"
readonly MIN_PASS_LEN=8
CONFIRM_TIMEOUT=300

# ── Флаги ────────────────────────────────────────────────────────────────────
DRY_RUN=0
ASSUME_YES=0
CHECK_ONLY=0
RESTORE_DIR=""
OPEN_80_443=1
WANT_MOTD=1
REBOOT_PROMPT=1
WARN_TMUX=1
NETFIX=1
NETFIX_APPLY=0
JSON_OUT=0
CLI_USER=""
CLI_PORT=""
CLI_KEY=""
CLI_KEY_FILE=""
RUN_MODE="full"          # full | ssh-only | hardening-only | unattended-only | netfix-only

# ── Пути ─────────────────────────────────────────────────────────────────────
readonly SSHD_DROPIN="/etc/ssh/sshd_config.d/00-secure.conf"
readonly SSHD_DROPIN_OLD="/etc/ssh/sshd_config.d/secure.conf"
readonly SYSCTL_FILE="/etc/sysctl.d/99-security.conf"
readonly F2B_JAIL="/etc/fail2ban/jail.local"
readonly MOTD_SCRIPT="/etc/update-motd.d/01-minimal"
readonly UU_FILE="/etc/apt/apt.conf.d/51-security-upgrades"
readonly TIMEOUT_FILE="/etc/profile.d/timeout.sh"
readonly MAIN_LOG="/var/log/2tools-ssh.log"

# Файлы, которые создаёт сам скрипт: только их --restore вправе удалять (allowlist)
readonly MANAGED_FILES=("$SSHD_DROPIN" "$SSHD_DROPIN_OLD" "$SYSCTL_FILE" "$F2B_JAIL"
                        "$MOTD_SCRIPT" "$UU_FILE" "$TIMEOUT_FILE" "/etc/sudoers.d/no-lecture")

BACKUP_DIR="/var/backups/2tools-$(date +%Y%m%d-%H%M%S)"
readonly BACKUP_DIR

APT_LOG="/var/log/2tools-apt.log"
readonly APT_OPTS=(-y -q
    -o DPkg::Lock::Timeout=600
    -o Dpkg::Options::=--force-confdef
    -o Dpkg::Options::=--force-confold)

# ── Состояние ────────────────────────────────────────────────────────────────
SSH_CHANGED=0
UFW_CHANGED=0
NETFIX_STATUS="skipped"
WORKDIR=""
SERVER_IP=""
KEY_FP=""
USERNAME=""
SSH_PORT=""
USER_PASS=""
PUBLIC_KEY=""

umask 077

# ── Вывод ────────────────────────────────────────────────────────────────────
if [[ -t 1 ]]; then
    RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'; CYAN=$'\033[0;36m'; NC=$'\033[0m'
else
    RED=""; GREEN=""; YELLOW=""; CYAN=""; NC=""
fi

ok()   { printf '%s✓%s %s\n' "$GREEN" "$NC" "$1"; }
warn() { printf '%s⚠%s %s\n' "$YELLOW" "$NC" "$1"; }
err()  { printf '%s✗%s %s\n' "$RED" "$NC" "$1" >&2; }
step() { printf '\n%s>>> %s%s\n' "$CYAN" "$1" "$NC"; }

# ── Audit log (user.info → /var/log/syslog) ──────────────────────────────────
log_audit() {
    logger -t "2tools-bootstrap" -p "user.info" "$1" 2>/dev/null || true
}

# Создать/обнулить лог, не следуя symlink: на Ubuntu /var/log = root:syslog 0775,
# и ': >file' от root обнулил бы цель подложенной ссылки. install заменяет саму ссылку.
prepare_log() {
    install -m 0600 -o root -g root /dev/null "$1" 2>/dev/null
}

# ── Основной лог в файл ──────────────────────────────────────────────────────
log_init() {
    if [[ "$DRY_RUN" == "1" || "$CHECK_ONLY" == "1" ]]; then
        return 0
    fi
    if [[ -w "$(dirname "$MAIN_LOG")" ]] || [[ -w "$MAIN_LOG" ]]; then
        prepare_log "$MAIN_LOG" || true
        exec > >(tee -a "$MAIN_LOG") 2>&1
        # Строка уйдёт и в stdout (→ tee → $MAIN_LOG), и в терминал.
        # Дополнительный >> "$MAIN_LOG" не нужен — иначе будет дубль.
        printf '# 2tools-ssh v%s started %s\n' "$SCRIPT_VERSION" "$(date -Is)"
    else
        warn "Cannot write $MAIN_LOG — continuing without main log"
    fi
}

# ── Usage ────────────────────────────────────────────────────────────────────
usage() {
    cat <<EOF
s_toolz.sh (2tools) v$SCRIPT_VERSION — Ubuntu 24.04 Secure Bootstrap

Usage: $0 [OPTIONS]

Modes:
  --check              Validate inputs and environment, then exit
  --dry-run            Print what would be done, change nothing
  --restore DIR        Restore configs from a previous $BACKUP_DIR and exit
  --ssh-only           Only SSH config + restart + confirm (no apt/ufw/f2b)
  --hardening-only     Only sysctl + fail2ban + motd + unattended + timeout
  --unattended-only    Only unattended-upgrades config
  --netfix-only        Only the netplan off-link IPv6 gateway fix

Options:
  --user NAME          Username (prompted if omitted; env BOOTSTRAP_USER)
  --port N             SSH port (prompted if omitted; env BOOTSTRAP_PORT)
  --key "ssh-ed25519 AAAA... comment"
  --key-file PATH      Read public key from file, or '-' for stdin
  --timeout SEC        Seconds to confirm SSH login (default: $CONFIRM_TIMEOUT)
  --motd on|off        Install custom MOTD (default: on)
  --no-ufw-80-443      Do not open 80/443 in UFW
  --no-reboot-prompt   Do not ask to reboot at the end
  --no-tmux-warning    Suppress tmux/screen warning
  --no-netfix          Skip the netplan off-link IPv6 gateway check
  --netfix-apply       Apply the netfix now (restarts systemd-networkd)
  --json               Print machine-readable JSON summary at the end
  --yes                Assume yes for confirmations (password/key still required)
  --version            Print version
  -h, --help           This help

Environment:
  BOOTSTRAP_USER, BOOTSTRAP_PORT — same as --user/--port
EOF
}

# ── Args ─────────────────────────────────────────────────────────────────────
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --user)         CLI_USER="${2:?}"; shift 2 ;;
            --port)
                CLI_PORT="${2:?}"
                validate_port "$CLI_PORT" || { err "Invalid --port: $CLI_PORT"; exit 2; }
                shift 2
                ;;
            --key)          CLI_KEY="${2:?}"; shift 2 ;;
            --key-file)     CLI_KEY_FILE="${2:?}"; shift 2 ;;
            --timeout)      CONFIRM_TIMEOUT="${2:?}"; shift 2 ;;
            --motd)         case "${2:-}" in on) WANT_MOTD=1;; off) WANT_MOTD=0;; *) err "--motd on|off"; exit 2;; esac; shift 2 ;;
            --no-ufw-80-443) OPEN_80_443=0; shift ;;
            --no-reboot-prompt) REBOOT_PROMPT=0; shift ;;
            --no-tmux-warning)  WARN_TMUX=0; shift ;;
            --json)         JSON_OUT=1; shift ;;
            --dry-run)      DRY_RUN=1; shift ;;
            --check)        CHECK_ONLY=1; shift ;;
            --ssh-only)     RUN_MODE="ssh-only"; shift ;;
            --hardening-only) RUN_MODE="hardening-only"; shift ;;
            --unattended-only) RUN_MODE="unattended-only"; shift ;;
            --netfix-only)  RUN_MODE="netfix-only"; shift ;;
            --no-netfix)    NETFIX=0; shift ;;
            --netfix-apply) NETFIX_APPLY=1; shift ;;
            --yes|-y)       ASSUME_YES=1; shift ;;
            --restore)      RESTORE_DIR="${2:?}"; shift 2 ;;
            --version)      echo "$SCRIPT_VERSION"; exit 0 ;;
            -h|--help)      usage; exit 0 ;;
            *) err "Unknown option: $1"; usage; exit 2 ;;
        esac
    done
    [[ "$CONFIRM_TIMEOUT" =~ ^[0-9]+$ ]] || { err "--timeout must be numeric"; exit 2; }
}

# ── Cleanup ──────────────────────────────────────────────────────────────────
cleanup() {
    [[ -t 1 ]] && { tput cnorm 2>/dev/null || true; }
    [[ -n "$WORKDIR" && -d "$WORKDIR" ]] && rm -rf -- "$WORKDIR"
    return 0
}

# ── Бэкап / восстановление ───────────────────────────────────────────────────
restore_file() {
    local f="$1"
    if [[ -e "$BACKUP_DIR$f" ]]; then
        cp -a -- "$BACKUP_DIR$f" "$f"
    elif grep -qxF -- "$f" "$BACKUP_DIR/.created" 2>/dev/null; then
        rm -f -- "$f"
    fi
}

# Открыть в UFW порт(ы) sshd из текущего конфига на диске, если UFW активен.
# Без `| grep -q`: при pipefail ранний выход grep даёт ложное «inactive» → lockout.
ufw_open_ssh_ports() {
    local label="$1" p
    command -v ufw >/dev/null 2>&1 || return 0
    [[ "$(ufw status 2>/dev/null)" == "Status: active"* ]] || return 0
    for p in $(sshd -T 2>/dev/null | awk '$1=="port"{print $2}'); do
        ufw allow "$p/tcp" comment "$label" >/dev/null 2>&1 || true
        warn "UFW: port $p/tcp opened ($label)"
    done
}

rollback_ssh() {
    warn "Rollback SSH config..."
    restore_file "$SSHD_DROPIN"
    restore_file "$SSHD_DROPIN_OLD"
    mkdir -p /run/sshd
    # Сначала открыть порт восстановленного конфига, потом перезапуск sshd (без окна)
    if (( UFW_CHANGED )); then
        ufw_open_ssh_ports "SSH (rollback)"
    fi
    if sshd -t 2>/dev/null; then
        systemctl restart ssh.service 2>/dev/null || systemctl start ssh.socket 2>/dev/null || true
    else
        err "sshd -t fails even after rollback — check $BACKUP_DIR manually"
    fi
    SSH_CHANGED=0
    log_audit "SSH rollback performed"
}

die() {
    trap - ERR
    trap '' INT TERM HUP     # откат не должен прерываться повторным сигналом
    set +e
    err "$1"
    (( SSH_CHANGED )) && rollback_ssh
    log_audit "Bootstrap FAILED: $1"
    exit 1
}

# Обрыв SSH-сессии (SIGHUP) раньше убивал скрипт без отката — срабатывал только EXIT.
# Терминала уже нет: пишем только в лог, иначе SIGPIPE/EIO от tee оборвёт откат.
on_hup() {
    trap '' PIPE
    if (( DRY_RUN || CHECK_ONLY )) || [[ ! -f "$MAIN_LOG" || -L "$MAIN_LOG" ]] \
        || ! { exec >>"$MAIN_LOG"; } 2>/dev/null; then
        exec >/dev/null
    fi
    exec 2>&1
    die "SIGHUP: terminal lost"
}

trap cleanup EXIT
trap 'die "Command failed (line $LINENO): $BASH_COMMAND"' ERR
trap 'echo; die "Interrupted"' INT TERM
trap on_hup HUP

# Каталог бэкапа + маркер .created: --restore требует маркер, а раньше он появлялся
# только если создавался новый файл (на повторном прогоне бэкап был «невосстановимым»).
init_backup_dir() {
    mkdir -p "$BACKUP_DIR"
    [[ -e "$BACKUP_DIR/.created" ]] || : >"$BACKUP_DIR/.created"
}

is_managed_file() {
    local m
    for m in "${MANAGED_FILES[@]}"; do
        [[ "$1" == "$m" ]] && return 0
    done
    return 1
}

backup_file() {
    local f="$1"
    init_backup_dir
    if [[ -e "$f" ]]; then
        [[ -e "$BACKUP_DIR$f" ]] || cp -a --parents -- "$f" "$BACKUP_DIR/"
    else
        grep -qxF -- "$f" "$BACKUP_DIR/.created" 2>/dev/null || printf '%s\n' "$f" >>"$BACKUP_DIR/.created"
    fi
}

write_file() {
    local dst="$1" mode="$2" tmp
    tmp="$(mktemp "$WORKDIR/wf.XXXXXX")"
    cat >"$tmp"
    if (( DRY_RUN )); then
        ok "[dry-run] would write $dst (mode $mode)"
        return 0
    fi
    backup_file "$dst"
    install -m "$mode" -o root -g root -- "$tmp" "$dst.2tools-new"
    mv -f -- "$dst.2tools-new" "$dst"
}

install_sudoers() {
    local name="$1" content="$2" tmp
    tmp="$(mktemp "$WORKDIR/sudo.XXXXXX")"
    printf '%s\n' "$content" >"$tmp"
    visudo -cqf "$tmp" || die "sudoers syntax error: $name"
    printf '%s\n' "$content" | write_file "/etc/sudoers.d/$name" 0440
}

# ── Spinner ──────────────────────────────────────────────────────────────────
spin() {
    local pid="$1" msg="${2:-Working...}" i=0
    local -a frames=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
    if [[ ! -t 1 ]]; then
        printf '%s\n' "$msg"
        while kill -0 "$pid" 2>/dev/null; do sleep 1; done
        return 0
    fi
    tput civis 2>/dev/null || true
    while kill -0 "$pid" 2>/dev/null; do
        printf '\r %s%s%s %s' "$CYAN" "${frames[i]}" "$NC" "$msg"
        i=$(( (i + 1) % 10 ))
        sleep 0.1
    done
    printf '\r%-60s\r' " "
    tput cnorm 2>/dev/null || true
}

run_bg() {
    local msg="$1" pid rc=0
    shift
    if (( DRY_RUN )); then
        ok "[dry-run] would run: $*"
        return 0
    fi
    printf '\n==> %s: %s\n' "$(date -Is)" "$*" >>"$APT_LOG"
    setsid -w "$@" </dev/null >>"$APT_LOG" 2>&1 &
    pid=$!
    spin "$pid" "$msg"
    wait "$pid" || rc=$?
    if (( rc != 0 )); then
        tail -n 15 "$APT_LOG" >&2 || true
        die "Failed (rc=$rc): $* (log: $APT_LOG)"
    fi
}

# ── Валидация ────────────────────────────────────────────────────────────────
validate_username() {
    local u="$1" uid uid_min uid_max
    [[ "$u" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { err "Invalid username: [a-z_][a-z0-9_-], max 32"; return 1; }
    if uid="$(id -u "$u" 2>/dev/null)"; then
        # Только обычные аккаунты: < UID_MIN — системные, > UID_MAX — nobody (65534) и т.п.
        # (раньше nobody проходил: получал пароль и sudo до падения на "Home dir not found")
        uid_min="$(awk '$1=="UID_MIN"{print $2}' /etc/login.defs 2>/dev/null || true)"
        uid_max="$(awk '$1=="UID_MAX"{print $2}' /etc/login.defs 2>/dev/null || true)"
        [[ "$uid_min" =~ ^[0-9]+$ ]] || uid_min=1000
        [[ "$uid_max" =~ ^[0-9]+$ ]] || uid_max=60000
        if (( uid < uid_min || uid > uid_max )); then
            err "User '$u' (uid $uid) is not a regular account (UID $uid_min..$uid_max)"; return 1
        fi
    fi
}

validate_port() {
    local p="$1" users
    if [[ ! "$p" =~ ^[1-9][0-9]{0,4}$ ]] || (( p > 65535 )); then
        err "Port must be 1-65535"; return 1
    fi
    if (( p == 80 || p == 443 )); then
        err "Port $p reserved for HTTP/HTTPS"; return 1
    fi
    if command -v ss >/dev/null 2>&1; then
        users="$(ss -Htlnp "sport = :$p" 2>/dev/null || true)"
        if [[ -n "$users" && "$users" != *'"sshd"'* ]]; then
            err "Port $p already in use: $users"; return 1
        fi
    fi
}

validate_pubkey() {
    local key="$1" tmp
    [[ "$key" != *$'\n'* ]] || { err "Key must be a single line"; return 1; }
    # Управляющие символы (ESC и т.п.) в комментарии ключа → инъекция в терминал/лог/JSON
    [[ "${key//$'\t'/ }" != *[[:cntrl:]]* ]] || { err "Key contains control characters"; return 1; }
    [[ "$key" =~ ^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+/]+={0,3}([[:space:]].*)?$ ]] \
        || { err "Invalid or weak key type (allowed: ed25519, ecdsa, sk-*)"; return 1; }
    tmp="$(mktemp "${WORKDIR:-/tmp}/key.XXXXXX")"
    printf '%s\n' "$key" >"$tmp"
    if ! ssh-keygen -l -f "$tmp" >/dev/null 2>&1; then
        rm -f -- "$tmp"; err "ssh-keygen cannot parse the key"; return 1
    fi
    rm -f -- "$tmp"
}

key_fingerprint() {
    local tmp fp
    tmp="$(mktemp "${WORKDIR:-/tmp}/key.XXXXXX")"
    printf '%s\n' "$1" >"$tmp"
    fp="$(ssh-keygen -l -f "$tmp")"
    rm -f -- "$tmp"
    printf '%s\n' "$fp"
}

wait_listen() {
    local port="$1" _
    for _ in {1..20}; do
        ss -Htlnp "sport = :$port" 2>/dev/null | grep -q '"sshd"' && return 0
        sleep 0.5
    done
    return 1
}

public_ip() {
    local ip
    ip="$(curl -fsS -4 --max-time 5 https://ifconfig.me 2>/dev/null || true)"
    if [[ ! "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
        ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}')"
    fi
    printf '%s\n' "${ip:-<server-ip>}"
}

# IP текущего SSH-клиента (для проверки Match Address). Под sudo SSH_CONNECTION
# сброшен env_reset → fallback на utmp (who -m). Пусто, если определить нельзя.
client_ip() {
    local sc="${SSH_CONNECTION:-}" ip
    ip="${sc%% *}"
    if [[ -z "$ip" ]]; then
        ip="$(who -m 2>/dev/null | sed -n 's/.*(\([^)]*\)).*/\1/p')"
    fi
    if [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || ( "$ip" == *:* && "$ip" =~ ^[0-9A-Fa-f:]+$ ) ]]; then
        printf '%s\n' "$ip"
    fi
    return 0
}

confirm() {
    local r
    if (( ASSUME_YES )); then
        ok "(auto-yes) $1"
        return 0
    fi
    read -r -n 1 -p "$1 (y/N): " r || r=""
    echo
    [[ "$r" =~ ^[Yy]$ ]]
}

# ── Восстановление ───────────────────────────────────────────────────────────
do_restore() {
    local dir="$1"
    [[ $EUID -eq 0 ]] || { err "Run as root"; exit 1; }
    [[ -d "$dir" ]] || { err "Not a directory: $dir"; exit 1; }
    # Обязателен .created — маркер 2tools-бэкапа. Без него refuse.
    [[ -f "$dir/.created" ]] || { err "Not a 2tools backup (no .created marker): $dir"; exit 1; }
    warn "Restoring from $dir"
    confirm "This will overwrite system configs. Continue?" || exit 0

    local rel src dst ddir f n=0
    # Файлы бэкапа лежат минимум на 2 уровня (etc/..., home/...); в корне — только
    # метаданные (.created, *.tar.gz). %P — путь без "./": раньше find отдавал
    # "./.created", сравнение не срабатывало, и метаданные копировались в /.
    while IFS= read -r -d '' rel; do
        case "$rel" in
            *..*) warn "skip suspicious path: $rel"; continue ;;
        esac
        src="$dir/$rel"
        dst="/$rel"
        ddir="$(dirname "$dst")"
        # Не писать от root сквозь symlink (в т.ч. в домашних каталогах пользователей)
        if [[ -L "$dst" || "$(realpath -m -- "$ddir")" != "$ddir" ]]; then
            warn "skip (symlink in path): $dst"; continue
        fi
        mkdir -p "$ddir"
        cp -a -- "$src" "$dst"
        ok "restored $dst"
        n=$((n+1))
    done < <(cd "$dir" && find . -mindepth 2 -type f -printf '%P\0' 2>/dev/null)

    # .created хранит АБСОЛЮТНЫЕ пути (раньше фильтр /* пропускал их все — созданные
    # скриптом файлы, включая 00-secure.conf, не удалялись). Удаляем только allowlist.
    while IFS= read -r f; do
        [[ -z "$f" ]] && continue
        if is_managed_file "$f"; then
            rm -f -- "$f" && ok "removed created $f"
        else
            warn "skip unexpected .created entry: $f"
        fi
    done <"$dir/.created"

    ok "Restore: $n files copied"
    mkdir -p /run/sshd
    if sshd -t 2>/dev/null; then
        # Порт восстановленного конфига мог быть закрыт в UFW (22 удаляется после
        # подтверждения входа) → без этого рестарт sshd = lockout
        ufw_open_ssh_ports "SSH (restore)"
        systemctl restart ssh.service 2>/dev/null || true
        ok "sshd restarted"
    else
        warn "sshd -t failed after restore — check manually"
    fi
    command -v fail2ban-client >/dev/null 2>&1 && systemctl restart fail2ban 2>/dev/null || true
    [[ -f "$SYSCTL_FILE" ]] && sysctl -e -q -p "$SYSCTL_FILE" 2>/dev/null || true
    log_audit "Restore from $dir completed"
    ok "Restore complete"
    exit 0
}

# ── Preflight ────────────────────────────────────────────────────────────────
check_disk_space() {
    local need_mb=1024 avail_mb
    avail_mb="$(df -Pm / | awk 'NR==2{print $4}')"
    if [[ "$avail_mb" =~ ^[0-9]+$ ]] && (( avail_mb < need_mb )); then
        warn "Low disk space on /: ${avail_mb}MB free (< ${need_mb}MB)"
        confirm "Continue anyway?" || exit 0
    fi
    local tmp_avail
    tmp_avail="$(df -Pm /tmp | awk 'NR==2{print $4}')"
    if [[ "$tmp_avail" =~ ^[0-9]+$ ]] && (( tmp_avail < 200 )); then
        warn "Low disk space on /tmp: ${tmp_avail}MB free"
    fi
}

check_apt_lock() {
    if command -v fuser >/dev/null 2>&1; then
        if fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; then
            warn "apt/dpkg lock is held right now — will wait up to 600s"
        fi
    fi
}

# Очистка легаси-мусора от старых прогонов
cleanup_legacy() {
    local n=0
    if (( DRY_RUN || CHECK_ONLY )); then
        return 0    # dry-run/check ничего не меняют на диске
    fi
    if compgen -G "/etc/sudoers.d/*.2tools-new" >/dev/null; then
        rm -f /etc/sudoers.d/*.2tools-new
        n=$((n+1))
    fi
    local h
    for h in /home/* /root; do
        [[ -d "$h/.ssh" ]] || continue
        if compgen -G "$h/.ssh/authorized_keys.bak.*" >/dev/null; then
            rm -f "$h/.ssh/authorized_keys.bak."*
            n=$((n+1))
        fi
    done
    (( n )) && ok "Cleaned legacy artifacts ($n locations)"
    return 0
}

preflight() {
    [[ $EUID -eq 0 ]] || { err "Run as root"; exit 1; }
    [[ -t 0 ]] || { err "Interactive terminal required"; exit 1; }
    command -v systemctl >/dev/null 2>&1 || { err "systemd required"; exit 1; }
    command -v ssh-keygen >/dev/null 2>&1 || { err "ssh-keygen not found: apt install openssh-client"; exit 1; }
    command -v runuser >/dev/null 2>&1 || { err "runuser not found (util-linux)"; exit 1; }

    local id="" ver=""
    if [[ -r /etc/os-release ]]; then
        id="$(. /etc/os-release && echo "${ID:-}")"
        ver="$(. /etc/os-release && echo "${VERSION_ID:-}")"
    fi
    if [[ "$id" != "ubuntu" || "$ver" != "24.04" ]]; then
        warn "Tested on Ubuntu 24.04, detected: ${id:-?} ${ver:-?}"
        confirm "Continue anyway?" || exit 0
    fi

    if (( WARN_TMUX )) && [[ -n "${SSH_CONNECTION:-}" && -z "${TMUX:-}" && "${TERM:-}" != screen* ]]; then
        warn "Running over SSH without tmux/screen: при обрыве SSH откатится, но остальные шаги прервутся посередине."
        confirm "Continue without tmux?" || exit 0
    fi

    check_disk_space
    check_apt_lock

    WORKDIR="$(mktemp -d /tmp/2tools.XXXXXX)"
    if (( DRY_RUN || CHECK_ONLY )); then
        APT_LOG="$WORKDIR/apt.log"     # не обнулять реальный apt-лог в dry-run/check
    else
        prepare_log "$APT_LOG" || APT_LOG="$WORKDIR/apt.log"
    fi
}

# ── Ввод ─────────────────────────────────────────────────────────────────────
ask_inputs() {
    local p2
    # username
    if [[ -n "$CLI_USER" ]]; then
        USERNAME="$CLI_USER"
        validate_username "$USERNAME" || exit 1
    else
        while true; do
            read -r -p "Username${DEFAULT_USERNAME:+ [$DEFAULT_USERNAME]}: " USERNAME || exit 1
            USERNAME="${USERNAME:-$DEFAULT_USERNAME}"
            validate_username "$USERNAME" && break
        done
    fi

    # password
    echo; echo "=== PASSWORD (для sudo; SSH — только по ключу) ==="
    while true; do
        IFS= read -r -s -p "Password: " USER_PASS || exit 1; echo
        IFS= read -r -s -p "Repeat:   " p2 || exit 1; echo
        (( ${#USER_PASS} >= MIN_PASS_LEN )) || { warn "Password too short (min $MIN_PASS_LEN)"; continue; }
        [[ "$USER_PASS" == "$p2" ]]         || { warn "Mismatch"; continue; }
        ok "Password accepted"; break
    done
    unset p2

    # port
    if [[ -n "$CLI_PORT" ]]; then
        SSH_PORT="$CLI_PORT"
        validate_port "$SSH_PORT" || exit 1
    else
        while true; do
            read -r -p "SSH port${DEFAULT_SSH_PORT:+ [$DEFAULT_SSH_PORT]}: " SSH_PORT || exit 1
            SSH_PORT="${SSH_PORT:-$DEFAULT_SSH_PORT}"
            validate_port "$SSH_PORT" && break
        done
    fi

    # key
    echo; echo "=== SSH PUBLIC KEY ==="
    if [[ -n "$CLI_KEY" ]]; then
        PUBLIC_KEY="$CLI_KEY"
    elif [[ -n "$CLI_KEY_FILE" ]]; then
        if [[ "$CLI_KEY_FILE" == "-" ]]; then
            PUBLIC_KEY="$(cat)"
        else
            [[ -f "$CLI_KEY_FILE" ]] || { err "Key file not found: $CLI_KEY_FILE"; exit 1; }
            PUBLIC_KEY="$(<"$CLI_KEY_FILE")"
        fi
    else
        echo "1) Paste manually"
        echo "2) ~/.ssh/id_ed25519.pub (of \$SUDO_USER or root)"
        echo "3) Path to .pub file"
        local opt real_home key_file
        while true; do
            read -r -p "Choice [1-3]: " opt || exit 1
            case "$opt" in
                1) read -r -p "Paste key: " PUBLIC_KEY || exit 1 ;;
                2)
                    real_home="$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)"
                    key_file="${real_home:-/root}/.ssh/id_ed25519.pub"
                    [[ -f "$key_file" ]] || { err "Key file not found: $key_file"; continue; }
                    PUBLIC_KEY="$(<"$key_file")"
                    ;;
                3)
                    read -r -p "Path: " key_file || exit 1
                    [[ -f "$key_file" ]] || { err "Not found: $key_file"; continue; }
                    PUBLIC_KEY="$(<"$key_file")"
                    ;;
                *) err "Invalid choice"; continue ;;
            esac
            PUBLIC_KEY="${PUBLIC_KEY//$'\r'/}"
            PUBLIC_KEY="${PUBLIC_KEY#"${PUBLIC_KEY%%[![:space:]]*}"}"
            PUBLIC_KEY="${PUBLIC_KEY%"${PUBLIC_KEY##*[![:space:]]}"}"
            validate_pubkey "$PUBLIC_KEY" && break
        done
    fi
    PUBLIC_KEY="${PUBLIC_KEY//$'\r'/}"
    PUBLIC_KEY="${PUBLIC_KEY#"${PUBLIC_KEY%%[![:space:]]*}"}"
    PUBLIC_KEY="${PUBLIC_KEY%"${PUBLIC_KEY##*[![:space:]]}"}"
    validate_pubkey "$PUBLIC_KEY" || exit 1
    KEY_FP="$(key_fingerprint "$PUBLIC_KEY")"

    echo
    echo "=============================="
    echo "User : $USERNAME"
    echo "Port : $SSH_PORT"
    echo "Key  : $KEY_FP"
    echo "=============================="
    warn "AllowUsers $USERNAME: остальные пользователи (ubuntu, root, ...) потеряют SSH-доступ."
    confirm "Continue?" || exit 0

    if (( CHECK_ONLY )); then
        ok "Check-only: inputs valid"
        exit 0
    fi
}

# ── apt / пакеты ─────────────────────────────────────────────────────────────
system_update() {
    export DEBIAN_FRONTEND=noninteractive
    export NEEDRESTART_SUSPEND=1
    export NEEDRESTART_MODE=a

    if command -v cloud-init >/dev/null 2>&1; then
        step "Waiting for cloud-init"
        # cloud-init >= 23.4: rc=2 = «recoverable errors» (не краш; часто deprecated-ключи
        # в vendor-data провайдера). Фатален только rc=1 (и 124 — таймаут).
        # shellcheck disable=SC2016  # $rc раскрывается во вложенном bash
        run_bg "cloud-init status --wait..." bash -c \
            'timeout 600 cloud-init status --wait; rc=$?; if [ "$rc" -eq 2 ]; then exit 0; fi; exit "$rc"'
        local ci_rc=0
        cloud-init status >/dev/null 2>&1 || ci_rc=$?
        if (( ci_rc == 2 )); then
            warn "cloud-init finished with recoverable errors — see: cloud-init status --long"
        fi
    fi

    step "System update"
    run_bg "apt update..."  apt-get -q -o DPkg::Lock::Timeout=600 update
    run_bg "apt upgrade..." apt-get "${APT_OPTS[@]}" full-upgrade
    ok "System updated"

    step "Install packages"
    run_bg "Installing packages..." apt-get "${APT_OPTS[@]}" install \
        openssh-server sudo ufw fail2ban curl unattended-upgrades
    run_bg "Cleanup..." apt-get "${APT_OPTS[@]}" autoremove --purge
    run_bg "Cleanup..." apt-get -q autoclean
    ok "Packages installed"
    log_audit "System updated and packages installed"
}

# ── Пользователь + ключ ──────────────────────────────────────────────────────
setup_user() {
    step "User"
    if (( DRY_RUN )); then
        ok "[dry-run] would create/update user $USERNAME"
    else
        if ! id "$USERNAME" &>/dev/null; then
            useradd --create-home --shell /bin/bash --user-group "$USERNAME"
            ok "User $USERNAME created"
        else
            ok "User $USERNAME exists — password/key will be updated"
        fi
        printf '%s:%s\n' "$USERNAME" "$USER_PASS" | chpasswd
        usermod -aG sudo "$USERNAME"
        install_sudoers "no-lecture" "Defaults lecture = never"
        ok "User ready (sudo group)"
        log_audit "User $USERNAME created/updated"
    fi
    unset USER_PASS

    step "SSH key"
    # dry-run: пользователя может ещё не быть — getent|cut при pipefail валил скрипт
    if (( DRY_RUN )); then
        ok "[dry-run] would install key to ~$USERNAME/.ssh/authorized_keys"
        return 0
    fi
    local home ak
    home="$(getent passwd "$USERNAME" | cut -d: -f6)"
    [[ -n "$home" && -d "$home" ]] || die "Home dir not found for $USERNAME"
    ak="$home/.ssh/authorized_keys"
    [[ ! -L "$home/.ssh" && ! -L "$ak" ]] || die "$home/.ssh or authorized_keys is a symlink — refusing"
    if [[ -e "$ak" ]]; then
        backup_file "$ak"
    fi
    # Всё внутри $HOME — от имени пользователя. Раньше touch/>>/chown шли от root:
    # подмена authorized_keys на symlink в окне гонки (после проверки -L) давала
    # пользователю владение любым файлом (chown следует ссылке) → root.
    as_user mkdir -p -m 700 -- "$home/.ssh"
    as_user chmod 700 -- "$home/.ssh"
    as_user touch -- "$ak"
    if as_user grep -qxF -- "$PUBLIC_KEY" "$ak"; then
        ok "Key already present"
    else
        printf '%s\n' "$PUBLIC_KEY" | as_user tee -a -- "$ak" >/dev/null
        ok "Key appended (existing keys kept)"
    fi
    as_user chmod 600 -- "$ak"
}

as_user() {
    runuser -u "$USERNAME" -- "$@"
}

# ── sysctl ───────────────────────────────────────────────────────────────────
setup_sysctl() {
    step "sysctl"
    write_file "$SYSCTL_FILE" 0644 <<'EOF'
# TCP SYN защита
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_max_orphans = 16384
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_rfc1337 = 1

# Reverse path filtering: 2 = loose (безопаснее для VPN/асимметрии)
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2

net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# ICMP redirect / source route
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1

# IPv6
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

fs.suid_dumpable = 0
kernel.randomize_va_space = 2
EOF
    if (( DRY_RUN )); then
        ok "[dry-run] would apply sysctl"
        return 0
    fi
    if sysctl -e -q -p "$SYSCTL_FILE" 2>/dev/null; then
        ok "sysctl applied"
    else
        warn "sysctl: some keys not applied (container?)"
        local k v cur
        while IFS='=' read -r k v; do
            k="${k%%#*}"; k="$(echo "$k" | xargs)"
            [[ -z "$k" ]] && continue
            v="${v%%#*}"; v="$(echo "$v" | xargs)"
            cur="$(sysctl -n "$k" 2>/dev/null || echo "")"
            if [[ -n "$cur" && "$cur" != "$v" ]]; then
                warn "  $k: want $v, got $cur"
            fi
        done <"$SYSCTL_FILE"
    fi
    log_audit "sysctl hardening applied"
}

# ── sshd ─────────────────────────────────────────────────────────────────────
# Проверка критичных параметров в выводе `sshd -T` ($1); $2 — контекст для сообщения.
verify_sshd_eff() {
    local eff="$1" ctx="$2" kv au
    for kv in \
        "passwordauthentication no" \
        "kbdinteractiveauthentication no" \
        "permitrootlogin no" \
        "pubkeyauthentication yes" \
        "authenticationmethods publickey" \
        "x11forwarding no" \
        "permittunnel no" \
        "maxauthtries 3" \
        "logingracetime 30"
    do
        grep -qx "$kv" <<<"$eff" || {
            grep -rniE "^\s*${kv%% *}\s" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ >&2 || true
            die "[$ctx] effective '${kv%% *}' is not '${kv#* }' — overridden elsewhere (see above)"
        }
    done
    # AllowUsers НЕ first-match-wins: значения из всех файлов складываются
    # (лишний "AllowUsers ubuntu" в 50-cloud-*.conf молча расширял доступ)
    au="$(awk '$1=="allowusers"{print $2}' <<<"$eff" | sort -u | paste -sd' ')"
    if [[ "$au" != "$USERNAME" ]]; then
        grep -rniE '^\s*AllowUsers\s' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ >&2 || true
        die "[$ctx] effective AllowUsers '$au' != '$USERNAME' — extra AllowUsers elsewhere (see above)"
    fi
}

setup_sshd_config() {
    step "SSH config"
    mkdir -p /etc/ssh/sshd_config.d /run/sshd

    if (( DRY_RUN )); then
        ok "[dry-run] would write $SSHD_DROPIN"
        return 0
    fi

    SSH_CHANGED=1

    if ! grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config 2>/dev/null; then
        warn "sshd_config has no Include for sshd_config.d/*.conf — drop-in may be ignored"
    fi

    # Снимок /etc/ssh ДО изменений (раньше снимался после записи — бэкапил новый конфиг).
    # Приватные host-ключи исключены: скрипт их не меняет, лишняя копия секретов не нужна.
    init_backup_dir
    tar -czf "$BACKUP_DIR/etc-ssh.tar.gz" --exclude='etc/ssh/ssh_host_*_key' -C / etc/ssh 2>/dev/null \
        && ok "Backup: $BACKUP_DIR/etc-ssh.tar.gz" || warn "tar backup failed"

    if [[ -e "$SSHD_DROPIN_OLD" ]]; then
        backup_file "$SSHD_DROPIN_OLD"
        rm -f -- "$SSHD_DROPIN_OLD"
    fi

    write_file "$SSHD_DROPIN" 0644 <<EOF
Port $SSH_PORT
PermitRootLogin no

PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey

AllowUsers $USERNAME

MaxAuthTries 3
MaxSessions 5
MaxStartups 5:50:10
LoginGraceTime 30

ClientAliveInterval 120
ClientAliveCountMax 3

HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com

X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding yes
PermitTunnel no

StrictModes yes
LogLevel VERBOSE
EOF

    sshd -t || die "sshd -t: config error"

    local eff ports matches cip eff_c
    eff="$(sshd -T)"
    ports="$(awk '$1=="port"{print $2}' <<<"$eff" | sort -u | paste -sd' ')"
    [[ "$ports" == "$SSH_PORT" ]] \
        || die "Effective port(s) '$ports' != $SSH_PORT — check Port in /etc/ssh/sshd_config"
    verify_sshd_eff "$eff" "global"

    # Match-блоки (в т.ч. из файлов после нашего 00-) переопределяют глобальные значения
    # для совпавших подключений, а `sshd -T` без -C их не применяет — проверка была слепой.
    matches="$(grep -HniE '^[[:space:]]*Match[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true)"
    if [[ -n "$matches" ]]; then
        warn "Match blocks found — they override global settings for matching connections:"
        printf '%s\n' "$matches" >&2
        cip="$(client_ip)"
        cip="${cip:-192.0.2.1}"
        eff_c="$(sshd -T -C "user=$USERNAME,host=2tools.invalid,addr=$cip,laddr=0.0.0.0,lport=$SSH_PORT")"
        verify_sshd_eff "$eff_c" "Match: user=$USERNAME addr=$cip"
        confirm "Match blocks present: verified only for addr $cip. Continue?" \
            || die "Aborted: review Match blocks above"
    fi
    ok "SSH config valid (effective: port $SSH_PORT, pubkey only, no root, AllowUsers $USERNAME)"
    log_audit "SSH config written: port $SSH_PORT"
}

# ── UFW ──────────────────────────────────────────────────────────────────────
setup_ufw() {
    step "Firewall"
    if (( DRY_RUN )); then
        ok "[dry-run] would configure UFW"
        return 0
    fi
    UFW_CHANGED=1
    ufw default deny incoming  >/dev/null
    ufw default allow outgoing >/dev/null
    ufw limit "$SSH_PORT/tcp" comment "SSH (rate limited)" >/dev/null
    if (( OPEN_80_443 )); then
        ufw allow 80/tcp  comment "HTTP"  >/dev/null
        ufw allow 443/tcp comment "HTTPS" >/dev/null
    fi
    ufw --force enable >/dev/null
    if (( OPEN_80_443 )); then
        ok "Firewall enabled (SSH $SSH_PORT limit, 80, 443)"
    else
        ok "Firewall enabled (SSH $SSH_PORT limit only)"
    fi
    log_audit "UFW enabled: SSH $SSH_PORT limit, HTTP/HTTPS=$OPEN_80_443"
}

restart_ssh() {
    step "SSH restart"
    if (( DRY_RUN )); then
        ok "[dry-run] would restart sshd"
        return 0
    fi
    systemctl disable --now ssh.socket >/dev/null 2>&1 || true
    systemctl daemon-reload
    systemctl enable ssh.service >/dev/null 2>&1
    systemctl restart ssh.service || die "ssh.service restart failed"

    sleep 1
    if ! systemctl is-active --quiet ssh.service; then
        journalctl -u ssh.service -n 20 --no-pager >&2 || true
        die "ssh.service is not active after restart"
    fi

    wait_listen "$SSH_PORT" || die "sshd not listening on port $SSH_PORT"
    ok "SSH listening on port $SSH_PORT (service active)"
    log_audit "SSH restarted: port $SSH_PORT, service active"
}

confirm_ssh() {
    local ip ans eff
    if (( DRY_RUN )); then
        # конфиг не применялся — проверка порта ниже гарантированно «падала» в dry-run
        ok "[dry-run] would ask to confirm SSH login on port $SSH_PORT"
        return 0
    fi
    ip="$(public_ip)"
    echo
    warn "НЕ закрывай эту сессию. В НОВОМ терминале:"
    echo "    ssh -p $SSH_PORT $USERNAME@$ip"
    echo "    sudo -v        # проверка пароля sudo"
    echo "    # MaxAuthTries 3: много ключей в ssh-agent → добавь -o IdentitiesOnly=yes -i ~/.ssh/<ключ>"

    # Страховка: даже при --yes убедимся, что sshd реально слушает нужный порт.
    # Через переменную, не `| grep -q`: при pipefail ранний выход grep → SIGPIPE у sshd
    # (вывод > 4 КиБ) → ложный «другой порт» → откат рабочего конфига (~80% на тесте).
    eff="$(sshd -T 2>/dev/null)" || true
    if ! grep -qx "port $SSH_PORT" <<<"$eff"; then
        grep -E '^port ' <<<"$eff" >&2 || true
        die "sshd -T reports different port than $SSH_PORT — refusing (lockout protection)"
    fi

    if (( ASSUME_YES )); then
        warn "--yes: skipping interactive SSH confirmation (you take responsibility)"
        SSH_CHANGED=0
        SERVER_IP="$ip"
        return 0
    fi
    read -r -t "$CONFIRM_TIMEOUT" -p "Вход работает? Введи 'yes' (${CONFIRM_TIMEOUT}s, иначе откат SSH): " ans || ans=""
    echo
    [[ "$ans" == "yes" ]] || die "SSH login not confirmed"
    SSH_CHANGED=0
    ok "SSH confirmed"
    log_audit "SSH access confirmed for port $SSH_PORT"

    if [[ "$SSH_PORT" != "22" ]]; then
        ufw --force delete allow 22/tcp  >/dev/null 2>&1 || true
        ufw --force delete limit 22/tcp  >/dev/null 2>&1 || true
        ufw --force delete allow OpenSSH >/dev/null 2>&1 || true
    fi
    SERVER_IP="$ip"
}

# ── fail2ban ─────────────────────────────────────────────────────────────────
setup_fail2ban() {
    step "Fail2ban"

    local ban_multi="nftables-multiport" ban_all="nftables-allports" f2b_port
    if ! command -v nft >/dev/null 2>&1; then
        warn "nft not found — fail2ban will use iptables-* actions"
        ban_multi="iptables-multiport"
        ban_all="iptables-allports"
    fi

    # --hardening-only не спрашивает порт: SSH_PORT пуст → "port =" → nft-правило
    # "tcp dport { }" не создаётся (syntax error), jail молча не банит. Берём из sshd -T.
    f2b_port="${SSH_PORT:-}"
    if [[ -z "$f2b_port" ]]; then
        f2b_port="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -u | paste -sd, || true)"
    fi
    f2b_port="${f2b_port:-ssh}"

    if (( ! DRY_RUN )); then
        init_backup_dir
        # снимок ДО изменений (раньше делался после write_file — бэкапил новый jail.local)
        tar -czf "$BACKUP_DIR/fail2ban.tar.gz" -C / etc/fail2ban 2>/dev/null || true
    fi

    write_file "$F2B_JAIL" 0644 <<EOF
[DEFAULT]
ignoreip  = 127.0.0.1/8 ::1
bantime   = 1h
findtime  = 10m
maxretry  = 3
backend   = systemd
banaction = $ban_multi

[sshd]
enabled      = true
port         = $f2b_port
filter       = sshd
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd

[recidive]
enabled   = true
filter    = recidive
logpath   = /var/log/fail2ban.log
backend   = auto
banaction = $ban_all
findtime  = 1d
bantime   = 4w
maxretry  = 3
EOF

    if (( DRY_RUN )); then
        ok "[dry-run] would configure fail2ban (sshd port: $f2b_port)"
        return 0
    fi

    if ! fail2ban-client -t >/dev/null 2>&1; then
        fail2ban-client -t >&2 || true
        restore_file "$F2B_JAIL"
        warn "Fail2ban config invalid — restored previous, skipping"
        return 0
    fi
    systemctl enable fail2ban >/dev/null 2>&1
    systemctl restart fail2ban

    local jail _ up
    for jail in sshd recidive; do
        up=0
        for _ in {1..10}; do
            fail2ban-client status "$jail" &>/dev/null && { up=1; break; }
            sleep 1
        done
        if (( up )); then ok "Fail2ban: $jail jail active"
        else warn "Fail2ban: $jail jail not active"; journalctl -u fail2ban --no-pager -n 10 || true
        fi
    done
    log_audit "Fail2ban configured: sshd + recidive"
}

# ── MOTD ─────────────────────────────────────────────────────────────────────
setup_motd() {
    step "MOTD"
    if (( ! WANT_MOTD )); then
        ok "MOTD disabled by --motd off"
        return 0
    fi
    if (( DRY_RUN )); then
        ok "[dry-run] would install MOTD"
        return 0
    fi
    # Отключаем все дефолтные MOTD-скрипты, НЕ трогая наш 01-minimal.
    # Именно a-x: `chmod -x` под umask 077 снимает x только у владельца
    # (-rw-r-xr-x), а run-parts от root запускает файл при любом x-бите.
    find /etc/update-motd.d -maxdepth 1 -type f ! -name '01-minimal' -exec chmod a-x {} + 2>/dev/null || true

    # 50-landscape-sysinfo — симлинк, его создаёт postinst landscape-common
    # (find -type f его не видит). Отключаем штатно через debconf: переживает апгрейды.
    if [[ "$(dpkg-query -W -f='${Status}' landscape-common 2>/dev/null || true)" == *"ok installed"* ]]; then
        echo 'landscape-common landscape-common/sysinfo select Do not display sysinfo on login' | debconf-set-selections
        (umask 022; dpkg-reconfigure -f noninteractive landscape-common) >>"$APT_LOG" 2>&1 \
            || warn "landscape-common reconfigure failed (see $APT_LOG)"
    fi

    if [[ -f /etc/default/motd-news ]]; then
        sed -i 's/^ENABLED=1/ENABLED=0/' /etc/default/motd-news
    fi

    write_file "$MOTD_SCRIPT" 0755 <<'MOTDEOF'
#!/bin/bash
# Выполняется pam_motd при каждом входе — только быстрые операции.
C=$'\033[0;36m'; G=$'\033[0;32m'; Y=$'\033[1;33m'; R=$'\033[0m'

HOST=$(hostname)
UPTIME=$(uptime -p | sed 's/^up //')
LOAD=$(awk '{print $1" "$2" "$3}' /proc/loadavg)
CPU=$(grep -m1 "model name" /proc/cpuinfo | cut -d: -f2 | xargs | sed 's/(R)//g' | cut -c1-25)
MEM=$(free -h | awk '/Mem:/ {print $3 " / " $2}')
DISK=$(df -h / | awk 'NR==2 {print $3 " / " $2 " (" $5 ")"}')
IP=$(hostname -I | awk '{print $1}')
USERS=$(who | wc -l)

IFACE=$(ip route 2>/dev/null | awk '/^default/ {print $5; exit}')
if [[ -n "$IFACE" && -r "/sys/class/net/$IFACE/statistics/rx_bytes" ]]; then
    RX_H=$(numfmt --to=iec "$(<"/sys/class/net/$IFACE/statistics/rx_bytes")")
    TX_H=$(numfmt --to=iec "$(<"/sys/class/net/$IFACE/statistics/tx_bytes")")
else
    RX_H="n/a"; TX_H="n/a"
fi

UPDATES=$(grep -m1 -oE '^[0-9]+ updates? can be applied' /var/lib/update-notifier/updates-available 2>/dev/null | awk '{print $1}')
UPDATES=${UPDATES:-n/a}

line() { printf "${G}  %-10s  %-32s${R}\n" "$1" "${2:0:32}"; }

echo
printf "${C}+--------------------------------------------+${R}\n"
printf "${C}|${R}  %-42s${C}|${R}\n" "server: $HOST"
printf "${C}+--------------------------------------------+${R}\n"
line "Uptime"  "$UPTIME"
line "Load"    "$LOAD"
line "CPU"     "$CPU"
line "Memory"  "$MEM"
line "Disk"    "$DISK"
line "IP"      "$IP"
line "Users"   "$USERS logged in"
line "Net RX"  "$RX_H"
line "Net TX"  "$TX_H"
line "Updates" "$UPDATES available"
printf "${C}+--------------------------------------------+${R}\n"
# Штатный 98-reboot-required отключён выше, а unattended-upgrades сам не перезагружает:
# без этой строки ядро с закрытыми CVE могло бы годами ждать ручного reboot.
if [[ -f /var/run/reboot-required ]]; then
    printf "${Y}  *** System restart required ***${R}\n"
fi
echo
MOTDEOF

    # Явно гарантируем +x (страховка от chmod -x / umask)
    chmod 0755 "$MOTD_SCRIPT" 2>/dev/null || true

    truncate -s 0 /etc/motd  2>/dev/null || true
    truncate -s 0 /etc/legal 2>/dev/null || true

    local pam=/etc/pam.d/sshd
    backup_file "$pam"
    if grep -q "pam_motd.so" "$pam" 2>/dev/null; then
        sed -i 's/^#[[:space:]]*\(.*pam_motd\.so.*\)/\1/' "$pam"
    else
        printf '%s\n' "session    optional   pam_motd.so  motd=/run/motd.dynamic" \
                      "session    optional   pam_motd.so noupdate" >>"$pam"
    fi
    ok "MOTD configured"
}

# ── unattended-upgrades ──────────────────────────────────────────────────────
setup_unattended() {
    step "Unattended upgrades"
    write_file "$UU_FILE" 0644 <<'EOF'
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
EOF
    if (( DRY_RUN )); then
        ok "[dry-run] would enable unattended-upgrades"
        return 0
    fi
    echo 'unattended-upgrades unattended-upgrades/enable_auto_updates boolean true' | debconf-set-selections
    # dpkg сам ставит umask 022 maintainer-скриптам, а dpkg-reconfigure передаёт наш 077
    # (проверено) → файлы, созданные postinst без явного chmod, стали бы 0600
    (umask 022; dpkg-reconfigure -f noninteractive unattended-upgrades) >>"$APT_LOG" 2>&1
    systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
    # Через переменную: apt-config dump ~11 КиБ, `| grep -q` + pipefail давал ложное «not 1»
    local aptcfg
    aptcfg="$(apt-config dump 2>/dev/null || true)"
    if grep -q 'APT::Periodic::Unattended-Upgrade "1"' <<<"$aptcfg"; then
        ok "Unattended upgrades enabled"
    else
        warn "APT::Periodic::Unattended-Upgrade is not 1 — check /etc/apt/apt.conf.d/20auto-upgrades"
    fi
    log_audit "Unattended-upgrades enabled (security only)"
}

# ── timeout ──────────────────────────────────────────────────────────────────
setup_timeout() {
    step "Session timeout"
    write_file "$TIMEOUT_FILE" 0644 <<'EOF'
# Автовыход при бездействии 15 минут (повторный source не падает на readonly)
if [ "${TMOUT:-}" != "900" ]; then
    TMOUT=900
    readonly TMOUT
    export TMOUT
fi
EOF
    ok "Session timeout: 15 min (затрагивает и панели tmux)"
}

# ── netfix: off-link IPv6-шлюз в netplan ─────────────────────────────────────
# Симптом: systemd-networkd-wait-online.service висит 120 с на каждой загрузке,
# `networkctl` показывает линк как "routable (configuring)", а
# `ip -6 route show default` пуст.
# Причина: шаблон провижининга хостера задаёт IPv6-шлюз вне префикса интерфейса
# (напр. адрес 2a06:a880:4:7896::1/64, шлюз 2a06:a880:4::1) без on-link: true.
# networkd не может разрешить next-hop, маршрут навсегда остаётся в состоянии
# "requesting" (без ошибки в логе), линк не доходит до "configured", и
# wait-online упирается в свой таймаут.
# Лечение: on-link: true у этого маршрута → GatewayOnLink=true у networkd.
# Применяется при следующей загрузке: горячее применение (netplan apply,
# networkctl reload/reconfigure) флаг до рантайма не доносит — нужен холодный
# парсинг или полный systemctl restart systemd-networkd (--netfix-apply).

# Печатает "iface gateway" для каждого IPv6 default route без GatewayOnLink,
# который при этом фактически не установлен в ядре.
netfix_scan() {
    local f iface
    command -v ip >/dev/null 2>&1 || return 0
    for f in /run/systemd/network/*.network /etc/systemd/network/*.network; do
        [[ -f "$f" ]] || continue
        iface="$(awk -F'=' '/^[[:space:]]*Name=/{gsub(/[[:space:]]/,"",$2); print $2; exit}' "$f")"
        [[ -n "$iface" ]] || continue
        [[ -e "/sys/class/net/$iface" ]] || continue
        # Маршрут уже в ядре — чинить нечего
        [[ -n "$(ip -6 route show default dev "$iface" 2>/dev/null)" ]] && continue
        awk -v ifc="$iface" '
            function flush() {
                if (sect == "[Route]" && dst == "::/0" && gw != "" && !onlink) print ifc, gw
                dst=""; gw=""; onlink=0
            }
            /^[[:space:]]*\[/              { flush(); sect=$1; next }
            /^[[:space:]]*Destination=/    { dst=substr($0, index($0, "=") + 1) }
            /^[[:space:]]*Gateway=/        { gw=substr($0, index($0, "=") + 1) }
            /^[[:space:]]*GatewayOnLink=/  { v=tolower(substr($0, index($0, "=") + 1))
                                             onlink=(v == "true" || v == "yes" || v == "1" || v == "on") }
            END { flush() }
        ' "$f"
    done
}

# Добавляет "on-link: true" к строке "via: <gw>" во всех /etc/netplan/*.yaml.
# Отступ берётся из самой строки via, порядок ключей не меняется.
# 0 — строка найдена хотя бы в одном файле, 1 — не найдена.
netfix_patch_yaml() {
    local gw="$1" f mode tmp found=1
    tmp="$(mktemp "$WORKDIR/netfix.XXXXXX")"
    for f in /etc/netplan/*.yaml /etc/netplan/*.yml; do
        [[ -f "$f" ]] || continue
        grep -qsE "^[[:space:]]*via:[[:space:]]*\"?${gw}\"?[[:space:]]*$" -- "$f" || continue
        found=0
        mode="$(stat -c '%a' -- "$f" 2>/dev/null || echo 600)"
        awk -v gw="$gw" '
            function is_via(l) { return l ~ ("^[[:space:]]*via:[[:space:]]*\"?" gw "\"?[[:space:]]*$") }
            { lines[NR] = $0 }
            END {
                for (i = 1; i <= NR; i++) {
                    print lines[i]
                    if (is_via(lines[i]) && lines[i+1] !~ /^[[:space:]]*on-link:/) {
                        match(lines[i], /^[[:space:]]*/)
                        print substr(lines[i], 1, RLENGTH) "on-link: true"
                    }
                }
            }' "$f" >"$tmp"
        if cmp -s "$tmp" "$f"; then
            ok "$(basename -- "$f"): on-link: true уже есть"
        else
            write_file "$f" "$mode" <"$tmp"
            ok "$(basename -- "$f"): добавлен on-link: true для $gw"
        fi
    done
    rm -f -- "$tmp"
    return $found
}

setup_netfix() {
    step "netplan: off-link IPv6 gateway"
    NETFIX_STATUS="not-needed"

    if ! command -v netplan >/dev/null 2>&1; then
        ok "netplan не установлен — проверять нечего"
        return 0
    fi

    local -a broken=()
    mapfile -t broken < <(netfix_scan | sort -u)
    if (( ${#broken[@]} == 0 )); then
        ok "IPv6 default route в порядке или не задан — фикс не нужен"
        return 0
    fi

    local entry iface gw patched=0
    for entry in "${broken[@]}"; do
        iface="${entry%% *}"
        gw="${entry##* }"
        warn "$iface: IPv6 default via $gw без on-link → wait-online ждёт 120 с на каждой загрузке"
        if (( DRY_RUN || CHECK_ONLY )); then
            ok "[check] добавил бы 'on-link: true' для $gw в /etc/netplan/*.yaml"
            NETFIX_STATUS="needed"
            continue
        fi
        if netfix_patch_yaml "$gw"; then
            patched=1
        else
            warn "$iface: строка 'via: $gw' не найдена в /etc/netplan — нужна ручная правка"
            NETFIX_STATUS="manual"
        fi
    done

    (( patched )) || return 0

    local gen_out gen_rc=0
    gen_out="$(netplan generate 2>&1)" || gen_rc=$?
    if (( gen_rc != 0 )); then
        err "netplan generate упал ($gen_rc) — откатываю файлы netplan"
        local f
        for f in /etc/netplan/*.yaml /etc/netplan/*.yml; do
            [[ -f "$f" ]] && restore_file "$f"
        done
        netplan generate >/dev/null 2>&1 || true
        [[ -n "$gen_out" ]] && printf '%s\n' "$gen_out" >&2
        NETFIX_STATUS="failed"
        return 0
    fi

    if grep -rqs '^GatewayOnLink=true' /run/systemd/network/; then
        NETFIX_STATUS="fixed-on-boot"
        ok "on-link добавлен; вступит в силу на следующей загрузке"
        log_audit "netfix: on-link added for off-link IPv6 gateway"
    else
        warn "netplan не отрендерил GatewayOnLink — проверь /etc/netplan вручную"
        NETFIX_STATUS="failed"
        return 0
    fi

    if (( NETFIX_APPLY )); then
        warn "Перезапуск systemd-networkd: адреса снимаются и ставятся заново (SSH по IPv4 переживает)"
        if systemctl restart systemd-networkd; then
            sleep 3
            if [[ -n "$(ip -6 route show default 2>/dev/null)" ]]; then
                NETFIX_STATUS="fixed"
                ok "IPv6 default route поднят: $(ip -6 route show default | head -1)"
            else
                warn "IPv6 default route всё ещё отсутствует — повторится на следующей загрузке"
            fi
        else
            warn "systemctl restart systemd-networkd не удался — фикс применится на следующей загрузке"
        fi
    fi
}

# ── summary ──────────────────────────────────────────────────────────────────
# Экранирование для JSON-строки (управляющие символы в ключе отсекает validate_pubkey)
json_esc() {
    local s="${1//\\/\\\\}"
    printf '%s' "${s//\"/\\\"}"
}

summary() {
    local reboot_required="no" title="SETUP COMPLETE"
    [[ -f /var/run/reboot-required ]] && reboot_required="yes"
    if (( DRY_RUN )); then
        title="DRY-RUN COMPLETE (nothing changed)"
    fi
    # $0 при bash <(curl ...) = /dev/fd/63 — его не будет при откате; печатаем рабочую команду
    local self="<path-to-s_toolz.sh>" restore_cmd
    if [[ -f "$0" ]]; then
        self="$(realpath -- "$0" 2>/dev/null || printf '%s' "$0")"
    fi
    restore_cmd="sudo bash $self --restore $BACKUP_DIR"

    # Блок идентичности и Connect/exposure — только для режимов со SSH-вводом
    local ident="" connect_line=""
    if [[ -n "$USERNAME" ]]; then
        ident="User    : $USERNAME
Port    : $SSH_PORT
IP      : ${SERVER_IP:-?}
Key     : $KEY_FP
"
        connect_line="Connect:  ssh -p $SSH_PORT $USERNAME@${SERVER_IP:-<ip>}
"
    fi

    local ssh_exposure=""
    if [[ -n "$USERNAME" ]] && command -v systemd-analyze >/dev/null 2>&1; then
        ssh_exposure="$(systemd-analyze security ssh.service 2>/dev/null | awk '/Overall exposure level/{print $NF}' || true)"
    fi

    if (( JSON_OUT )); then
        cat >&2 <<EOF

==============================
$title (v$SCRIPT_VERSION)
==============================
${ident}Backups : $BACKUP_DIR
APT log : $APT_LOG
Main log: $MAIN_LOG
Netfix  : $NETFIX_STATUS
==============================
${connect_line}Restore:  $restore_cmd
EOF
        [[ -n "$ssh_exposure" ]] && echo "sshd exposure: $ssh_exposure" >&2
        printf '{\n'
        printf '  "version": "%s",\n' "$SCRIPT_VERSION"
        printf '  "user": "%s",\n' "$USERNAME"
        printf '  "port": %s,\n' "${SSH_PORT:-null}"
        printf '  "ip": "%s",\n' "${SERVER_IP:-}"
        printf '  "key_fingerprint": "%s",\n' "$(json_esc "$KEY_FP")"
        printf '  "backup_dir": "%s",\n' "$BACKUP_DIR"
        printf '  "apt_log": "%s",\n' "$APT_LOG"
        printf '  "main_log": "%s",\n' "$MAIN_LOG"
        printf '  "netfix": "%s",\n' "$NETFIX_STATUS"
        printf '  "ssh_exposure": "%s",\n' "$ssh_exposure"
        printf '  "reboot_required": %s\n' "$([[ "$reboot_required" == yes ]] && echo true || echo false)"
        printf '}\n'
    else
        echo
        echo "=============================="
        echo "$title (v$SCRIPT_VERSION)"
        echo "=============================="
        printf '%s' "$ident"
        echo "Backups : $BACKUP_DIR"
        echo "APT log : $APT_LOG"
        echo "Main log: $MAIN_LOG"
        echo "Netfix  : $NETFIX_STATUS"
        echo
        [[ -n "$connect_line" ]] && printf '%s' "$connect_line"
        echo "Restore:  $restore_cmd"
        echo "=============================="
        [[ -n "$ssh_exposure" ]] && echo "sshd exposure: $ssh_exposure"
    fi

    # Аудит — до возможного reboot (иначе запись теряется)
    log_audit "Bootstrap completed: user=$USERNAME port=$SSH_PORT reboot_required=$reboot_required"
    if [[ "$reboot_required" == "yes" ]]; then
        warn "Reboot required (kernel/libs updated, needrestart был подавлен)"
        # dry-run (особенно с --yes) раньше мог перезагрузить сервер
        if (( REBOOT_PROMPT && ! DRY_RUN )) && confirm "Reboot now?"; then
            trap - INT TERM HUP   # SIGTERM от shutdown — не «Bootstrap FAILED» в syslog
            sync; systemctl reboot
        fi
    fi
}

# ── main ─────────────────────────────────────────────────────────────────────
main() {
    parse_args "$@"

    if [[ -n "$RESTORE_DIR" ]]; then
        do_restore "$RESTORE_DIR"
    fi

    log_init

    echo "=============================="
    echo " Ubuntu 24.04 Secure Bootstrap v$SCRIPT_VERSION"
    if (( DRY_RUN )); then echo " (DRY-RUN)"; fi
    if (( CHECK_ONLY )); then echo " (CHECK-ONLY)"; fi
    [[ "$RUN_MODE" != "full" ]] && echo " (mode: $RUN_MODE)"
    echo "=============================="

    preflight
    cleanup_legacy

    # Check-only для режимов без user/port/key — до case, чтобы не требовать ввода
    if (( CHECK_ONLY )); then
        case "$RUN_MODE" in
            netfix-only)
                setup_netfix
                exit 0
                ;;
            hardening-only|unattended-only)
                ok "Check-only: $RUN_MODE (no inputs required)"
                exit 0
                ;;
        esac
    fi

    # Частичные режимы
    case "$RUN_MODE" in
        netfix-only)
            setup_netfix
            summary
            return 0
            ;;
        unattended-only)
            setup_unattended
            summary
            return 0
            ;;
        hardening-only)
            setup_sysctl
            setup_fail2ban
            (( WANT_MOTD )) && setup_motd
            setup_unattended
            setup_timeout
            summary
            return 0
            ;;
        ssh-only)
            ask_inputs
            setup_user
            setup_sshd_config
            setup_ufw
            restart_ssh
            confirm_ssh
            summary
            return 0
            ;;
        full) ;;
        *) die "Unknown RUN_MODE: $RUN_MODE" ;;
    esac

    # Полный прогон
    if (( NETFIX )); then
        setup_netfix
    fi
    ask_inputs
    system_update
    setup_user
    setup_sysctl
    setup_sshd_config
    setup_ufw
    restart_ssh
    confirm_ssh
    setup_fail2ban
    setup_motd
    setup_unattended
    setup_timeout
    summary
}

# curl | bash и bash -c "$(curl ...)": файла нет → stdin занят скриптом (нужен TTY для
# ввода пароля/подтверждений), откатывать потом нечем. Явная ошибка вместо
# "BASH_SOURCE[0]: unbound variable".
if [[ -z "${BASH_SOURCE[0]:-}" ]]; then
    printf '%s\n' "Run from a file, not via pipe:" \
        "  curl -fsSLo s_toolz.sh <raw-URL> && sudo bash s_toolz.sh" >&2
    exit 2
elif [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi