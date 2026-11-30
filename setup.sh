#!/bin/bash
# ============================================================
#  Скрипт базовой настройки и hardening Linux-сервера (v2)
#  Поддержка: Ubuntu 20.04/22.04/24.04, Debian 11/12
#  Запуск: строго от имени root, в интерактивном терминале
#
#  Использование:
#    ./setup.sh           # полный прогон
#    ./setup.sh --check   # только предварительный анализ, без изменений
#    ./setup.sh -c        # короткий синоним --check
#
#  Изменения по итогам аудита безопасности:
#    1.  sudo по умолчанию С ПАРОЛЕМ; NOPASSWD — только явный выбор
#    2.  SSH-ключ генерируется с passphrase (интерактивно, мимо лога);
#        приватный ключ НЕ копируется в plaintext-файл, предлагается
#        scp + shred
#    3.  Отключение пароля и перезагрузка — только после подтверждения
#        успешного входа в НОВОЙ сессии
#    4.  Watchdog: автооткат SSH-конфига через 10 минут, если вход
#        не подтверждён (защита от потери доступа)
#    5.  ufw limit вместо allow для SSH (rate-limit против brute-force)
#    6.  Точные regex для портов (22 больше не матчится внутри 2222)
#    7.  Таймаут ожидания dpkg; ошибки apt не игнорируются молча
#    8.  Детект контейнеров; мягкие swap/sysctl
#    9.  ChallengeResponseAuthentication вместо KbdInteractive
#        (совместимость с OpenSSH 8.2/8.4: Ubuntu 20.04, Debian 11)
#    10. AllowUsers не отрезает существующих пользователей с ключами
#        и root при PermitRootLogin=prohibit-password
#    11. sudo и python3-systemd в зависимостях; ignoreip += IP админа
#    12. Проверка занятости нового порта прямо перед рестартом (TOCTOU)
# ============================================================

set -Euo pipefail

# ---------- Разбор аргументов ----------
CHECK_MODE=0
case "${1:-}" in
    --check|-c) CHECK_MODE=1 ;;
esac

# ---------- Цвета для вывода ----------
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'
BLUE='\033[0;34m';  CYAN='\033[0;36m';   NC='\033[0m'

# ---------- Логирование ----------
LOG_FILE="/var/log/server-hardening.log"

exec 3>&1 4>&2
exec > >(tee -a "$LOG_FILE") 2>&1

SPINNER_ENABLED=0
if [ -t 3 ]; then
    SPINNER_ENABLED=1
fi

SCRIPT_START=$(date +%s)

log()  { echo -e "${GREEN}[+]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
err()  { echo -e "${RED}[x]${NC} $*"; }
info() { echo -e "${BLUE}[i]${NC} $*"; }

# Глобальный обработчик ошибок (-E: trap наследуется функциями).
trap 'err "Непредвиденная ошибка в строке $LINENO. Лог: $LOG_FILE. Соединение НЕ перезапущено. Проверьте: sshd -t"' ERR

# ---------- Управление шагами ----------
STEP=0; TOTAL_STEPS=10; START_TIME=0

step_start() {
    STEP=$((STEP + 1))
    local width=20
    local filled=$(( STEP * width / TOTAL_STEPS ))
    local percent=$(( STEP * 100 / TOTAL_STEPS ))
    local bar="" i
    for ((i=0; i<width; i++)); do
        if [ "$i" -lt "$filled" ]; then bar+="█"; else bar+="░"; fi
    done
    echo -e "\n${BLUE}============================================================${NC}"
    echo -e "${BLUE}  [$STEP/$TOTAL_STEPS] ${GREEN}${bar}${NC} ${YELLOW}${percent}%${NC} $1${NC}"
    echo -e "${BLUE}============================================================${NC}"
    START_TIME=$(date +%s)
}

_heartbeat() {
    local desc="$1"
    local start="$2"
    local tick=0
    local now elapsed
    local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    local n=${#frames[@]}
    while :; do
        if [ "$SPINNER_ENABLED" -eq 1 ]; then
            now=$(date +%s)
            elapsed=$((now - start))
            printf '\r\033[K  %b%s%b %s — %s сек.' \
                "${CYAN}" "${frames[$((tick % n))]}" "${NC}" \
                "$desc" "$elapsed" >&3 2>/dev/null || return 0
            tick=$((tick + 1))
            sleep 0.15
        else
            sleep 10
            tick=$((tick + 1))
            now=$(date +%s)
            elapsed=$((now - start))
            if [ $((tick % 6)) -eq 0 ]; then
                printf '  … %s — всё ещё выполняется (%s сек.)\n' \
                    "$desc" "$elapsed" || true
            fi
        fi
    done
}

run_timed() {
    local desc="$1"; shift
    local start end rc hb_pid
    echo -e "  ${CYAN}↳${NC} $desc"
    start=$(date +%s)

    _heartbeat "$desc" "$start" &
    hb_pid=$!

    rc=0
    "$@" >> "$LOG_FILE" 2>&1 || rc=$?

    kill "$hb_pid" 2>/dev/null || true
    wait "$hb_pid" 2>/dev/null || true

    if [ "$SPINNER_ENABLED" -eq 1 ]; then
        printf '\r\033[K' >&3 2>/dev/null || true
    fi

    end=$(date +%s)
    if [ "$rc" -eq 0 ]; then
        echo -e "  ${GREEN}✓${NC} $desc — $((end - start)) сек."
    else
        echo -e "  ${RED}✗${NC} $desc — $((end - start)) сек. (exit $rc)"
    fi
    return "$rc"
}

step_done() {
    local END_TIME; END_TIME=$(date +%s)
    echo -e "${GREEN}  [OK] Шаг завершён за $((END_TIME - START_TIME)) сек.${NC}"
}

# ---------- Вспомогательные функции ----------
confirm() {
    local prompt="$1" answer
    read -r -p "$(echo -e "${YELLOW}${prompt} [y/N]: ${NC}")" answer < /dev/tty || true
    [[ "$answer" =~ ^[Yy]$ ]]
}

pad_right() {
    local s="$1" width="$2"
    local padding=$(( width - ${#s} ))
    [ "$padding" -lt 0 ] && padding=0
    printf '%s%*s' "$s" "$padding" ""
}

backup_file() {
    local file="$1"
    if [ -f "$file" ] && [ ! -f "${file}.bak.initial" ]; then
        cp -a "$file" "${file}.bak.initial"
        info "Создана резервная копия: ${file}.bak.initial"
    fi
}

validate_username() {
    local name="$1"
    [[ -n "$name" ]] || return 1
    [[ "$name" =~ ^[a-z_][a-z0-9_-]*$ ]] || return 1
    [ "${#name}" -le 32 ] || return 1
    case "$name" in
        root|daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|www-data|backup|list|irc|gnats|nobody|sshd|ubuntu|debian)
            return 1 ;;
    esac
    return 0
}

sshd_current() {
    local key="$1"
    local val=""
    val="$(sshd -T 2>/dev/null | awk -v k="$key" 'tolower($1)==k {print $2; exit}' || true)"
    printf '%s' "$val"
    return 0
}

# Возвращает порт, который sshd реально слушает прямо сейчас.
sshd_listening_port() {
    local p=""
    p="$(ss -tlnp 2>/dev/null \
        | awk '/sshd/ {print $4}' \
        | head -n1 \
        | rev | cut -d: -f1 | rev)" || true
    printf '%s' "${p:-}"
}

# Проверяет, слушается ли TCP-порт (без pipe в grep -q: SIGPIPE+pipefail).
port_is_listening() {
    local port="$1"
    local out
    out="$(ss -tln 2>/dev/null || true)"
    grep -q ":${port} " <<< "$out"
}

# FIX: точное совпадение порта — "22/tcp" не должен матчиться в "2222/tcp".
ufw_has_rule() {
    local port="$1"
    local rules
    rules="$(ufw show added 2>/dev/null)" || rules=""
    grep -Eq "(^|[^0-9])${port}/tcp([[:space:]]|$)" <<< "$rules"
}

detect_ssh_unit() {
    local candidate
    for candidate in ssh sshd; do
        if systemctl cat "${candidate}.service" >/dev/null 2>&1; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    return 1
}

service_restart_or_reload_ssh() {
    local unit
    unit="$(detect_ssh_unit)" || {
        err "Не найден сервис ssh/sshd (systemctl cat ssh.service/sshd.service — 0 совпадений)"
        err "Диагностика:"
        err "  systemctl list-unit-files --no-pager | grep -E 'ssh|sshd'"
        err "  systemctl status ssh.socket ssh.service 2>/dev/null"
        return 1
    }

    if systemctl is-active --quiet ssh.socket 2>/dev/null; then
        log "Обнаружен активный ssh.socket — отключаем (иначе Port игнорируется)."
        systemctl disable --now ssh.socket 2>/dev/null \
            || warn "disable --now ssh.socket вернул ошибку (продолжаем)"
        sleep 1
    fi

    sshd -t || { err "sshd -t не проходит. Перезапуск отменён."; return 1; }

    if systemctl restart "$unit" 2>/dev/null; then
        log "SSH перезапущен (restart, $unit)"
        local i
        for i in $(seq 1 10); do
            if pgrep -x sshd >/dev/null 2>&1; then
                sleep 1
                return 0
            fi
            sleep 0.5
        done
        return 0
    fi

    err "Не удалось перезапустить SSH!"; return 1
}

get_public_ip() {
    curl -4 -fsS --max-time 5 https://ifconfig.me 2>/dev/null \
      || curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null \
      || echo "unknown"
}

# ---------- FIX: sudo с паролем по умолчанию ----------
# Интерактивная установка пароля (ввод идёт мимо лога, прямо в tty).
set_user_password() {
    local u="$1" i
    for i in 1 2 3; do
        if passwd "$u" < /dev/tty >&3 2>&3; then
            return 0
        fi
        warn "passwd вернул ошибку (попытка $i/3)."
    done
    return 1
}

# NOPASSWD создаётся ТОЛЬКО после явного подтверждения, с проверкой visudo.
install_nopasswd() {
    local u="$1" f="/etc/sudoers.d/90-${u}" tmp
    tmp="$(mktemp)"
    printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$u" > "$tmp"
    if visudo -cf "$tmp" >/dev/null 2>&1; then
        install -m 440 -o root -g root "$tmp" "$f"
        rm -f "$tmp"
        log "Создан $f (NOPASSWD — ваш осознанный выбор)."
        warn "Рекомендуется позже перейти на sudo с паролем: passwd $u && rm $f"
        return 0
    else
        rm -f "$tmp"
        err "visudo отклонил правило — файл НЕ создан."
        return 1
    fi
}

# ---------- FIX: снимок конфигурации + ручной откат ----------
SNAP_DIR=""
create_snapshot() {
    SNAP_DIR="/root/hardening-backup-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$SNAP_DIR"
    cp -a "$SSHD_CONFIG" "$SNAP_DIR/sshd_config"
    cp -a "$SSHD_DIR" "$SNAP_DIR/sshd_config.d"
    [ -f /etc/fail2ban/jail.local ] && cp -a /etc/fail2ban/jail.local "$SNAP_DIR/"
    ufw status numbered > "$SNAP_DIR/ufw-status.txt" 2>/dev/null || true
    cat > "$SNAP_DIR/rollback.sh" <<RB
#!/bin/bash
# Ручной откат SSH-конфигурации к состоянию до hardening
set -u
cp -a "$SNAP_DIR/sshd_config" /etc/ssh/sshd_config
cp -a "$SNAP_DIR/sshd_config.d/." /etc/ssh/sshd_config.d/ 2>/dev/null || true
rm -f /etc/ssh/sshd_config.d/00-hardening.conf
if sshd -t; then
    systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null
    echo "SSH-конфиг откачен, сервис перезапущен."
else
    echo "ВНИМАНИЕ: sshd -t не проходит после отката!" >&2
fi
RB
    chmod 700 "$SNAP_DIR/rollback.sh"
    log "Снимок конфигурации: $SNAP_DIR"
    log "Ручной откат в любой момент: bash $SNAP_DIR/rollback.sh"
}

restore_ssh_snapshot() {
    [ -n "$SNAP_DIR" ] || return 1
    cp -a "$SNAP_DIR/sshd_config" /etc/ssh/sshd_config
    cp -a "$SNAP_DIR/sshd_config.d/." /etc/ssh/sshd_config.d/ 2>/dev/null || true
    rm -f "$HARDENING_CONF"
}

# ---------- FIX: watchdog автоотката SSH ----------
WATCHDOG_DIR="/root/.ssh-hardening-watchdog"
WATCHDOG_CANCEL="$WATCHDOG_DIR/cancel"
WATCHDOG_TIMEOUT=600   # 10 минут на проверку входа

arm_ssh_watchdog() {
    mkdir -p "$WATCHDOG_DIR"
    rm -f "$WATCHDOG_CANCEL"
    # Убиваем watchdog предыдущего запуска, если он ещё спит.
    if [ -f "$WATCHDOG_DIR/pid" ]; then
        local oldpid
        oldpid="$(cat "$WATCHDOG_DIR/pid" 2>/dev/null || true)"
        [ -n "$oldpid" ] && kill "$oldpid" 2>/dev/null || true
    fi
    cat > "$WATCHDOG_DIR/watchdog.sh" <<WD
#!/bin/bash
sleep $WATCHDOG_TIMEOUT
[ -f "$WATCHDOG_CANCEL" ] && exit 0
cp -a "$SNAP_DIR/sshd_config" /etc/ssh/sshd_config
cp -a "$SNAP_DIR/sshd_config.d/." /etc/ssh/sshd_config.d/ 2>/dev/null || true
rm -f /etc/ssh/sshd_config.d/00-hardening.conf
ufw allow ${CUR_SSH_PORT}/tcp comment 'SSH rollback' 2>/dev/null || true
if sshd -t; then
    systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null
    logger -t hardening-watchdog "SSH config auto-rollback executed (login not confirmed)"
else
    logger -t hardening-watchdog "AUTO-ROLLBACK FAILED: sshd -t invalid"
fi
WD
    chmod 700 "$WATCHDOG_DIR/watchdog.sh"
    # fd 3/4 закрываем, чтобы watchdog не держал терминал после выхода скрипта.
    nohup bash "$WATCHDOG_DIR/watchdog.sh" >/dev/null 2>&1 3>&- 4>&- < /dev/null &
    echo $! > "$WATCHDOG_DIR/pid"
    disown 2>/dev/null || true
    log "Watchdog: автооткат SSH через $((WATCHDOG_TIMEOUT / 60)) мин, если вход не подтверждён."
    info "Отменить автооткат вручную: touch $WATCHDOG_CANCEL"
}

cancel_watchdog() {
    local reason="${1:-доступ подтверждён}"
    mkdir -p "$WATCHDOG_DIR" 2>/dev/null || true
    touch "$WATCHDOG_CANCEL" 2>/dev/null || true
    if [ -f "$WATCHDOG_DIR/pid" ]; then
        kill "$(cat "$WATCHDOG_DIR/pid" 2>/dev/null)" 2>/dev/null || true
        rm -f "$WATCHDOG_DIR/pid"
    fi
    log "Watchdog автоотката отключён (${reason})."
}

warn_watchdog_hint() {
    [ -n "${SNAP_DIR:-}" ] || return 0
    warn "Watchdog откатит SSH-конфиг примерно через $((WATCHDOG_TIMEOUT / 60)) мин."
    warn "  Оставить текущий конфиг: touch $WATCHDOG_CANCEL"
    warn "  Откатить немедленно:     bash $SNAP_DIR/rollback.sh"
}

die() {
    err "$*"
    warn_watchdog_hint
    exec 1>&3 2>&1
    wait 2>/dev/null || true
    exit 1
}

# ---------- FIX: обязательная проверка входа по ключу ----------
ssh_login_gate() {
    local user="$1" port="$2"
    echo ""
    echo -e "${YELLOW}ОБЯЗАТЕЛЬНАЯ ПРОВЕРКА ДОСТУПА:${NC}"
    echo -e "  Откройте НОВОЕ окно терминала (это НЕ закрывайте!) и выполните:"
    echo -e "  ${GREEN}ssh -p ${port} ${user}@${PUBLIC_IP}${NC}"
    echo -e "  Убедитесь, что вход по ключу выполняется успешно."
    echo ""
    confirm "Вход по ключу в НОВОМ окне прошёл успешно?"
}

# ============================================================
#  0. Проверки окружения
# ============================================================
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    err "Запустите скрипт от имени root"; exit 1
fi
[ -f /etc/os-release ] || { err "/etc/os-release отсутствует"; exit 1; }

# FIX: скрипт интерактивный — без tty полноценный прогон невозможен.
if [ "$CHECK_MODE" -eq 0 ]; then
    if ! (: < /dev/tty) 2>/dev/null; then
        err "Нужен интерактивный терминал (/dev/tty недоступен)."
        err "Запустите скрипт в обычном SSH-сеансе, не через cron/pipe."
        exit 1
    fi
fi

# shellcheck disable=SC1091
. /etc/os-release
OS_ID="${ID:-unknown}"; OS_VER="${VERSION_ID:-unknown}"
case "$OS_ID" in
    ubuntu|debian) : ;;
    *) warn "ОС '$OS_ID' не тестировалась"; confirm "Продолжить?" || exit 1 ;;
esac
log "ОС: ${PRETTY_NAME:-$OS_ID $OS_VER}"
export DEBIAN_FRONTEND=noninteractive

# FIX: детект виртуализации/контейнеров.
VIRT="$(systemd-detect-virt 2>/dev/null || echo unknown)"
IS_CONTAINER=0
if systemd-detect-virt --container --quiet 2>/dev/null; then
    IS_CONTAINER=1
    warn "Обнаружен контейнер (${VIRT}): swap, часть sysctl и reboot могут не работать."
    if [ "$CHECK_MODE" -eq 0 ]; then
        confirm "Продолжить в контейнере?" || exit 1
    fi
fi

# FIX: ожидание dpkg с таймаутом (не бесконечный цикл).
log "Проверка блокировки dpkg..."
if command -v fuser >/dev/null 2>&1; then
    DPKG_WAITED=0
    DPKG_TIMEOUT=300
    while fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; do
        if [ "$DPKG_WAITED" -ge "$DPKG_TIMEOUT" ]; then
            err "dpkg занят более ${DPKG_TIMEOUT} сек (cloud-init/unattended-upgrades?)."
            confirm "Продолжить принудительно? (риск конфликта пакетов)" || exit 1
            break
        fi
        warn "dpkg занят фоновыми процессами, ждём 10 сек... (${DPKG_WAITED}/${DPKG_TIMEOUT})"
        sleep 10
        DPKG_WAITED=$((DPKG_WAITED + 10))
    done
else
    info "fuser недоступен — пропускаем ожидание блокировки dpkg."
fi

# ============================================================
#  1. Предварительный анализ системы
# ============================================================
step_start "Предварительный анализ системы"

CUR_SSH_PORT="$(sshd_current port || true)";  CUR_SSH_PORT="${CUR_SSH_PORT:-22}"
CUR_PERMIT_ROOT_LOGIN="$(sshd_current permitrootlogin || true)"
CUR_PASSWORD_AUTH="$(sshd_current passwordauthentication || true)"
CUR_PUBKEY_AUTH="$(sshd_current pubkeyauthentication || true)"

CUR_ALLOW_USERS="$(sshd -T 2>/dev/null \
    | awk '$1=="allowusers" {$1=""; sub(/^ +/,""); print; exit}' || true)"

CUR_KEYS_ROOT="нет"
[ -s /root/.ssh/authorized_keys ] && CUR_KEYS_ROOT="есть"

declare -a CUR_KEYED_USERS=()
shopt -s nullglob
for d in /home/*/.ssh/authorized_keys; do
    [ -s "$d" ] || continue
    ku="$(basename "$(dirname "$(dirname "$d")")" || true)"
    [ -n "$ku" ] && CUR_KEYED_USERS+=("$ku")
done
shopt -u nullglob

CUR_SSH_SOCKET="нет"
SSH_USES_SOCKET=0
if systemctl is-enabled --quiet ssh.socket 2>/dev/null \
   || systemctl is-active  --quiet ssh.socket 2>/dev/null; then
    CUR_SSH_SOCKET="да (Ubuntu 22.10+/Debian 12+)"
    SSH_USES_SOCKET=1
fi

CUR_UFW_STATUS="$(ufw status 2>/dev/null | awk 'NR==1 {print $2}' || true)"
CUR_UFW_STATUS="${CUR_UFW_STATUS:-не установлен}"

CUR_F2B_STATUS="$(systemctl is-active fail2ban 2>/dev/null || true)"
CUR_F2B_STATUS="${CUR_F2B_STATUS:-inactive}"

CUR_SWAP="нет"
[ -n "$(swapon --show 2>/dev/null || true)" ] && CUR_SWAP="есть"
CUR_TZ="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
CUR_TZ="${CUR_TZ:-unknown}"

PUBLIC_IP="$(get_public_ip)"

LABEL_WIDTH=26

echo ""
echo -e "${BLUE}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║             ТЕКУЩАЯ КОНФИГУРАЦИЯ СИСТЕМЫ                 ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${YELLOW}SSH:${NC}"
echo -e "    $(pad_right 'Порт:'                     $LABEL_WIDTH)${CUR_SSH_PORT}"
echo -e "    $(pad_right 'PermitRootLogin:'          $LABEL_WIDTH)${CUR_PERMIT_ROOT_LOGIN:-<не задан>}"
echo -e "    $(pad_right 'PasswordAuthentication:'   $LABEL_WIDTH)${CUR_PASSWORD_AUTH:-<не задан>}"
echo -e "    $(pad_right 'PubkeyAuthentication:'     $LABEL_WIDTH)${CUR_PUBKEY_AUTH:-<не задан>}"
echo -e "    $(pad_right 'ssh.socket:'               $LABEL_WIDTH)${CUR_SSH_SOCKET}"
echo ""
echo -e "  ${YELLOW}SSH-ключи:${NC}"
echo -e "    $(pad_right 'root:'                     $LABEL_WIDTH)${CUR_KEYS_ROOT}"
if [ ${#CUR_KEYED_USERS[@]} -gt 0 ]; then
    for u in "${CUR_KEYED_USERS[@]}"; do
        echo -e "    $(pad_right "${u}:" $LABEL_WIDTH)есть"
    done
else
    echo -e "    $(pad_right 'в /home/*/.ssh:' $LABEL_WIDTH)нет"
fi
echo ""
echo -e "  ${YELLOW}Firewall и защита:${NC}"
echo -e "    $(pad_right 'UFW:'                      $LABEL_WIDTH)${CUR_UFW_STATUS}"
echo -e "    $(pad_right 'Fail2ban:'                 $LABEL_WIDTH)${CUR_F2B_STATUS}"
echo ""
echo -e "  ${YELLOW}Прочее:${NC}"
echo -e "    $(pad_right 'Swap:'                     $LABEL_WIDTH)${CUR_SWAP}"
echo -e "    $(pad_right 'Временная зона:'           $LABEL_WIDTH)${CUR_TZ}"
echo -e "    $(pad_right 'Виртуализация:'            $LABEL_WIDTH)${VIRT}"
echo -e "    $(pad_right 'Внешний IPv4:'             $LABEL_WIDTH)${PUBLIC_IP}"
echo ""

step_done

# ============================================================
#  Ранний выход в режиме --check
# ============================================================
if [ "$CHECK_MODE" -eq 1 ]; then
    echo ""
    info "Режим --check: анализ завершён, изменения не вносились."
    echo -e "  ${YELLOW}Для полного прогона запустите:${NC} sudo $0"
    echo ""
    exec 1>&3 2>&1
    wait 2>/dev/null || true
    exit 0
fi

# ============================================================
#  2. Обновление системы (FIX: ошибки не игнорируются молча)
# ============================================================
step_start "Обновление пакетов"
run_timed "apt-get update" apt-get update || {
    warn "apt-get update завершился с ошибкой (сеть/репозитории?)."
    confirm "Продолжить без обновления списков пакетов?" || exit 1
}
run_timed "apt-get upgrade" apt-get -y \
    -o Dpkg::Options::="--force-confdef" \
    -o Dpkg::Options::="--force-confold" upgrade || {
    err "Обновление пакетов не удалось — система может остаться уязвимой!"
    confirm "Продолжить БЕЗ обновлений безопасности?" || exit 1
}
run_timed "autoremove" apt-get -y autoremove || warn "autoremove завершился с ошибкой (некритично)."
run_timed "autoclean"  apt-get -y autoclean  || warn "autoclean завершился с ошибкой (некритично)."
step_done

# ============================================================
#  3. Установка утилит (FIX: +sudo, +python3-systemd для fail2ban)
# ============================================================
step_start "Установка утилит"
if ! run_timed "apt-get install" apt-get install -y \
    curl wget git unzip nano htop net-tools jq \
    sudo ufw fail2ban python3-systemd \
    unattended-upgrades apt-listchanges needrestart \
    chrony auditd rkhunter; then
    err "Установка пакетов провалилась. Дальнейшие шаги могут быть неполными."
    confirm "Продолжить?" || exit 1
fi

command -v ufw            >/dev/null || { err "ufw не установлен, дальше нельзя"; exit 1; }
command -v fail2ban-server >/dev/null || { err "fail2ban-server не установлен, дальше нельзя"; exit 1; }
command -v visudo         >/dev/null || { err "sudo/visudo не установлен, дальше нельзя"; exit 1; }
step_done

# ============================================================
#  4. Swap и время (FIX: мягкая обработка ошибок/контейнеров)
# ============================================================
step_start "Swap и время"
if [ "$IS_CONTAINER" -eq 1 ]; then
    info "Контейнер — создание swap пропущено (swapon обычно запрещён)."
elif [ -z "$(swapon --show 2>/dev/null || true)" ]; then
    warn "Swap не найден. Создаём файл подкачки 2GB..."
    if fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none; then
        chmod 600 /swapfile
        if mkswap /swapfile >/dev/null 2>&1 && swapon /swapfile 2>/dev/null; then
            grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
            log "Swap 2GB создан."
        else
            warn "mkswap/swapon не удались (ограничения ядра/ФС). Удаляю /swapfile."
            rm -f /swapfile
        fi
    else
        warn "Не удалось создать файл подкачки (место/ФС?). Пропускаем."
    fi
else
    info "Swap уже настроен."
fi

if command -v timedatectl >/dev/null 2>&1; then
    CUR_TZ_NOW="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
    CUR_TZ_NOW="${CUR_TZ_NOW:-UTC}"
    info "Текущий часовой пояс: ${CUR_TZ_NOW}"

    if confirm "Сменить часовой пояс?"; then
        declare -a TZ_CHOICES=()
        TZ_CHOICES+=("${CUR_TZ_NOW}")
        if [ -n "${TZ:-}" ] && [ "$TZ" != "$CUR_TZ_NOW" ]; then
            TZ_CHOICES+=("${TZ}")
        fi
        for tz in \
            "UTC" \
            "Europe/Moscow" \
            "Europe/Kyiv" \
            "Europe/Minsk" \
            "Europe/Berlin" \
            "Europe/London" \
            "Europe/Paris" \
            "Europe/Lisbon" \
            "Asia/Almaty" \
            "Asia/Tashkent" \
            "Asia/Tbilisi" \
            "Asia/Yerevan" \
            "Asia/Dubai" \
            "Asia/Tokyo" \
            "Asia/Shanghai" \
            "Asia/Singapore" \
            "America/New_York" \
            "America/Los_Angeles" \
        ; do
            dup_flag=0
            for x in "${TZ_CHOICES[@]}"; do
                [ "$x" = "$tz" ] && { dup_flag=1; break; }
            done
            [ "$dup_flag" -eq 0 ] && TZ_CHOICES+=("$tz")
        done

        echo ""
        echo -e "${YELLOW}Доступные варианты:${NC}"
        idx=1
        for tz in "${TZ_CHOICES[@]}"; do
            marker=""
            [ "$tz" = "$CUR_TZ_NOW" ] && marker=" ${GREEN}(текущий)${NC}"
            [ "$tz" = "${TZ:-}" ] && [ "$tz" != "$CUR_TZ_NOW" ] && marker=" ${CYAN}(из окружения TZ)${NC}"
            echo -e "  $(printf '%2d' "$idx")) ${tz}${marker}"
            idx=$((idx + 1))
        done
        echo ""
        echo -e "  ${CYAN}Введите номер из списка, либо свою зону вручную (например, Europe/Lisbon).${NC}"
        echo -e "  ${CYAN}Пустой ввод — оставить ${CUR_TZ_NOW}.${NC}"
        echo ""

        read -r -p "$(echo -e "${YELLOW}Часовой пояс: ${NC}")" TZ_INPUT < /dev/tty || true

        SELECTED_TZ=""
        if [ -z "$TZ_INPUT" ]; then
            info "Часовой пояс оставлен без изменений: ${CUR_TZ_NOW}"
            SELECTED_TZ="$CUR_TZ_NOW"
        elif [[ "$TZ_INPUT" =~ ^[0-9]+$ ]] \
             && [ "$TZ_INPUT" -ge 1 ] \
             && [ "$TZ_INPUT" -le "${#TZ_CHOICES[@]}" ]; then
            SELECTED_TZ="${TZ_CHOICES[$((TZ_INPUT - 1))]}"
        else
            SELECTED_TZ="$TZ_INPUT"
        fi

        if [ "$SELECTED_TZ" != "$CUR_TZ_NOW" ]; then
            if timedatectl list-timezones 2>/dev/null | grep -Fxq "$SELECTED_TZ"; then
                if timedatectl set-timezone "$SELECTED_TZ" 2>/dev/null; then
                    log "Часовой пояс установлен: ${SELECTED_TZ}"
                else
                    warn "Не удалось установить ${SELECTED_TZ}. Оставляем ${CUR_TZ_NOW}."
                fi
            else
                warn "Часовой пояс '${SELECTED_TZ}' не найден в базе системы."
                warn "Оставляем ${CUR_TZ_NOW}. Полный список: timedatectl list-timezones"
            fi
        else
            info "Часовой пояс не изменён: ${CUR_TZ_NOW}"
        fi
    else
        info "Часовой пояс оставлен: ${CUR_TZ_NOW}"
    fi
else
    warn "timedatectl недоступен — пропускаем настройку часового пояса"
fi

systemctl enable --now chrony 2>/dev/null \
  || systemctl enable --now systemd-timesyncd 2>/dev/null || true
step_done

# ============================================================
#  5. SSH hardening
# ============================================================
step_start "SSH hardening"

SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_DIR="/etc/ssh/sshd_config.d"
mkdir -p "$SSHD_DIR"

HARDENING_CONF="${SSHD_DIR}/00-hardening.conf"
backup_file "$SSHD_CONFIG"

if [ -f "${SSHD_DIR}/99-hardening.conf" ] && [ "$HARDENING_CONF" != "${SSHD_DIR}/99-hardening.conf" ]; then
    warn "Найден устаревший ${SSHD_DIR}/99-hardening.conf — удаляем."
    rm -f "${SSHD_DIR}/99-hardening.conf"
fi

# --- 5.1. Создание non-root пользователя ---
NEW_USER=""
USER_GROUP=""
USER_JUST_CREATED=0
SUDO_DESC="не настроен"
if confirm "Создать non-root пользователя с правами sudo?"; then
    attempts=0
    while true; do
        attempts=$((attempts + 1))
        if [ "$attempts" -gt 5 ]; then
            err "Слишком много неудачных попыток ввода имени."
            exit 1
        fi
        read -r -p "$(echo -e "${YELLOW}Имя пользователя: ${NC}")" NEW_USER < /dev/tty || true
        [ -z "$NEW_USER" ] && { warn "Пустое имя."; continue; }
        validate_username "$NEW_USER" || { warn "Недопустимое имя."; continue; }
        # FIX: не даём sudo системным аккаунтам (uid < 1000).
        if id "$NEW_USER" >/dev/null 2>&1; then
            existing_uid="$(id -u "$NEW_USER")"
            if [ "$existing_uid" -lt 1000 ]; then
                warn "Пользователь '$NEW_USER' системный (uid=$existing_uid) — выберите другой."
                NEW_USER=""
                continue
            fi
        fi
        break
    done

    if id "$NEW_USER" >/dev/null 2>&1; then
        info "Пользователь $NEW_USER уже существует."
        SUDO_DESC="существующие настройки (не изменялись)"
    else
        if adduser --disabled-password --gecos "" "$NEW_USER"; then
            USER_JUST_CREATED=1
            log "Пользователь $NEW_USER создан."
        else
            err "adduser не смог создать пользователя."
            exit 1
        fi
    fi
    USER_GROUP="$(id -gn "$NEW_USER" 2>/dev/null || echo "$NEW_USER")"

    if usermod -aG sudo "$NEW_USER"; then
        log "Пользователь $NEW_USER добавлен в группу sudo."
    else
        err "usermod завершился с ошибкой."
        exit 1
    fi

    # FIX: sudo С ПАРОЛЕМ по умолчанию; NOPASSWD — только явный выбор.
    if [ "$USER_JUST_CREATED" -eq 1 ]; then
        echo ""
        echo -e "  ${CYAN}Рекомендуется: задать пароль и требовать его для sudo.${NC}"
        echo -e "  ${CYAN}NOPASSWD = любой, кто получит доступ к аккаунту, получит root.${NC}"
        echo ""
        if confirm "Задать пароль пользователю и требовать его для sudo (рекомендуется)?"; then
            if set_user_password "$NEW_USER"; then
                SUDO_DESC="с паролем (рекомендуется)"
                log "Пароль задан. sudo будет требовать пароль (поведение группы sudo)."
                if [ -f "/etc/sudoers.d/90-${NEW_USER}" ]; then
                    warn "Найден старый NOPASSWD-файл от прошлого запуска — удаляю."
                    rm -f "/etc/sudoers.d/90-${NEW_USER}"
                fi
            else
                warn "Пароль задать не удалось."
                if confirm "Включить sudo БЕЗ пароля (NOPASSWD)? Это НЕБЕЗОПАСНО."; then
                    install_nopasswd "$NEW_USER" && SUDO_DESC="NOPASSWD (небезопасно, ваш выбор)"
                else
                    SUDO_DESC="заблокирован до установки пароля"
                    warn "sudo не будет работать, пока не задан пароль: passwd ${NEW_USER}"
                fi
            fi
        else
            if confirm "Включить sudo БЕЗ пароля (NOPASSWD)? Это НЕБЕЗОПАСНО."; then
                install_nopasswd "$NEW_USER" && SUDO_DESC="NOPASSWD (небезопасно, ваш выбор)"
            else
                SUDO_DESC="заблокирован до установки пароля"
                warn "sudo не будет работать, пока не задан пароль: passwd ${NEW_USER}"
            fi
        fi
    fi

    if [ -s /root/.ssh/authorized_keys ] && [ ! -s "/home/${NEW_USER}/.ssh/authorized_keys" ]; then
        install -d -m 700 -o "$NEW_USER" -g "$USER_GROUP" "/home/${NEW_USER}/.ssh"
        install -m 600 -o "$NEW_USER" -g "$USER_GROUP" \
            /root/.ssh/authorized_keys "/home/${NEW_USER}/.ssh/authorized_keys"
        log "SSH-ключи root скопированы пользователю $NEW_USER."
    fi
fi

# --- 5.2. SSH-ключи ---
HAS_KEYS=0
[ -s /root/.ssh/authorized_keys ] && HAS_KEYS=1
shopt -s nullglob
for d in /home/*/.ssh; do
    [ -d "$d" ] && [ -s "$d/authorized_keys" ] && { HAS_KEYS=1; break; }
done
shopt -u nullglob

DISABLE_PASSWORD="no"
if [ "$HAS_KEYS" -eq 1 ]; then
    DISABLE_PASSWORD="yes"
    info "Найдены SSH-ключи → PasswordAuthentication будет отключён ПОСЛЕ проверки входа."
else
    warn "SSH-ключи не найдены!"
    echo ""
    echo -e "  ${CYAN}Лучший вариант — сгенерировать ключ НА СВОЁМ компьютере:${NC}"
    echo -e "    ${GREEN}ssh-keygen -t ed25519 -C 'my-vps'${NC}"
    echo -e "    ${GREEN}ssh-copy-id -p ${CUR_SSH_PORT} root@${PUBLIC_IP}${NC}"
    echo -e "  ${CYAN}Затем перезапустите этот скрипт.${NC}"
    echo ""
    # FIX: ключ генерируется с passphrase (интерактивно, ввод не попадает в лог),
    # приватный ключ НЕ копируется в plaintext-файл.
    if confirm "Сгенерировать ed25519-ключ НА СЕРВЕРЕ (обязательно задайте passphrase)?"; then
        mkdir -p /root/.ssh; chmod 700 /root/.ssh
        if [ ! -f /root/.ssh/id_ed25519 ]; then
            echo -e "${YELLOW}Введите надёжную passphrase (НЕ оставляйте её пустой!).${NC}" >&3
            if ! ssh-keygen -t ed25519 -f /root/.ssh/id_ed25519 \
                    -C "root@$(hostname)" < /dev/tty >&3 2>&3; then
                warn "Генерация ключа отменена/не удалась."
            fi
        else
            info "Ключ /root/.ssh/id_ed25519 уже существует — используем его."
            warn "Если он был создан без passphrase — пересоздайте его вручную."
        fi

        if [ -s /root/.ssh/id_ed25519.pub ]; then
            touch /root/.ssh/authorized_keys
            chmod 600 /root/.ssh/authorized_keys
            grep -qxF "$(cat /root/.ssh/id_ed25519.pub)" /root/.ssh/authorized_keys \
                || cat /root/.ssh/id_ed25519.pub >> /root/.ssh/authorized_keys
            HAS_KEYS=1
            echo ""
            echo -e "${YELLOW}Скопируйте приватный ключ на СВОЙ компьютер (в новом окне):${NC}"
            echo -e "  ${GREEN}scp -P ${CUR_SSH_PORT} root@${PUBLIC_IP}:/root/.ssh/id_ed25519 ~/.ssh/my-vps_ed25519${NC}"
            echo -e "  ${GREEN}chmod 600 ~/.ssh/my-vps_ed25519${NC}"
            echo ""
            if confirm "Вы скопировали приватный ключ на свой компьютер?"; then
                if confirm "Удалить приватный ключ с сервера (shred)? Рекомендуется."; then
                    shred -u /root/.ssh/id_ed25519 2>/dev/null || rm -f /root/.ssh/id_ed25519
                    log "Приватный ключ удалён с сервера. Публичный остался в authorized_keys."
                else
                    warn "Приватный ключ остался на сервере: /root/.ssh/id_ed25519"
                    warn "Удалите его вручную после настройки клиента: shred -u /root/.ssh/id_ed25519"
                fi
                if [ -n "$NEW_USER" ] && [ ! -s "/home/${NEW_USER}/.ssh/authorized_keys" ]; then
                    install -d -m 700 -o "$NEW_USER" -g "$USER_GROUP" "/home/${NEW_USER}/.ssh"
                    install -m 600 -o "$NEW_USER" -g "$USER_GROUP" \
                        /root/.ssh/authorized_keys "/home/${NEW_USER}/.ssh/authorized_keys"
                fi
                DISABLE_PASSWORD="yes"
            else
                warn "Вход по паролю оставлен включенным (ключ не подтверждён)."
            fi
        fi
    fi
fi

# --- 5.3. Смена порта ---
NEW_SSH_PORT=""
if confirm "Сменить стандартный SSH-порт (22)?"; then
    for _ in $(seq 1 20); do
        C=$(shuf -i 10000-60000 -n 1)
        if ! port_is_listening "$C" && [ "$C" != "$CUR_SSH_PORT" ]; then
            NEW_SSH_PORT="$C"; break
        fi
    done
    [ -z "$NEW_SSH_PORT" ] && { err "Не удалось найти свободный порт."; exit 1; }
    log "Сгенерирован новый SSH-порт: $NEW_SSH_PORT"
fi

# --- 5.4. Определение финальных значений ---
declare -a KEYED_USERS=()
[ -s /root/.ssh/authorized_keys ] && KEYED_USERS+=("root")
[ -n "$NEW_USER" ] && [ -s "/home/${NEW_USER}/.ssh/authorized_keys" ] \
    && KEYED_USERS+=("$NEW_USER")

if [ ${#KEYED_USERS[@]} -eq 0 ] && [ "$DISABLE_PASSWORD" = "yes" ]; then
    warn "КРИТИЧЕСКОЕ ПРЕДУПРЕЖДЕНИЕ: Ни у одного пользователя нет ключей."
    warn "Вход по паролю принудительно оставлен включенным во избежание блокировки."
    DISABLE_PASSWORD="no"
fi

if [ -n "$NEW_USER" ] && [ -s "/home/${NEW_USER}/.ssh/authorized_keys" ]; then
    ROOT_LOGIN_VAL="no"
    ROOT_LOGIN_REASON="у ${NEW_USER} есть ключ для аварийного входа"
else
    ROOT_LOGIN_VAL="prohibit-password"
    if [ -n "$NEW_USER" ]; then
        ROOT_LOGIN_REASON="у ${NEW_USER} нет ключа — оставляем вход root по ключу"
    else
        ROOT_LOGIN_REASON="non-root пользователь не создаётся"
    fi
fi

# FIX: если ключей нет вообще — не отрезаем root по паролю (защита от локаута).
if [ "$HAS_KEYS" -eq 0 ] && [ ${#KEYED_USERS[@]} -eq 0 ]; then
    ROOT_LOGIN_VAL="yes"
    ROOT_LOGIN_REASON="ключей нет — root по паролю сохранён, чтобы НЕ потерять доступ. Настройте ключи!"
fi

if [ "$DISABLE_PASSWORD" = "yes" ]; then
    FINAL_PASSWORD_AUTH="no"
else
    FINAL_PASSWORD_AUTH="yes"
fi

# FIX: AllowUsers включает существующих пользователей с ключами,
# а также root, если ему разрешён вход по ключу (иначе — локаут).
ALLOW_LIST=""
if [ -n "$NEW_USER" ]; then
    declare -a ALLOW_ARR=("$NEW_USER")
    for ku in "${CUR_KEYED_USERS[@]}"; do
        [ "$ku" = "$NEW_USER" ] && continue
        ALLOW_ARR+=("$ku")
    done
    if [ -s /root/.ssh/authorized_keys ] && [ "$ROOT_LOGIN_VAL" != "no" ]; then
        ALLOW_ARR+=("root")
    fi
    ALLOW_LIST="${ALLOW_ARR[*]}"
fi

# FIX: ОБЯЗАТЕЛЬНЫЙ тест входа по ключу ДО отключения пароля.
if [ "$FINAL_PASSWORD_AUTH" = "no" ]; then
    GATE_USER="root"
    if [ -n "$NEW_USER" ] && [ -s "/home/${NEW_USER}/.ssh/authorized_keys" ]; then
        GATE_USER="$NEW_USER"
    fi
    if ! ssh_login_gate "$GATE_USER" "$CUR_SSH_PORT"; then
        warn "Вход по ключу не подтверждён — PasswordAuthentication остаётся 'yes'."
        FINAL_PASSWORD_AUTH="yes"
    fi
fi

# ============================================================
#  5.5. ПЛАН ИЗМЕНЕНИЙ SSH
# ============================================================
echo ""
echo -e "${BLUE}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║            ПЛАН ИЗМЕНЕНИЙ SSH                            ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════════════════╝${NC}"
echo ""

FINAL_PORT_PREVIEW="${NEW_SSH_PORT:-${CUR_SSH_PORT}}"

echo -e "  $(pad_right 'Параметр' 24)Было → Станет"
echo -e "  ────────────────────────────────────────────────────────"

if [ "$CUR_SSH_PORT" = "$FINAL_PORT_PREVIEW" ]; then
    echo -e "  $(pad_right 'SSH-порт' 24)${CUR_SSH_PORT} (без изменений)"
else
    echo -e "  $(pad_right 'SSH-порт' 24)${CUR_SSH_PORT} → ${FINAL_PORT_PREVIEW}"
fi

if [ "$CUR_PERMIT_ROOT_LOGIN" = "$ROOT_LOGIN_VAL" ]; then
    echo -e "  $(pad_right 'PermitRootLogin' 24)${ROOT_LOGIN_VAL} (без изменений)"
else
    echo -e "  $(pad_right 'PermitRootLogin' 24)${CUR_PERMIT_ROOT_LOGIN:-?} → ${ROOT_LOGIN_VAL}"
fi

if [ "$CUR_PASSWORD_AUTH" = "$FINAL_PASSWORD_AUTH" ]; then
    echo -e "  $(pad_right 'PasswordAuthentication' 24)${FINAL_PASSWORD_AUTH} (без изменений)"
else
    echo -e "  $(pad_right 'PasswordAuthentication' 24)${CUR_PASSWORD_AUTH:-?} → ${FINAL_PASSWORD_AUTH}"
fi

if [ -n "$ALLOW_LIST" ]; then
    if [ -z "$CUR_ALLOW_USERS" ]; then
        echo -e "  $(pad_right 'AllowUsers' 24)<все> → ${ALLOW_LIST}"
    elif [ "$CUR_ALLOW_USERS" = "$ALLOW_LIST" ]; then
        echo -e "  $(pad_right 'AllowUsers' 24)${ALLOW_LIST} (без изменений)"
    else
        echo -e "  $(pad_right 'AllowUsers' 24)${CUR_ALLOW_USERS} → ${ALLOW_LIST}"
    fi
fi

echo -e "  ────────────────────────────────────────────────────────"
echo ""

echo -e "  ${YELLOW}Пояснения:${NC}"
echo -e "    • ${CYAN}PermitRootLogin = ${ROOT_LOGIN_VAL}${NC}"
echo -e "      ${ROOT_LOGIN_REASON}"
if [ "$FINAL_PASSWORD_AUTH" = "no" ]; then
    echo -e "    • ${CYAN}PasswordAuthentication = no${NC}"
    echo -e "      Вход по ключу подтверждён вами (${KEYED_USERS[*]})."
else
    echo -e "    • ${CYAN}PasswordAuthentication = yes${NC}"
    echo -e "      Вход по паролю остаётся разрешённым."
fi
echo -e "    • ${CYAN}Watchdog:${NC} автооткат SSH через $((WATCHDOG_TIMEOUT / 60)) мин без подтверждения входа."
echo ""

# --- 5.6. Финальное подтверждение ---
if ! confirm "Применить эти изменения SSH?"; then
    warn "Применение изменений SSH отменено пользователем."
    warn "Конфиг sshd НЕ изменён. Сервис не перезапущен."
    echo ""
    warn "Скрипт завершён по запросу пользователя (SSH-план отклонён)."
    exec 1>&3 2>&1
    wait 2>/dev/null || true
    exit 0
fi

# --- 5.7. Применение конфигурации SSH ---
# FIX: снимок + watchdog ДО любых изменений конфига.
create_snapshot
arm_ssh_watchdog

if systemctl is-enabled --quiet ssh.socket 2>/dev/null \
   || systemctl is-active  --quiet ssh.socket 2>/dev/null; then
    log "Отключаем ssh.socket (иначе Port/Directives в sshd_config игнорируются)..."
    systemctl disable --now ssh.socket 2>/dev/null \
        || warn "disable --now ssh.socket вернул ошибку"
    systemctl enable ssh.service 2>/dev/null || true
    systemctl start  ssh.service 2>/dev/null || true
    sleep 1
fi

if [ -n "$NEW_SSH_PORT" ]; then
    echo "$NEW_SSH_PORT" > /root/.new_ssh_port
    chmod 600 /root/.new_ssh_port
fi

# --- Защита от перекрытия чужими drop-in ---
CONFLICT_KEYS='^[[:space:]]*(PasswordAuthentication|PermitRootLogin|PubkeyAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication|AllowUsers|AllowGroups|Port)[[:space:]]'

shopt -s nullglob
for f in "${SSHD_DIR}"/*.conf; do
    [ "$f" = "$HARDENING_CONF" ] && continue
    if grep -Eq "$CONFLICT_KEYS" "$f"; then
        backup_file "$f"
        sed -i -E "s@${CONFLICT_KEYS}@# [hardening] &@" "$f"
        info "Закомментированы конфликтующие директивы в ${f}"
    fi
done
shopt -u nullglob

if grep -Eq "$CONFLICT_KEYS" "$SSHD_CONFIG"; then
    backup_file "$SSHD_CONFIG"
    sed -i -E "s@${CONFLICT_KEYS}@# [hardening] &@" "$SSHD_CONFIG"
    info "Закомментированы конфликтующие директивы в ${SSHD_CONFIG}"
fi

# --- Include в НАЧАЛО sshd_config ---
if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*' "$SSHD_CONFIG"; then
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' "$SSHD_CONFIG"
    info "Include добавлен в начало ${SSHD_CONFIG}"
fi

# --- Пишем наш конфиг ---
# FIX: ChallengeResponseAuthentication — совместимо и с OpenSSH 8.2/8.4
# (Ubuntu 20.04, Debian 11), и с новыми версиями (deprecated-алиас
# KbdInteractiveAuthentication). KbdInteractiveAuthentication на старых
# версиях — неизвестная директива, sshd -t падал бы.
cat > "$HARDENING_CONF" <<EOF
# Сгенерировано hardening-скриптом $(date -Iseconds)

# Аутентификация
PermitRootLogin ${ROOT_LOGIN_VAL}
PasswordAuthentication ${FINAL_PASSWORD_AUTH}
ChallengeResponseAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
MaxSessions 3
LoginGraceTime 30
MaxStartups 10:30:60

# Прочее
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
GatewayPorts no
PermitEmptyPasswords no
UseDNS no
LogLevel VERBOSE
ClientAliveInterval 300
ClientAliveCountMax 2
EOF

[ -n "$ALLOW_LIST" ]   && echo "AllowUsers ${ALLOW_LIST}" >> "$HARDENING_CONF"
[ -n "$NEW_SSH_PORT" ] && echo "Port ${NEW_SSH_PORT}"      >> "$HARDENING_CONF"

chown root:root "$SSHD_CONFIG" "$HARDENING_CONF"
chmod 644 "$SSHD_CONFIG"
chmod 600 "$HARDENING_CONF"

if ! sshd -t; then
    err "sshd -t не проходит. Немедленный откат SSH-конфига."
    restore_ssh_snapshot
    cancel_watchdog "конфиг невалиден, выполнен откат"
    if sshd -t; then
        log "Исходный конфиг восстановлен и валиден. Сервис НЕ перезапускался."
    else
        err "ВНИМАНИЕ: даже исходный конфиг невалиден! Проверьте вручную: sshd -t"
    fi
    exit 1
fi
log "sshd -t OK (конфиг записан, но ещё не применён)"

EXPECT_PORT="${NEW_SSH_PORT:-${CUR_SSH_PORT}}"
if ! sshd -T 2>/dev/null | awk -v p="$EXPECT_PORT" '$1=="port" {print $2}' | grep -qx "$EXPECT_PORT"; then
    warn "sshd -T не показывает порт ${EXPECT_PORT}. Возможные причины:"
    warn "  • активен ssh.socket (проверьте: systemctl status ssh.socket)"
    warn "  • Port перекрыт другим drop-in (проверьте: grep -rns '^Port' /etc/ssh/)"
fi

# --- 5.8. Перечитываем эффективные значения ---
ACTUAL_PASSWORD_AUTH="$(sshd_current passwordauthentication || true)"
ACTUAL_PERMIT_ROOT_LOGIN="$(sshd_current permitrootlogin || true)"
ACTUAL_SSH_PORT="$(sshd_current port || true)"
ACTUAL_ALLOW_USERS="$(sshd -T 2>/dev/null \
    | awk '$1=="allowusers" {$1=""; sub(/^ +/,""); print; exit}' || true)"

MISMATCH=0
if [ "$ACTUAL_PASSWORD_AUTH" != "$FINAL_PASSWORD_AUTH" ]; then
    warn "РАСХОЖДЕНИЕ: PasswordAuthentication = ${ACTUAL_PASSWORD_AUTH}, ожидалось ${FINAL_PASSWORD_AUTH}."
    warn "  Источники директивы (первое значение побеждает):"
    grep -rns --include='*.conf' --include='sshd_config' \
        '^[[:space:]]*PasswordAuthentication' \
        "$SSHD_CONFIG" "$SSHD_DIR" 2>/dev/null \
        | sed 's/^/    /' >&2 || true
    MISMATCH=1
fi
if [ "$ACTUAL_PERMIT_ROOT_LOGIN" != "$ROOT_LOGIN_VAL" ]; then
    warn "РАСХОЖДЕНИЕ: PermitRootLogin = ${ACTUAL_PERMIT_ROOT_LOGIN}, ожидалось ${ROOT_LOGIN_VAL}."
    grep -rns --include='*.conf' --include='sshd_config' \
        '^[[:space:]]*PermitRootLogin' \
        "$SSHD_CONFIG" "$SSHD_DIR" 2>/dev/null \
        | sed 's/^/    /' >&2 || true
    MISMATCH=1
fi
if [ -n "$NEW_SSH_PORT" ] && [ "$ACTUAL_SSH_PORT" != "$NEW_SSH_PORT" ]; then
    warn "РАСХОЖДЕНИЕ: Port = ${ACTUAL_SSH_PORT}, ожидалось ${NEW_SSH_PORT}."
    warn "  Возможно, ssh.socket всё ещё активен: systemctl status ssh.socket"
    MISMATCH=1
fi
if [ "$MISMATCH" -eq 0 ]; then
    info "Эффективные значения совпадают с ожидаемыми."
else
    warn "Некоторые значения отличаются — см. предупреждения выше."
fi

step_done

# ============================================================
#  6. UFW (FIX: limit для SSH, точные проверки портов)
# ============================================================
step_start "Подготовка правил UFW"

sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw || echo 'IPV6=yes' >> /etc/default/ufw

UFW_STATUS_LINE="$(ufw status 2>/dev/null || true)"
if [[ "$UFW_STATUS_LINE" == *"Status: active"* ]]; then
    warn "UFW уже активен — команда reset удалит все текущие правила."
    if ! confirm "Сбросить существующие правила UFW и начать заново?"; then
        die "Отменено. Прервите выполнение и настройте UFW вручную."
    fi
fi

ufw --force reset >/dev/null 2>&1 || true
ufw default deny incoming   || die "ufw default deny incoming упал"
ufw default allow outgoing  || die "ufw default allow outgoing упал"
ufw default deny routed     || die "ufw default deny routed упал"

CURRENT_SSH_PORT="$(sshd_listening_port)"
if [ -z "$CURRENT_SSH_PORT" ]; then
    CURRENT_SSH_PORT="${CUR_SSH_PORT:-}"
fi
CURRENT_SSH_PORT="${CURRENT_SSH_PORT:-22}"
log "Текущий SSH-порт (слушает sshd): ${CURRENT_SSH_PORT}"

# FIX: старый порт открываем ДО рестарта и держим открытым до подтверждения входа.
if [ -n "$NEW_SSH_PORT" ] && [ "$CURRENT_SSH_PORT" != "$NEW_SSH_PORT" ]; then
    ufw limit "${CURRENT_SSH_PORT}"/tcp comment 'SSH OLD (temp)' \
        || die "Не удалось открыть старый порт ${CURRENT_SSH_PORT}"
    warn "Временно открыт старый порт ${CURRENT_SSH_PORT} (limit)."
fi

FINAL_UFW_SSH_PORT="${NEW_SSH_PORT:-${CURRENT_SSH_PORT:-22}}"
# FIX: limit вместо allow — встроенная защита от brute-force.
ufw limit "${FINAL_UFW_SSH_PORT}"/tcp comment 'SSH' \
    || die "Не удалось открыть SSH-порт ${FINAL_UFW_SSH_PORT}"

ufw allow 80/tcp  comment 'HTTP'          || die "ufw allow 80 упал"
ufw allow 443/tcp comment 'HTTPS'         || die "ufw allow 443/tcp упал"
ufw allow 443/udp comment 'QUIC/Hysteria2' || die "ufw allow 443/udp упал"

if ! ufw_has_rule "${FINAL_UFW_SSH_PORT}"; then
    err "UFW не содержит правила для порта ${FINAL_UFW_SSH_PORT}. Прерываем."
    echo "--- ufw show added ---"
    ufw show added 2>/dev/null || true
    echo "--- ufw status verbose ---"
    ufw status verbose || true
    die "Проверка правил UFW не пройдена."
fi

info "Правила подготовлены. Включение — в самом конце."
step_done

# ============================================================
#  7. Fail2Ban (FIX: ignoreip += IP админа; sshd-ddos только при наличии фильтра)
# ============================================================
step_start "Fail2Ban"
backup_file /etc/fail2ban/jail.local

F2B_PORT="${NEW_SSH_PORT:-${CURRENT_SSH_PORT:-22}}"

ADMIN_IP="$(printf '%s' "${SSH_CLIENT:-}" | awk '{print $1}')"
IGNORE_IPS="127.0.0.1/8 ::1"
if [ -n "$ADMIN_IP" ] && [[ "$ADMIN_IP" =~ ^[0-9a-fA-F:.]+$ ]]; then
    IGNORE_IPS="$IGNORE_IPS $ADMIN_IP"
    info "Ваш текущий IP ${ADMIN_IP} добавлен в ignoreip (защита от самобана)."
fi

cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
bantime            = 1h
bantime.increment  = true
bantime.factor     = 2
bantime.maxtime    = 1w
findtime           = 10m
maxretry           = 3
backend            = systemd
banaction          = ufw
banaction_allports = ufw
ignoreip           = ${IGNORE_IPS}

[sshd]
enabled  = true
port     = ${F2B_PORT}
filter   = sshd
maxretry = 3
bantime  = 24h
EOF

if [ -f /etc/fail2ban/filter.d/sshd-ddos.conf ]; then
    cat >> /etc/fail2ban/jail.local <<EOF

[sshd-ddos]
enabled  = true
port     = ${F2B_PORT}
filter   = sshd-ddos
maxretry = 6
bantime  = 1w
EOF
else
    info "Фильтр sshd-ddos отсутствует в этой версии fail2ban — jail пропущен."
fi

systemctl enable fail2ban >/dev/null 2>&1 || warn "Не удалось enable fail2ban."
if ! systemctl restart fail2ban; then
    warn "fail2ban не запустился. Проверьте: systemctl status fail2ban; fail2ban-client status"
fi
sleep 2
fail2ban-client status sshd 2>/dev/null || warn "fail2ban ещё не видит sshd (норма, если лог пуст)"
step_done

# ============================================================
#  8. Sysctl hardening (FIX: мягкое применение в контейнерах)
# ============================================================
step_start "Sysctl hardening"
cat > /etc/sysctl.d/99-hardening.conf <<'EOF'
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
vm.swappiness = 10
EOF
if sysctl --system >/dev/null 2>&1; then
    log "Sysctl применён"
else
    warn "Часть параметров sysctl не применена (контейнер/старое ядро?). Проверьте: sysctl --system"
fi
step_done

# ============================================================
#  9. Автообновления
# ============================================================
step_start "unattended-upgrades"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
systemctl enable --now unattended-upgrades 2>/dev/null || warn "enable unattended-upgrades не удался."
systemctl restart unattended-upgrades 2>/dev/null || warn "restart unattended-upgrades не удался."

if confirm "Автоматическая перезагрузка после обновлений ядра (04:00)?"; then
    cat > /etc/apt/apt.conf.d/51unattended-upgrades-reboot <<'EOF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "false";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
EOF
    log "Авторебут включён."
else
    log "Авторебут отключён."
fi
step_done

# ============================================================
#  10. Финальные проверки
# ============================================================
step_start "Финальные проверки"
chmod 700 /root
chmod 700 /root/.ssh 2>/dev/null || true
chmod 600 /root/.ssh/authorized_keys 2>/dev/null || true
rkhunter --update   --nocolors >/dev/null 2>&1 || true
rkhunter --propupd  --nocolors >/dev/null 2>&1 || true
log "rkhunter обновлён."

SANITY_PORT="${ACTUAL_SSH_PORT:-${NEW_SSH_PORT:-${CURRENT_SSH_PORT:-22}}}"
if ! port_is_listening "$SANITY_PORT"; then
    warn "sshd не слушает ожидаемый порт ${SANITY_PORT}. Проверьте sshd -T и systemctl status ssh.socket."
fi
if ! ufw_has_rule "${SANITY_PORT}"; then
    warn "UFW не содержит правила для ${SANITY_PORT}/tcp. Добавьте: ufw limit ${SANITY_PORT}/tcp"
fi
if [ -f /root/.ssh/id_ed25519 ]; then
    warn "На сервере остался приватный ключ /root/.ssh/id_ed25519 — удалите после копирования!"
fi

step_done

# ============================================================
#  ИТОГОВАЯ СВОДКА
# ============================================================
FINAL_PORT="${ACTUAL_SSH_PORT:-${NEW_SSH_PORT:-${CURRENT_SSH_PORT:-22}}}"
FINAL_USER="${NEW_USER:-root}"
FINAL_TZ="$(timedatectl show -p Timezone --value 2>/dev/null || echo unknown)"
LOGIN_VERIFIED=0

echo ""
echo -e "${GREEN}============================================================${NC}"
echo -e "${GREEN}           НАСТРОЙКА СЕРВЕРА ЗАВЕРШЕНА!                     ${NC}"
echo -e "${GREEN}============================================================${NC}"
echo ""
echo -e "${YELLOW}📋 ИТОГ:${NC}"
echo -e "  • IP (IPv4):               ${GREEN}${PUBLIC_IP}${NC}"
echo -e "  • SSH-порт:                ${RED}${FINAL_PORT}${NC}"
echo -e "  • Пользователь:            ${GREEN}${FINAL_USER}${NC}"
echo -e "  • sudo:                    ${GREEN}${SUDO_DESC}${NC}"
echo -e "  • PermitRootLogin:         ${RED}${ACTUAL_PERMIT_ROOT_LOGIN:-${ROOT_LOGIN_VAL}}${NC}"
echo -e "  • PasswordAuthentication:  ${RED}${ACTUAL_PASSWORD_AUTH:-${FINAL_PASSWORD_AUTH}}${NC}"
echo -e "  • Часовой пояс:            ${GREEN}${FINAL_TZ}${NC}"
echo -e "  • Лог:                     ${LOG_FILE}"
echo -e "  • Снимок/откат:            ${SNAP_DIR} (bash rollback.sh)"

[ -f /root/.ssh/id_ed25519 ] && \
    echo -e "  • Приватный ключ на сервере: ${RED}/root/.ssh/id_ed25519 — скопируйте и удалите!${NC}"
[ -n "$NEW_SSH_PORT" ] && \
    echo -e "  • Порт сохранён в:         /root/.new_ssh_port"

SCRIPT_END=$(date +%s)
TOTAL_ELAPSED=$((SCRIPT_END - SCRIPT_START))
TOTAL_MIN=$((TOTAL_ELAPSED / 60))
TOTAL_SEC=$((TOTAL_ELAPSED % 60))
echo -e "  • Общее время выполнения:  ${GREEN}${TOTAL_MIN} мин ${TOTAL_SEC} сек${NC}"

echo ""
echo -e "${YELLOW}🔗 Подключение:${NC}"
echo -e "  ${GREEN}ssh -p ${FINAL_PORT} ${FINAL_USER}@${PUBLIC_IP}${NC}"
echo ""
echo -e "${YELLOW}📋 UFW будет применён (SSH через limit):${NC}"
echo "--- ufw show added ---"
ufw show added 2>/dev/null || true
echo ""
echo "--- ufw status verbose ---"
ufw status verbose || true
echo ""

if ! confirm "Применить UFW и перезапустить SSH?"; then
    warn "Отменено. Откатываю записанный SSH-конфиг к исходному..."
    cancel_watchdog "применение отменено пользователем"
    restore_ssh_snapshot
    warn "UFW не включён. Включить вручную: ufw enable"
    warn "Перезапуск SSH вручную: systemctl restart ssh"
    exec 1>&3 2>&1
    wait 2>/dev/null || true
    exit 0
fi

# ============================================================
#  11. Применение
# ============================================================
log "Применение UFW..."
ufw --force enable || die "ufw enable упал"
log "UFW включён."

echo ""
echo -e "${RED}============================================================${NC}"
echo -e "${RED}⚠️  СЕЙЧАС ПЕРЕЗАПУСК SSH. Откройте НОВОЕ окно и проверьте.  ${NC}"
echo -e "${RED}    НЕ закрывайте эту сессию до успешного входа.             ${NC}"
echo -e "${RED}============================================================${NC}"
echo ""

# FIX: TOCTOU — проверяем, что новый порт не занят чужим процессом
# прямо перед перезапуском (между выбором порта и рестартом могло пройти время).
if [ -n "$NEW_SSH_PORT" ] && port_is_listening "$NEW_SSH_PORT"; then
    if ! ss -tlnp 2>/dev/null | grep -E ":${NEW_SSH_PORT}[[:space:]]" | grep -q sshd; then
        err "Порт ${NEW_SSH_PORT} внезапно занят другим процессом — перезапуск SSH отменён!"
        err "Старый порт продолжает работать, UFW его пропускает."
        die "Выберите другой порт и повторите."
    fi
fi

PORTS_BEFORE_RESTART="$(ss -tlnp 2>/dev/null | awk '/sshd/ {print $4}' | tr '\n' ' ')"

if service_restart_or_reload_ssh; then
    echo -e "${GREEN}✅ SSH перезапущен.${NC}"

    sleep 2

    PORTS_AFTER_RESTART="$(ss -tlnp 2>/dev/null | awk '/sshd/ {print $4}' | tr '\n' ' ')"
    echo -e "  Слушаемые SSH-порты до рестарта:    ${PORTS_BEFORE_RESTART:-нет}"
    echo -e "  Слушаемые SSH-порты после рестарта: ${PORTS_AFTER_RESTART:-нет}"

    CHECK_PORT="${NEW_SSH_PORT:-${FINAL_PORT}}"
    if ! port_is_listening "$CHECK_PORT"; then
        err "sshd НЕ слушает порт ${CHECK_PORT} после рестарта!"
        err "Диагностика:"
        err "  sshd -T | grep -i '^port'"
        err "  systemctl status ssh.socket ssh.service 2>/dev/null"
        err "  journalctl -u ssh -u sshd --since '2 min ago' -n 50"
        err "Старый порт в UFW НЕ будет закрыт. Перезагрузка отменена."
        warn_watchdog_hint
        exec 1>&3 2>&1
        wait 2>/dev/null || true
        exit 1
    fi
    log "sshd слушает порт ${CHECK_PORT} — OK."
else
    echo -e "${RED}❌ SSH не перезапущен. Проверьте: sshd -t; systemctl status ssh${NC}"
    warn "Старый порт в UFW НЕ будет закрыт."
    warn_watchdog_hint
    exec 1>&3 2>&1
    wait 2>/dev/null || true
    exit 1
fi
echo ""

# ============================================================
#  12. ФИНАЛЬНАЯ ПРОВЕРКА ВХОДА + закрытие старого порта
# ============================================================
echo -e "${YELLOW}ФИНАЛЬНАЯ ПРОВЕРКА ДОСТУПА (обязательно):${NC}"
echo -e "  В НОВОМ окне терминала выполните:"
echo -e "  ${GREEN}ssh -p ${FINAL_PORT} ${FINAL_USER}@${PUBLIC_IP}${NC}"
echo ""
if confirm "Вход по SSH с новыми настройками в НОВОМ окне работает?"; then
    LOGIN_VERIFIED=1
    cancel_watchdog "доступ подтверждён"

    if [ -n "$NEW_SSH_PORT" ] && [ "$CURRENT_SSH_PORT" != "$NEW_SSH_PORT" ]; then
        # FIX: удаление по спецификации правила (limit/allow), без yes|pipe
        # и без substring-багов в awk по номерам правил.
        ufw --force delete limit "${CURRENT_SSH_PORT}"/tcp >/dev/null 2>&1 \
          || ufw --force delete allow "${CURRENT_SSH_PORT}"/tcp >/dev/null 2>&1 \
          || warn "Не удалось закрыть старый порт. Вручную: ufw delete allow ${CURRENT_SSH_PORT}/tcp"
        log "Старый порт ${CURRENT_SSH_PORT} закрыт. Доступен только ${FINAL_PORT}."
    fi
else
    warn "Вход не подтверждён — старый порт (если был) оставлен открытым."
    warn "Перезагрузка будет заблокирована."
    warn_watchdog_hint
fi

echo ""
echo -e "${GREEN}============================================================${NC}"
echo -e "${GREEN}           ГОТОВО!                                          ${NC}"
echo -e "${GREEN}============================================================${NC}"

if [ -f /root/.ssh/id_ed25519 ]; then
    echo -e "${YELLOW}⚠️  Скопируйте и удалите приватный ключ с сервера:${NC}"
    echo -e "   ${RED}shred -u /root/.ssh/id_ed25519${NC}"
fi
echo -e "${GREEN}Спасибо!${NC}"

# ============================================================
#  Опциональная перезагрузка сервера (FIX: только после проверки входа).
# ============================================================
echo ""
if ! port_is_listening "${FINAL_PORT}"; then
    err "Отмена перезагрузки: sshd не слушает ${FINAL_PORT}."
    err "Сначала исправьте: sshd -t; systemctl restart ssh; ss -tlnp | grep sshd"
elif [ "$LOGIN_VERIFIED" -ne 1 ]; then
    warn "Перезагрузка заблокирована: вход по SSH не подтверждён."
    warn "Проверьте вход и перезагрузите вручную: sudo reboot"
elif confirm "Перезагрузить сервер сейчас? (рекомендуется для применения всех изменений)"; then
    warn "Перезагрузка через 1 минуту. Отменить: shutdown -c"
    echo -e "  Команда отмены: ${GREEN}shutdown -c${NC}"
    echo ""
    shutdown -r +1 "Server hardening завершён. Плановая перезагрузка."
    echo -e "Сервер уйдёт на перезагрузку через 1 минуту."
    echo -e "После перезагрузки подключение: ${YELLOW}ssh -p ${FINAL_PORT} ${FINAL_USER}@${PUBLIC_IP}${NC}"
else
    warn "Перезагрузка отложена. Рекомендуется выполнить вручную:"
    echo -e "  ${GREEN}sudo reboot${NC}"
fi
echo ""

exec 1>&3 2>&1
wait 2>/dev/null || true