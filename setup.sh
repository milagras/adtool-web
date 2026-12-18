#!/usr/bin/env bash
# =====================================================================
#  ADTool Web — мастер первичной настройки
#  ./setup.sh          — задать вопросы, записать .env, собрать и запустить
#  ./setup.sh --check  — только проверить связь с контроллерами по текущему .env
# =====================================================================
set -u
cd "$(dirname "$0")"

C_OK=$'\e[32m'; C_ERR=$'\e[31m'; C_WARN=$'\e[33m'; C_DIM=$'\e[2m'; C_B=$'\e[1m'; C_0=$'\e[0m'
ok()   { echo "  ${C_OK}✓${C_0} $*"; }
bad()  { echo "  ${C_ERR}✗${C_0} $*"; }
warn() { echo "  ${C_WARN}!${C_0} $*"; }
note() { echo "  ${C_DIM}$*${C_0}"; }
step() { echo; echo "${C_B}== $* ==${C_0}"; }

# ask VAR "Вопрос" "по умолчанию"
ask() {
  local __v="$1" __q="$2" __d="${3:-}" __a
  if [ -n "$__d" ]; then read -rp "  $__q [$__d]: " __a; else read -rp "  $__q: " __a; fi
  printf -v "$__v" '%s' "${__a:-$__d}"
}
# yesno "Вопрос" Y|N  → 0 = да
yesno() {
  local __a __d="${2:-Y}" __h="Д/н"
  [ "$__d" = N ] && __h="д/Н"
  read -rp "  $1 [$__h]: " __a
  __a="${__a:-$__d}"
  case "$__a" in Y*|y*|Д*|д*) return 0 ;; *) return 1 ;; esac
}
# значение из текущего .env (без source — в значениях бывают пробелы и скобки)
env_get() { [ -f .env ] && grep -m1 "^$1=" .env | cut -d= -f2- || true; }

DRY="${ADTOOL_SETUP_DRYRUN:-0}"   # для отладки мастера: без root, docker и запуска

# ---------------------------------------------------------------- проверки DC
port_open() { timeout 3 bash -c "</dev/tcp/$1/$2" 2>/dev/null; }

check_dcs() {   # $1 — список DC через запятую; выставляет LDAPS_OK, LDAP_OK
  LDAPS_OK=0; LDAP_OK=0
  local dc ip
  IFS=',' read -ra _dcs <<< "$1"
  for dc in "${_dcs[@]}"; do
    dc="$(echo "$dc" | xargs)"; [ -z "$dc" ] && continue
    ip="$(getent hosts "$dc" | awk '{print $1; exit}')"
    if [ -z "$ip" ]; then bad "$dc — имя не находится в DNS"; continue; fi
    if port_open "$dc" 636; then
      LDAPS_OK=$((LDAPS_OK + 1))
      local cert=""
      if command -v openssl >/dev/null; then
        cert="$(timeout 5 openssl s_client -connect "$dc:636" -servername "$dc" </dev/null 2>/dev/null \
               | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)"
      fi
      ok "$dc ($ip) — LDAPS 636 отвечает${cert:+, сертификат до $cert}"
    elif port_open "$dc" 389; then
      LDAP_OK=$((LDAP_OK + 1))
      warn "$dc ($ip) — 636 закрыт, отвечает только LDAP 389 (нет сертификата на DC?)"
    else
      bad "$dc ($ip) — не отвечает ни 636, ни 389 (фаервол?)"
    fi
  done
}

if [ "${1:-}" = "--check" ]; then
  [ -f .env ] || { bad "Нет .env — сначала запустите ./setup.sh"; exit 1; }
  step "Проверка контроллеров из .env"
  check_dcs "$(env_get LDAP_SERVER)"
  step "Контейнер"
  if command -v docker >/dev/null && docker ps --format '{{.Names}} {{.Status}}' | grep -q '^adtool '; then
    ok "$(docker ps --format '{{.Names}}: {{.Status}}' | grep '^adtool')"
    P="$(env_get PORT)"; P="${P:-8443}"
    port_open 127.0.0.1 "$P" && ok "сайт слушает порт $P" || bad "порт $P не отвечает — docker logs --tail 50 adtool"
  else
    bad "контейнер adtool не запущен — docker compose up -d --build"
  fi
  exit 0
fi

echo "${C_B}ADTool Web — первичная настройка${C_0}"
note "Enter — принять значение в квадратных скобках."

# ---------------------------------------------------------------- 1. root и docker
step "1. Docker"
if [ "$DRY" != 1 ]; then
  [ "$(id -u)" -eq 0 ] || { bad "Нужны права root: sudo ./setup.sh (или su -)"; exit 1; }
  if ! command -v docker >/dev/null; then
    warn "Docker не установлен"
    if yesno "Установить через apt (docker.io)?" Y; then
      apt-get update -qq && apt-get install -y docker.io || { bad "Не удалось установить Docker"; exit 1; }
    else exit 1; fi
  fi
  if docker compose version >/dev/null 2>&1; then COMPOSE="docker compose"
  elif command -v docker-compose >/dev/null; then COMPOSE="docker-compose"
  else
    warn "Нет docker compose"
    apt-get install -y docker-compose-plugin >/dev/null 2>&1 || apt-get install -y docker-compose >/dev/null 2>&1
    if docker compose version >/dev/null 2>&1; then COMPOSE="docker compose"
    elif command -v docker-compose >/dev/null; then COMPOSE="docker-compose"
    else bad "Установите docker compose вручную: https://docs.docker.com/engine/install/debian/"; exit 1; fi
  fi
  ok "$(docker --version)"
  ok "compose: $COMPOSE"
else
  COMPOSE="docker compose"; note "(режим проверки мастера — docker пропущен)"
fi

# ---------------------------------------------------------------- 2. домен
step "2. Домен Active Directory"
D_DEF="$(env_get LDAP_DOMAIN)"
[ -z "$D_DEF" ] && D_DEF="$(hostname -d 2>/dev/null)"
[ -z "$D_DEF" ] && D_DEF="$(awk '/^(search|domain)/ {print $2; exit}' /etc/resolv.conf 2>/dev/null)"
ask LDAP_DOMAIN "DNS-имя домена (на Windows: echo %USERDNSDOMAIN%)" "$D_DEF"
LDAP_DOMAIN="$(echo "$LDAP_DOMAIN" | tr 'A-Z' 'a-z' | xargs)"
[ -n "$LDAP_DOMAIN" ] || { bad "Домен обязателен"; exit 1; }

# ---------------------------------------------------------------- 3. контроллеры
step "3. Контроллеры домена"
find_dcs() {
  local srv="_ldap._tcp.dc._msdcs.$1"
  if command -v dig >/dev/null; then dig +short SRV "$srv" | awk '{print $4}'
  elif command -v host >/dev/null; then host -t SRV "$srv" 2>/dev/null | awk '/has SRV/ {print $NF}'
  elif command -v nslookup >/dev/null; then nslookup -type=SRV "$srv" 2>/dev/null | awk '/service =/ {print $NF}'
  fi | sed 's/\.$//' | tr 'A-Z' 'a-z' | sort -u
}
if ! command -v dig >/dev/null && ! command -v host >/dev/null && ! command -v nslookup >/dev/null && [ "$DRY" != 1 ]; then
  note "Для поиска контроллеров ставлю dnsutils…"
  apt-get install -y dnsutils >/dev/null 2>&1 || true
fi
mapfile -t FOUND < <(find_dcs "$LDAP_DOMAIN")
MYIP="$(hostname -I 2>/dev/null | awk '{print $1}')"
if [ "${#FOUND[@]}" -gt 0 ]; then
  # свои подсети (те же первые три октета) — вперёд
  NET="${MYIP%.*}"; NEAR=(); FAR=()
  for h in "${FOUND[@]}"; do
    ip="$(getent hosts "$h" | awk '{print $1; exit}')"
    if [ -n "$NET" ] && [ "${ip%.*}" = "$NET" ]; then NEAR+=("$h"); else FAR+=("$h"); fi
  done
  FOUND=("${NEAR[@]}" "${FAR[@]}")
  ok "Найдено в DNS: ${#FOUND[@]} (${#NEAR[@]} в вашей подсети)"
  for h in "${FOUND[@]}"; do note "  $h ($(getent hosts "$h" | awk '{print $1; exit}'))"; done
  DC_DEF="$(IFS=,; echo "${FOUND[*]:0:2}")"
else
  warn "Контроллеры через DNS не нашлись (сервер смотрит не в DNS домена?)"
  note "Список на Windows: nltest /dclist:%USERDOMAIN%"
  DC_DEF=""
fi
OLD_DC="$(env_get LDAP_SERVER)"
[ -n "$OLD_DC" ] && [[ "$OLD_DC" != *example.local* ]] && DC_DEF="$OLD_DC"
ask LDAP_SERVER "Контроллеры через запятую, первый — основной" "$DC_DEF"
LDAP_SERVER="$(echo "$LDAP_SERVER" | tr -d ' ')"
[ -n "$LDAP_SERVER" ] || { bad "Нужен хотя бы один контроллер"; exit 1; }

step "4. Проверка связи с контроллерами"
check_dcs "$LDAP_SERVER"
LDAP_USE_SSL=true; LDAP_PORT=636
if [ "$LDAPS_OK" -eq 0 ]; then
  if [ "$LDAP_OK" -gt 0 ]; then
    warn "LDAPS не работает ни на одном DC. Без него не будет смены пароля."
    note "Как включить: на DC certlm.msc → Личное → Запросить сертификат → шаблон «Контроллер домена»."
    if yesno "Временно работать по обычному LDAP (389)?" N; then LDAP_USE_SSL=false; LDAP_PORT=389; fi
  else
    bad "Ни один контроллер не отвечает."
    yesno "Всё равно продолжить настройку?" N || exit 1
  fi
fi

# ---------------------------------------------------------------- 5. остальное
step "5. Параметры сайта"
ask ORG_NAME "Название организации (заголовок «ADTool-<название>», можно пусто)" "$(env_get ORG_NAME)"
note "Входить смогут только члены этой группы AD (вложенные тоже). Пусто — любой пользователь домена."
G_DEF="$(env_get ALLOWED_GROUP)"; ask ALLOWED_GROUP "Группа доступа" "${G_DEF:-ADTool-Users}"
H_DEF="$(env_get PUBLIC_HOST)"; [ -z "$H_DEF" ] || [ "$H_DEF" = 192.0.2.10 ] && H_DEF="$MYIP"
ask PUBLIC_HOST "IP или имя этого сервера (для сертификата и ссылки)" "$H_DEF"
P_DEF="$(env_get PORT)"; P_DEF="${P_DEF:-8443}"
while :; do
  ask PORT "Порт HTTPS" "$P_DEF"
  if command -v ss >/dev/null && ss -ltnH "sport = :$PORT" 2>/dev/null | grep -q . \
     && ! (command -v docker >/dev/null && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx adtool); then
    warn "Порт $PORT уже занят другой программой"; P_DEF=$((PORT + 1)); continue
  fi
  break
done
TZ_DEF="$(env_get TZ)"
[ -z "$TZ_DEF" ] && TZ_DEF="$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null)"
ask TZ "Часовой пояс" "${TZ_DEF:-Europe/Moscow}"
F_DEF="$(env_get FIRED_OU)"; ask FIRED_OU "OU для уволенных" "${F_DEF:-Уволенные}"
X_DEF="$(env_get DISABLED_OU)"; ask DISABLED_OU "OU для отключённых" "${X_DEF:-Отключенные}"

EXTRA_USER_ATTRS="$(env_get EXTRA_USER_ATTRS)"
PEOPLE_REQUIRE_ATTRS="$(env_get PEOPLE_REQUIRE_ATTRS)"
LDAP_TLS_VERIFY="$(env_get LDAP_TLS_VERIFY)"; LDAP_TLS_VERIFY="${LDAP_TLS_VERIFY:-false}"
if yesno "Дополнительные параметры (свои атрибуты схемы, проверка сертификата DC)?" N; then
  note "Свои атрибуты как колонки: attr:Подпись,attr2:Подпись2 (пусто — нет)"
  ask EXTRA_USER_ATTRS "EXTRA_USER_ATTRS" "$EXTRA_USER_ATTRS"
  note "«Только люди» требует заполненный хотя бы один атрибут из списка (пусто — не требовать)"
  ask PEOPLE_REQUIRE_ATTRS "PEOPLE_REQUIRE_ATTRS" "$PEOPLE_REQUIRE_ATTRS"
  note "true — проверять сертификат DC (положите корневой сертификат домена в data/ca.pem)"
  ask LDAP_TLS_VERIFY "LDAP_TLS_VERIFY" "$LDAP_TLS_VERIFY"
fi
SESSION_MINUTES="$(env_get SESSION_MINUTES)"; SESSION_MINUTES="${SESSION_MINUTES:-30}"
LDAP_BASE_DN="$(env_get LDAP_BASE_DN)"
LDAP_CA_FILE="$(env_get LDAP_CA_FILE)"; LDAP_CA_FILE="${LDAP_CA_FILE:-/data/ca.pem}"

# ---------------------------------------------------------------- 6. запись .env
step "6. Сохраняю настройки"
OLD_HOST="$(env_get PUBLIC_HOST)"
if [ -f .env ]; then cp .env ".env.bak.$(date +%F-%H%M%S)"; note "старый .env сохранён в .env.bak.*"; fi
cat > .env <<EOF
# ADTool Web — создано ./setup.sh $(date '+%F %T'). Описание всех параметров — .env.example
ORG_NAME=$ORG_NAME
LDAP_SERVER=$LDAP_SERVER
LDAP_DOMAIN=$LDAP_DOMAIN
LDAP_BASE_DN=$LDAP_BASE_DN
LDAP_USE_SSL=$LDAP_USE_SSL
LDAP_PORT=$LDAP_PORT
LDAP_TLS_VERIFY=$LDAP_TLS_VERIFY
LDAP_CA_FILE=$LDAP_CA_FILE
ALLOWED_GROUP=$ALLOWED_GROUP
SESSION_MINUTES=$SESSION_MINUTES
PUBLIC_HOST=$PUBLIC_HOST
PORT=$PORT
TZ=$TZ
FIRED_OU=$FIRED_OU
DISABLED_OU=$DISABLED_OU
EXTRA_USER_ATTRS=$EXTRA_USER_ATTRS
PEOPLE_REQUIRE_ATTRS=$PEOPLE_REQUIRE_ATTRS
EOF
chmod 600 .env
ok ".env записан"
mkdir -p data
if [ -f data/cert.pem ] && [ -n "$OLD_HOST" ] && [ "$OLD_HOST" != "$PUBLIC_HOST" ]; then
  if yesno "Адрес сменился ($OLD_HOST → $PUBLIC_HOST). Выпустить новый сертификат?" Y; then
    rm -f data/cert.pem data/key.pem; ok "сертификат будет создан заново при запуске"
  fi
fi

# ---------------------------------------------------------------- 7. что сделать в AD
step "7. Что подготовить в Active Directory"
echo "  Выполните на контроллере домена (PowerShell от администратора домена), если ещё не сделано:"
echo
[ -n "$ALLOWED_GROUP" ] && echo "  New-ADGroup -Name '$ALLOWED_GROUP' -GroupScope Global -GroupCategory Security; Add-ADGroupMember '$ALLOWED_GROUP' -Members \$env:USERNAME"
[[ "$FIRED_OU" != OU=* ]] && echo "  New-ADOrganizationalUnit -Name '$FIRED_OU'"
[[ "$DISABLED_OU" != OU=* ]] && echo "  New-ADOrganizationalUnit -Name '$DISABLED_OU'"
echo
note "Через GUI: «Пользователи и компьютеры AD» → правый клик по домену → Создать → Группа / Подразделение."
note "Чтобы работали «Кто в системе», MAC и запуск репликации — tools/ADTool-Firewall-GPO.ps1 -SourceIP $PUBLIC_HOST"

# ---------------------------------------------------------------- 8. запуск
step "8. Запуск"
if [ "$DRY" = 1 ]; then note "(режим проверки мастера — запуск пропущен)"; exit 0; fi
if yesno "Собрать и запустить сейчас? (первый раз — 2–3 минуты)" Y; then
  $COMPOSE up -d --build || { bad "Сборка не удалась — смотрите вывод выше"; exit 1; }
  echo -n "  Жду запуска"
  for _ in $(seq 1 30); do port_open 127.0.0.1 "$PORT" && break; echo -n "."; sleep 2; done; echo
  if port_open 127.0.0.1 "$PORT"; then
    ok "Готово: ${C_B}https://$PUBLIC_HOST:$PORT${C_0}"
    note "Браузер предупредит о сертификате — «Дополнительно» → «Перейти на сайт»."
    note "Войдите доменной учёткой из группы «${ALLOWED_GROUP:-любой}»."
  else
    bad "Сайт не поднялся. Логи: docker logs --tail 50 adtool"
  fi
else
  note "Запустить позже: $COMPOSE up -d --build"
fi
note "Проверить всё ещё раз: ./setup.sh --check"
