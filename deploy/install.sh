#!/bin/sh
# Install selfsync with one command: Debian, Ubuntu, Fedora with systemd.
#
#   curl -fsSL https://raw.githubusercontent.com/Darkildo/selfsync/main/deploy/install.sh \
#     | sudo sh -s -- --domain notes.example.com
#
# Installs the server from the server-X.Y.Z release (checked against SHA256SUMS), the
# systemd units (socket-activated server; verify, backup and sweep timers), Caddy with a
# Let's Encrypt certificate for the domain and the selfsync-admin wrapper for admin
# commands; prints a connect link with a QR code and finally runs selfsync doctor. Run it
# again to update: the data is archived and the previous binary stays next to the new one.
#
# Flags:
#   --domain NAME     server domain (required with Caddy; its DNS already points here)
#   --version X.Y.Z   version (default: the latest server-* release)
#   --no-proxy        no Caddy: you run your own nginx or Caddy
#   --vault NAME      vault for the first link (default: notes)
#   --binary PATH     use this binary instead of downloading one (offline, tests)
#   --units DIR       units from a directory instead of downloading them (default:
#                     deploy/systemd next to the script when run from the repository)
#   --no-start        only put the files in place: no packages, systemctl or link (CI)
#
# SELFSYNC_ROOT: root for the files (tests), / by default.
# SELFSYNC_LANG: language of the messages, en or ru (default: from the locale).
set -eu

REPO=Darkildo/selfsync
ROOT=${SELFSYNC_ROOT:-}
VERSION=""
DOMAIN=""
PROXY=caddy
VAULT=notes
BINARY=""
UNITS=""
START=1

# Язык — как у самого сервера (selfsync_core::lang): SELFSYNC_LANG, иначе локаль.
case "${SELFSYNC_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in
[Rr][Uu] | [Rr][Uu][-_.@]*) RU=1 ;;
*) RU=0 ;;
esac
tr_() { if [ "$RU" = 1 ]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi; }

# say, die: сообщение по-английски и по-русски.
say() { tr_ "$1" "${2-$1}"; }
die() { tr_ "error: $1" "ошибка: ${2-$1}" >&2; exit 1; }

usage() {
	if [ "$RU" = 1 ]; then
		cat <<'EOF'
Установка selfsync одной командой: Debian, Ubuntu, Fedora с systemd.

  curl -fsSL https://raw.githubusercontent.com/Darkildo/selfsync/main/deploy/install.sh \
    | sudo sh -s -- --domain notes.example.com

Ставит сервер из релиза server-X.Y.Z (сверяет SHA256SUMS), юниты systemd (сервер по
сокету, таймеры verify, backup, sweep), Caddy с сертификатом Let's Encrypt для
домена, обёртку selfsync-admin для служебных команд; печатает ссылку подключения с
QR и в конце запускает selfsync doctor. Повторный запуск — обновление: данные
архивируются, прежний бинарь остаётся рядом.

Флаги:
  --domain NAME     домен сервера (обязателен с Caddy; DNS уже указывает сюда)
  --version X.Y.Z   версия (по умолчанию — последний релиз server-*)
  --no-proxy        без Caddy: свой nginx/Caddy, сниппет для него — в выводе
  --vault NAME      vault для первой ссылки (по умолчанию notes)
  --binary PATH     готовый бинарь вместо скачивания (офлайн, тесты)
  --units DIR       юниты из каталога вместо скачивания (по умолчанию — deploy/systemd
                    рядом со скриптом, если он запущен из репозитория)
  --no-start        только разложить файлы: без пакетов, systemctl и ссылки (CI)

SELFSYNC_ROOT — корень для файлов (тесты); по умолчанию /.
SELFSYNC_LANG — язык сообщений, en или ru (по умолчанию — по локали).
EOF
	else
		cat <<'EOF'
Install selfsync with one command: Debian, Ubuntu, Fedora with systemd.

  curl -fsSL https://raw.githubusercontent.com/Darkildo/selfsync/main/deploy/install.sh \
    | sudo sh -s -- --domain notes.example.com

Installs the server from the server-X.Y.Z release (checked against SHA256SUMS), the
systemd units (socket-activated server; verify, backup and sweep timers), Caddy with a
Let's Encrypt certificate for the domain and the selfsync-admin wrapper for admin
commands; prints a connect link with a QR code and finally runs selfsync doctor. Run it
again to update: the data is archived and the previous binary stays next to the new one.

Flags:
  --domain NAME     server domain (required with Caddy; its DNS already points here)
  --version X.Y.Z   version (default: the latest server-* release)
  --no-proxy        no Caddy: you run your own nginx or Caddy
  --vault NAME      vault for the first link (default: notes)
  --binary PATH     use this binary instead of downloading one (offline, tests)
  --units DIR       units from a directory instead of downloading them (default:
                    deploy/systemd next to the script when run from the repository)
  --no-start        only put the files in place: no packages, systemctl or link (CI)

SELFSYNC_ROOT: root for the files (tests), / by default.
SELFSYNC_LANG: language of the messages, en or ru (default: from the locale).
EOF
	fi
}

while [ $# -gt 0 ]; do
	case "$1" in
	--domain) DOMAIN=${2:?}; shift 2 ;;
	--version) VERSION=${2:?}; shift 2 ;;
	--no-proxy) PROXY=none; shift ;;
	--vault) VAULT=${2:?}; shift 2 ;;
	--binary) BINARY=${2:?}; shift 2 ;;
	--units) UNITS=${2:?}; shift 2 ;;
	--no-start) START=0; shift ;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown flag: $1 (see --help)" "неизвестный флаг: $1 (см. --help)" ;;
	esac
done

if [ "$PROXY" = caddy ] && [ -z "$DOMAIN" ]; then
	die "--domain notes.example.com is required (or --no-proxy to use your own proxy)" \
		"нужен --domain notes.example.com (или --no-proxy для своего прокси)"
fi
case "$VAULT" in *[!a-z0-9-]* | "") die "the vault name must match [a-z0-9-]" "имя vault'а — [a-z0-9-]" ;; esac
if [ -z "$ROOT" ] && [ "$(id -u)" != 0 ]; then
	die "root is required: sudo sh install.sh …" "нужны права root: sudo sh install.sh …"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fetch() { # URL ФАЙЛ
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 3 -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	else
		die "curl or wget is required" "нужен curl или wget"
	fi
}

# --- бинарь -------------------------------------------------------------------
if [ -n "$BINARY" ]; then
	[ -f "$BINARY" ] || die "no such file: $BINARY" "нет файла $BINARY"
	cp "$BINARY" "$TMP/selfsync"
	[ -n "$VERSION" ] || VERSION=$("$BINARY" --version 2>/dev/null | sed 's/^[^ ]* //')
else
	case "$(uname -m)" in
	x86_64 | amd64) ARCH=x86_64 ;;
	aarch64 | arm64) ARCH=aarch64 ;;
	*) die "architecture $(uname -m) is not supported (x86_64 and aarch64 are)" \
		"архитектура $(uname -m) не поддерживается (есть x86_64 и aarch64)" ;;
	esac
	if [ -z "$VERSION" ]; then
		fetch "https://api.github.com/repos/$REPO/releases?per_page=30" "$TMP/releases.json"
		VERSION=$(grep -o '"tag_name": *"server-[0-9][^"]*"' "$TMP/releases.json" |
			head -n 1 | sed 's/.*"server-\([^"]*\)"/\1/')
		[ -n "$VERSION" ] || die "could not find the latest version: pass --version" \
		"не удалось узнать последнюю версию — укажите --version"
	fi
	f="selfsync-$ARCH-unknown-linux-musl"
	base="https://github.com/$REPO/releases/download/server-$VERSION"
	say "downloading selfsync $VERSION ($ARCH)…" "скачиваю selfsync $VERSION ($ARCH)…"
	fetch "$base/$f" "$TMP/$f"
	fetch "$base/SHA256SUMS" "$TMP/SHA256SUMS"
	(cd "$TMP" && grep "  $f\$" SHA256SUMS | sha256sum -c - >/dev/null) ||
		die "checksum of $f does not match" "контрольная сумма $f не сошлась"
	mv "$TMP/$f" "$TMP/selfsync"
fi
chmod 0755 "$TMP/selfsync"
[ -n "$VERSION" ] || die "could not find the version of the binary: pass --version" \
		"не удалось узнать версию бинаря — укажите --version"

# --- юниты --------------------------------------------------------------------
UNIT_FILES="selfsync.socket selfsync.service selfsync-sweep.service selfsync-sweep.timer
selfsync-verify.service selfsync-verify.timer selfsync-backup.service selfsync-backup.timer"
# Запуск из репозитория (sh deploy/install.sh) — юниты рядом; через `curl | sh` —
# с GitHub по тегу версии.
case "$0" in
*install.sh)
	here=$(dirname "$0")
	if [ -z "$UNITS" ] && [ -f "$here/systemd/selfsync.service" ]; then
		UNITS="$here/systemd"
	fi
	;;
esac
mkdir -p "$TMP/units"
for u in $UNIT_FILES; do
	if [ -n "$UNITS" ]; then
		cp "$UNITS/$u" "$TMP/units/$u"
	else
		fetch "https://raw.githubusercontent.com/$REPO/server-$VERSION/deploy/systemd/$u" "$TMP/units/$u"
	fi
done

# --- обновление: остановить и сохранить данные ----------------------------------
BIN="$ROOT/usr/local/bin/selfsync"
DATA="$ROOT/var/lib/private/selfsync"
OLD=""
if [ -x "$BIN" ]; then
	OLD=$("$BIN" --version 2>/dev/null | sed 's/^[^ ]* //' || true)
	say "updating ${OLD:-?} → $VERSION" "обновление ${OLD:-?} → $VERSION"
	if [ "$START" = 1 ]; then
		systemctl stop selfsync.socket selfsync.service selfsync-sweep.timer \
			selfsync-verify.timer selfsync-backup.timer 2>/dev/null || true
	fi
	if [ -d "$DATA" ]; then
		archive="$ROOT/root/selfsync-data-${OLD:-old}-$(date +%Y%m%d-%H%M%S).tgz"
		mkdir -p "$ROOT/root"
		tar -czf "$archive" -C "$DATA" .
		say "data saved to $archive" "данные сохранены в $archive"
	fi
	cp "$BIN" "$BIN-${OLD:-old}"
fi

mkdir -p "$ROOT/usr/local/bin" "$ROOT/etc/systemd/system/selfsync.service.d"
install -m 0755 "$TMP/selfsync" "$BIN"
for u in $UNIT_FILES; do
	install -m 0644 "$TMP/units/$u" "$ROOT/etc/systemd/system/$u"
done

URL=""
[ -n "$DOMAIN" ] && URL="https://$DOMAIN"
# install.conf перезаписывается при каждом запуске; свои настройки — в override.conf
# (systemctl edit selfsync.service), его скрипт не трогает. Прежние версии скрипта
# предлагали править install.conf: если в нём что-то изменено, копия остаётся в /root.
dropin="$ROOT/etc/systemd/system/selfsync.service.d/install.conf"
{
	echo "# Written by deploy/install.sh and overwritten on update."
	echo "# Your own settings: systemctl edit selfsync.service (override.conf)."
	echo "[Service]"
	[ -n "$URL" ] && echo "Environment=SELFSYNC_PUBLIC_URL=$URL"
	[ "$PROXY" = caddy ] && echo "Environment=SELFSYNC_TRUSTED_PROXY=1"
	true
} >"$TMP/install.conf"
if [ -f "$dropin" ] &&
	grep -v -e '^#' -e '^[[:space:]]*$' "$dropin" | grep -vqxF -f "$TMP/install.conf"; then
	mkdir -p "$ROOT/root"
	saved="$ROOT/root/selfsync-install.conf-$(date +%Y%m%d-%H%M%S)"
	cp "$dropin" "$saved"
	say "$dropin had settings of your own; a copy is in $saved." \
		"в $dropin были свои настройки — копия в $saved;"
	say "Move the lines you need: systemctl edit selfsync.service" \
		"перенесите нужные строки: systemctl edit selfsync.service"
fi
cp "$TMP/install.conf" "$dropin"

# Служебные команды от имени сервиса (DynamicUser): права на данные остаются его.
# Окружение берётся у selfsync.service в момент запуска (install.conf, override.conf,
# EnvironmentFile=): doctor и остальные команды видят те же SELFSYNC_*, что сервер.
# Вывод — через cat: systemd-run --pipe с терминалом на stdin/stdout падает в
# непривилегированном LXC.
cat >"$ROOT/usr/local/bin/selfsync-admin" <<'EOF'
#!/bin/sh
# selfsync as the service user: selfsync-admin token list, selfsync-admin verify, …
set -f
unit=selfsync.service
# Environment= systemctl печатает в кавычках shell ("A=b c" "D=\$x"): разбирает eval.
env=$(systemctl show -p Environment --value "$unit" 2>/dev/null) || env=""
# EnvironmentFiles — по строке «путь (ignore_errors=…)»; в обратном порядке, потому
# что ниже каждый вставляется в начало, а порядок важен: поздний файл перекрывает.
files=$(systemctl show -p EnvironmentFiles --value "$unit" 2>/dev/null |
	sed -n '1!G;h;$p') || files=""
set -- /usr/local/bin/selfsync "$@"
n=$#
eval "set -- $env SELFSYNC_LOG=warn \"\$@\""
# Первые $# - n слов — переменные окружения: каждая в свой -E, команда — после них.
i=$(($# - n))
for a; do
	shift
	if [ "$i" -gt 0 ]; then
		set -- "$@" -E "$a"
		i=$((i - 1))
	else
		set -- "$@" "$a"
	fi
done
IFS='
'
for f in $files; do
	set -- -p "EnvironmentFile=-${f% (ignore_errors=*}" "$@"
done
unset IFS
st=$(mktemp)
{ systemd-run --quiet --wait --collect --pipe \
	-p DynamicUser=yes -p User=selfsync -p Group=selfsync \
	-p 'StateDirectory=selfsync selfsync-backups' -p StateDirectoryMode=0700 -p UMask=0077 \
	"$@" </dev/null 2>&1; echo $? >"$st"; } | cat
code=$(cat "$st"); rm -f "$st"
# 238 — EXIT_STATE_DIRECTORY: systemd не подготовил каталоги и не запустил selfsync,
# сам он об этом пишет только в журнал.
if [ "$code" = 238 ]; then
	case "${SELFSYNC_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in
	[Rr][Uu] | [Rr][Uu][-_.@]*) cat >&2 <<'MSG' ;;
ошибка: systemd не смог подготовить /var/lib/selfsync или /var/lib/selfsync-backups.
Диск для бэкапов монтируйте в /var/lib/private/selfsync-backups, с правом записи.
Подробности: journalctl -n 20
MSG
	*) cat >&2 <<'MSG' ;;
error: systemd could not set up /var/lib/selfsync or /var/lib/selfsync-backups.
Mount a backup disk at /var/lib/private/selfsync-backups, writable.
Details: journalctl -n 20
MSG
	esac
fi
exit "$code"
EOF
chmod 0755 "$ROOT/usr/local/bin/selfsync-admin"

# --- Caddy ----------------------------------------------------------------------
caddy_site() {
	cat <<EOF
# selfsync: written by deploy/install.sh
$DOMAIN {
	request_body {
		max_size 17MB
	}

	@selfsync path /v1/* /join/*
	reverse_proxy @selfsync 127.0.0.1:8085 {
		transport http {
			read_timeout 60s
			write_timeout 60s
		}
		flush_interval -1
	}

	respond 404
}
EOF
}

if [ "$PROXY" = caddy ]; then
	if [ "$START" = 1 ] && ! command -v caddy >/dev/null 2>&1; then
		say "installing Caddy…" "ставлю Caddy…"
		if command -v apt-get >/dev/null 2>&1; then
			apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q caddy
		elif command -v dnf >/dev/null 2>&1; then
			dnf install -y -q caddy
		else
			die "cannot install Caddy on this system: install it yourself or use --no-proxy" \
		"не знаю, как поставить Caddy здесь — поставьте его сами или --no-proxy"
		fi
	fi
	conf="$ROOT/etc/caddy/Caddyfile"
	mkdir -p "$ROOT/etc/caddy"
	# Свой Caddyfile не трогаем: заменяется только пустой, наш прежний или
	# стандартный из пакета (раздаёт файлы, без reverse_proxy).
	# Вторая метка — от прежних версий скрипта.
	ours() { grep -q -e 'selfsync: written by deploy/install.sh' -e 'selfsync — записано deploy/install.sh' "$conf"; }
	replaceable() {
		[ ! -s "$conf" ] && return 0
		ours && return 0
		grep -q 'file_server' "$conf" && ! grep -q 'reverse_proxy' "$conf"
	}
	if replaceable; then
		if [ -s "$conf" ] && ! ours; then
			cp "$conf" "$conf.orig"
		fi
		caddy_site >"$conf"
	else
		caddy_site >"$ROOT/etc/caddy/selfsync.caddy"
		say "the Caddyfile is already configured; add this line to it: import selfsync.caddy" \
		"Caddyfile уже настроен — добавьте в него строку: import selfsync.caddy"
	fi
else
	say "no proxy: selfsync listens on 127.0.0.1:8085; set up your own (deploy/nginx, deploy/caddy)" \
		"без прокси: selfsync слушает 127.0.0.1:8085; настройте свой (deploy/nginx, deploy/caddy)"
	say "and take the client address from X-Forwarded-For: run systemctl edit selfsync.service" \
		"и включите адрес клиента из X-Forwarded-For: systemctl edit selfsync.service,"
	say "and add [Service] and Environment=SELFSYNC_TRUSTED_PROXY=1" \
		"в нём [Service] и Environment=SELFSYNC_TRUSTED_PROXY=1"
fi

if [ "$START" = 0 ]; then
	say "files are in place (--no-start): $BIN, units, selfsync-admin" \
		"файлы разложены (--no-start): $BIN, юниты, selfsync-admin"
	exit 0
fi

# --- запуск ----------------------------------------------------------------------
systemctl daemon-reload
systemctl enable --now selfsync.socket selfsync-sweep.timer selfsync-verify.timer selfsync-backup.timer
if [ "$PROXY" = caddy ]; then
	systemctl enable caddy >/dev/null 2>&1 || true
	systemctl reload-or-restart caddy
fi

if [ -z "$OLD" ]; then
	say ""
	say "First device: open the link on it (or scan the QR code with a phone)." \
		"Первое устройство: откройте ссылку на нём (или отсканируйте QR телефоном)."
	if [ -n "$URL" ]; then
		/usr/local/bin/selfsync-admin link --vault "$VAULT" --name "first device" --url "$URL" || true
	else
		/usr/local/bin/selfsync-admin link --vault "$VAULT" --name "first device" \
			--url "https://notes.example.com" || true
		say "(the address in the link is an example: replace it with yours once the proxy is set up)" \
		"(адрес в ссылке — пример: замените на свой, когда настроите прокси)"
	fi
fi

say ""
say "Checking the installation (selfsync-admin doctor):" \
		"Проверка установки (selfsync-admin doctor):"
/usr/local/bin/selfsync-admin doctor || true
say ""
say "selfsync $VERSION is installed. Admin commands: selfsync-admin token list, selfsync-admin link …" \
		"selfsync $VERSION установлен. Служебные команды: selfsync-admin token list, selfsync-admin link …"
