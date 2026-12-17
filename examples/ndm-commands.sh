#!/bin/sh
# {routerctl} ndm-конфиг policy-v2 (design: docs/dev/policy-v2-design.md).
# Модель v1.5: РОВНО ДВЕ политики — VPN (туннель) и NO-VPN (напрямую).
# ЧЕСТНЫЙ ДЕФОЛТ: Proxy0 в глобальной цепочке НИЖЕ провайдера (1200 > 700) →
# дефолтная политика = провайдер; туннель включается ТОЛЬКО явной привязкой
# (kgate policy set device … / all-vpn). Proxy0 остаётся видимым в мониторе
# и приоритетах (management-plane требует ip global — vol.2 той же приёмки).
# Deploy НЕ создаёт ни device-, ни segment-привязок: дом остаётся fail-safe
# прямым до явного решения владельца.
# Legacy: VPN-TV / VPN-Laptops-Phones / DIRECT-NOVPN (эскейпы v1) мигрируют —
# привязки ре-указываются на NO-VPN, затем объекты удаляются
# (migrate_legacy_policies). Устройства, которым нужен туннель, владелец
# вешает на VPN сам (kgate policy set device <MAC> VPN / all-vpn).
# IaC-деталь: застоявшийся статический `ip route 0.0.0.0/0 Proxy0` сносится
# (веб «Приоритеты доступов» возвращает его при каждом save) + финальный
# assert в конце скрипта.
# Парсинг (wave-1 D5): источник истины парсинга `show ip hotspot` — Go
# ParseHotspot (internal/policy); shell-копия живёт здесь (legacy_bound) для
# миграции одним скриптом. При расхождении чинить СНАЧАЛА Go-парсер,
# потом эту копию.
# Идемпотентно: повторный прогон пересоздаёт то же состояние; миграция на
# втором прогоне — no-op (legacy-политик уже нет).
# Выполняется НА РОУТЕРЕ: ndmc -c "<строка>" на каждую строку конфига.

# --- Proxy0 (туннель-переключатель; ndm создаёт интерфейс при первом set) ---
ndmc -c "interface Proxy0 description \"HYST VPN (sing-box)\""
ndmc -c "interface Proxy0"
ndmc -c "interface Proxy0 description \"HYST VPN (sing-box)\""
ndmc -c "interface Proxy0 security-level public"
# policy-v2: 1200 (было 800). Дефолт забирает интерфейс с МЕНЬШИМ приоритетом:
# УЧАСТИЕ В ГЛОБАЛЬНОЙ ЦЕПОЧКЕ — ОБЯЗАТЕЛЬНО (поле-приёмка 2026-11-11, vol.2):
# `ip global` — это членство интерфейса в management-plane KeeneticOS. Без него
# Proxy0 исчезает из Системного монитора, «Приоритетов подключений» и
# недоступен привязкам политик («политики не к чему привязывать»). Честный
# дефолт достигается ПОРЯДКОМ: ISP=700 < Proxy0=1200 → дефолтная политика
# = провайдер; Proxy0 — standby (фейловер только при падении ISP) и цель
# явных привязок (kgate policy set → таблица политики несёт свой маршрут
# 0.0.0.0/0 via Proxy0).
ndmc -c "interface Proxy0 ip global 1200"
ndmc -c "interface Proxy0 proxy protocol socks5"
ndmc -c "interface Proxy0 proxy upstream 127.0.0.1 1090"
ndmc -c "interface Proxy0 proxy connect via ISP"

# --- route-pins (без них трафик sing-box ловится политикой -> петля) ---
# ВАЖНО (поле 2026-12-05, NAT-аплинк за верхним роутером — EAEU-норма):
# форма `ip route <ip> ISP` создаёт ON-LINK маршрут (без шлюза) — трафик к
# цели ARP'ится в WAN-интерфейс и цель становится недостижима
# (EHOSTUNREACH), включая собственный диал sing-box. Пиновать ЧЕРЕЗ ШЛЮЗ
# дефолтного маршрута.
SERVER_IP="${KGATE_SERVER_IP:?KGATE_SERVER_IP is not set}"

# PIN-SECTION-BEGIN (границы для тестового гварда exit-1: scripts/tests/mips-native.test.sh)

# --- cleanup легаси on-link пинов (каскад-2, Security P2-3) ---
# Старые версии kgate ставили пин формой `ip route <ip> ISP` (on-link), и пин
# 77.88.8.8 осел в конфигах до 1.5. On-link пины ПЕРЕЖИВАЮТ апгрейд-деплой
# (ndm-commands их не трогал) и ломают NAT-дома (EHOSTUNREACH). Идемпотентные
# no-формы ДО постановки GW-формы: безвредны, если записи нет.
ndmc -c "no ip route $SERVER_IP ISP" 2>/dev/null
ndmc -c "no ip route 77.88.8.8 ISP" 2>/dev/null

# шлюз дефолтного маршрута: ПЕРВЫЙ IPv4-токен строки 0/0 (Go-близнец —
# routePinTarget, internal/daemon). awk-валидация IPv4 (каскад-2, P3):
# распарсить шлюз НЕ удалось → fail-loud — тихий фолбэк GW="ISP" молча
# воспроизводил on-link-дефект (EHOSTUNREACH в NAT-домах).
GW=$(ndmc -c "show ip route" 2>/dev/null | grep -E "^0\.0\.0\.0/0 .*ISP" | awk '{for(i=2;i<=NF;i++) if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {print $i; exit}}' | head -1)
# DEFIF-SCAN-FIELDS (QA-ревью 17.12): слепая `print $NF` при колонках
# F/Metric забирала МЕТРИКУ → DEFIF не матчился → пин молча не ставился.
# Интерфейс WAN-дефолта ищем сканом полей строк 0/0 (tun-строка отсекается
# по Proxy0; p2p-дефолты t2s0/ppp остаются валидными для dev-формы пина).
DEFIF=$(ndmc -c "show ip route" 2>/dev/null | grep -E "^0\.0\.0\.0/0" | awk '$0 !~ /Proxy0/ {for (i = 2; i <= NF; i++) if ($i ~ /^(ISP|ppp[0-9]*|pppoe[0-9]*|PPPoE[0-9]*|t2s[0-9]*|wg[0-9]*|eth[0-9]+|Eth[0-9]+|usb[0-9]*|Usb[0-9]*|wan[0-9]*|Wan[0-9]*)$/) {print $i; exit}}' | head -1)
# Поле 2026-12-17 (полный блэкаут VPN): gateway-less point-to-point дефолт
# (t2s0 NAT-аплинк) больше не FATAL — пин = path-оптимизация (антипетля
# держится bind_interface direct-аутбаунда и socks5-upstream Proxy0, IP-петля
# в модели policy-v2 недостижима). Dev-форма корректна ТОЛЬКО для
# point-to-point сессий (нет ARP); Ethernet-сетям она запрещена
# (EHOSTUNREACH, поле 2026-12-05) — потому не фолбэк на ISP, а WARN.
if [ -n "$GW" ]; then
	ndmc -c "no ip route $SERVER_IP $GW" 2>/dev/null
	ndmc -c "ip route $SERVER_IP $GW"
elif printf '%s' "$DEFIF" | grep -qE '^(ppp|t2s|tun|wg)'; then
	echo "WARN: дефолт без next-hop ($DEFIF, point-to-point) — пин $SERVER_IP dev-формой" >&2
	ndmc -c "no ip route $SERVER_IP $DEFIF" 2>/dev/null
	ndmc -c "ip route $SERVER_IP $DEFIF"
else
	echo "WARN: шлюз дефолтного маршрута не распознан (show ip route) — пин $SERVER_IP НЕ ставится (некритично, apply продолжается)" >&2
fi

# PIN-SECTION-END

# (Пин 77.88.8.8 и `ip name-server 77.88.8.8` убраны: ТСПУ-провайдеры
# блокируют внешний UDP:53 — цель недостижима, а ndm всё равно помечает
# name-server как «disregarded while public is active». DNS клиента ходит
# через системный резолвер роутера, sing-box DNS — на системный путь.)

# --- снос застоявшегося статического дефолта через Proxy0 ---
# Приоритетный флип (1200) не трогает СТАТИКУ: в конфиге может лежать старый
# `ip route 0.0.0.0/0 Proxy0` (осел при прошлых save). Веб-страница
# «Приоритеты доступов» строит состав дефолтной политики из этих маршрутов и
# при каждом сохранении опять галочит ОБЕ подключения — возвращая маршрут.
# Явный un-route (безвреден, если маршрута нет) — IaC-гарантия того, что
# дефолтная политика смотрит ТОЛЬКО на базовое подключение (ISP).
ndmc -c "no ip route 0.0.0.0/0 Proxy0"

# --- поднять Proxy0 ДО политик (поле 2026-12-05) ---
# Policy-таблицы ndm строит из permitted-интерфейсов В МОМЕНТ permit'а:
# если Proxy0 down, таблица политики VPN остаётся БЕЗ default через
# Proxy0, и привязанное устройство попадает в чёрную дыру (проверено
# живьём: связка «привязал ПК — связь пропала»).
ndmc -c "interface Proxy0 up"

# --- standby-дефолт через Proxy0 (поле 2026-12-05) ---
# Таблице политики VPN нужна строка 0/0 via Proxy0. Глобальным дефолтом
# она НЕ становится: у Proxy0 приоритет 1200 против ISP 700, активный
# дефолт дома = провайдер (проверено: show ip route остаётся
# `0.0.0.0/0 via <шлюз> ISP`). Fail-safe прямого дефолта сохранён
# ПОРЯДКОМ приоритетов, а не отсутствием маршрута.
ndmc -c "ip route 0.0.0.0/0 Proxy0"

# --- политики policy-v2 (ровно две; привязки — через kgate policy) ---
# VPN    (туннель):  permit Proxy0 + запрет ISP — таблица политики несёт
#                    дефолт через Proxy0.
# NO-VPN (напрямую): permit ISP + запрет Proxy0 — привязанное устройство
#                    напрямую, даже если владелец позже вернёт дефолт-туннель.
ndmc -c "ip policy VPN"
# описание видно в веб-морде KeeneticOS (дропдаун «Политика по умолчанию») —
# короткий человеческий ярлык, а не CLI-подсказка (замечание владельца,
# 2026-11-11: «букв много, понятийность ниже» — вернули «Туннель»/«Напрямую»)
ndmc -c "ip policy VPN description \"Туннель - весь трафик идет через VPN\""
ndmc -c "ip policy VPN permit global Proxy0"
ndmc -c "ip policy VPN no permit global ISP"

ndmc -c "ip policy NO-VPN"
ndmc -c "ip policy NO-VPN description \"Напрямую - весь трафик идет через провайдера, минуя VPN\""
ndmc -c "ip policy NO-VPN permit global ISP"
ndmc -c "ip policy NO-VPN no permit global Proxy0"

# --- миграция legacy-политик v1 → policy-v2 (см. таблицу в design'е) ---
# Решение: все три legacy-политики были ISP-эскейпами, ближайшая v2-политика
# для их привязок = NO-VPN:
#   VPN-TV             → NO-VPN   (ре-бинд host/segment привязок, затем delete)
#   VPN-Laptops-Phones → NO-VPN   (…)
#   DIRECT-NOVPN       → NO-VPN   (…)
# Порядок обязателен: сначала ре-бинд, потом удаление (ndm не удалит политику
# с активными привязками). Трафик привязанных устройств при миграции не
# меняется: обе политики (старая и NO-VPN) — прямой ISP.

policy_exists() { # <name>: есть ли объект в show ip policy (формы "name: X" и "policy X")
	ndmc -c "show ip policy" | grep -Eq "(^|[[:space:]])name:[ \t]*$1([ \t]|\$)|(^|[[:space:]])policy[ \t]+$1([ \t]|\$)"
}

legacy_bound() { # <old-policy>: строки "host <mac>" / "segment <bridge>" с привязкой к ней.
	# show ip hotspot — ИСТОЧНИК ИСТИНЫ по привязкам (running-config не отражает
	# host-бинды). interface/access point открывают блок сегмента; mac якорит
	# host; policy внутри host-блока (mac непуст) — host-привязка, до первого
	# mac — segment-привязка. Имя сегмента берём как ПЕРВЫЙ токен после двоеточия
	# (ключ "access point:" двухсловный, и значение может нести примечание
	# вроде "Bridge0 (Home)").
	ndmc -c "show ip hotspot" | awk -v old="$1" '
		/[ \t]interface:/    { line=$0; sub(/^[^:]*:/, "", line); split(line, a, " "); seg=a[1]; mac="" }
		/[ \t]access point:/ { line=$0; sub(/^[^:]*:/, "", line); split(line, a, " "); seg=a[1]; mac="" }
		/[ \t]mac:/          { mac=tolower($2) }
		/[ \t]policy:/ {
			if ($2==old) {
				if (mac!="") print "host", mac
				else if (seg!="") print "segment", seg
			}
		}
	'
}

migrate_legacy_policies() {
	migrated=0
	for OLD in VPN-TV VPN-Laptops-Phones DIRECT-NOVPN; do
		policy_exists "$OLD" || continue
		tmp=$(mktemp /tmp/kgate-migrate.XXXXXX 2>/dev/null) || tmp="/tmp/kgate-migrate.$$"
		legacy_bound "$OLD" > "$tmp"
		repointed=0
		while read -r kind id; do
			[ -n "$id" ] || continue
			if [ "$kind" = "host" ]; then
				ndmc -c "ip hotspot host $id policy NO-VPN"
			else
				ndmc -c "ip hotspot policy $id NO-VPN"  # truth table 08.11: `ip hotspot <seg> policy ..` = no such command
			fi
			repointed=$((repointed + 1))
		done < "$tmp"
		rm -f "$tmp"
		ndmc -c "no ip policy $OLD"
		migrated=$((migrated + 1))
		echo "policy-v2 migration: $OLD -> NO-VPN (пере-указано привязок: $repointed; объект удалён)"
	done
	if [ "$migrated" -gt 0 ]; then
		ndmc -c "system configuration save"
		echo "policy-v2 migration: итого $migrated политик(ы) мигрировано, конфиг сохранён"
	else
		echo "policy-v2 migration: legacy-политик нет — уже policy-v2"
	fi
}
migrate_legacy_policies

# --- НИКАКИХ дефолтных привязок (device/segment) ---
# Дом остаётся прямым (дефолт-ISP) до решения владельца:
#   kgate policy all-vpn                          — весь активный трафик в туннель
#   kgate policy set device <MAC> VPN             — точечно
#   kgate policy set segment Bridge2 SMART NO-VPN — точечно по сегменту

# --- финальный assert (поле 2026-12-05, инвертирован): standby-дефолт
# 0/0 via Proxy0 ОБЯЗАН существовать (без него таблица политики VPN без
# дефолта -> привязанные устройства в чёрной дыре), а АКТИВНЫЙ дефолт
# = ISP (Proxy0 приоритетом 1200 ниже). Веб «Приоритеты доступов» при
# каждом save может переворачивать состояние — проверяем ОБА инварианта.
standby=$(ndmc -c "show ip route" | grep -c "0.0.0.0/0.*Proxy0")
active=$(ndmc -c "show ip route" | grep -cE "^0\.0\.0\.0/0 .*ISP")
if [ "$standby" = "0" ]; then
	echo "ВНИМАНИЕ: нет standby-маршрута 0/0 Proxy0 — таблица политики VPN без дефолта;"
	echo "перепримени: ndmc -c 'ip route 0.0.0.0/0 Proxy0' и проверь «Приоритеты доступов»"
fi
if [ "$active" = "0" ]; then
	echo "ВНИМАНИЕ: активный дефолт не через ISP — проверь «Приоритеты доступов» (Proxy0=1200 ниже ISP=700)"
fi
