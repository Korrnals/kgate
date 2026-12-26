package daemon

// configgen — генератор sing-box конфига tun-режима (kgate-009, ADR-0002
// п.2/5/14). Скелетом служит ТЕКУЩИЙ конфиг на роутере (шаблон deploy или
// подписочный merge): генератор правит только inbounds и route.rules, всё
// остальное (outbounds, dns, rule_set, experimental/cache_file) сохраняется
// как есть — sniff/cache_file остаются, mixed :1080 остаётся (rollback-хвост
// до фазы L), redirect-in (:1081) в tun-режиме не генерится — tun data-path
// несёт форвард сам (ADR-0002 п.5/7).
//
// Идемпотентность пересборки: артефакты прошлого прогона опознаются по форме
// (tun-инбаунд по type, redirect по type, правила-матрицы по source_ip_cidr)
// и вычищаются перед пересборкой — скелетом может быть и сгенерированный
// ранее конфиг. Все source-constrained правила маршрутизации принадлежат
// генератору; рукописные source_ip_cidr-правила в скелете не поддерживаются.
// OSC K4 (поле 24.12, single-control-plane): то же для dest-семантики —
// посторонние dest-only правила (ip_cidr/dest_ip без source_ip_cidr:
// рукописная правка живого конфига, напр. map Яндекс-подсетей → ru-exit)
// сносятся с ГРОМКОЙ строкой сноса (rebuildRouteRules).
//
// Route-матрица — 5-осевая (ADR-0002 п.14): policy×ipv6×protocols×split×ru.
// Ядро заводит подсеть VPN-сегмента в tun целиком (route-engine kgate-008),
// протокольная и гео-дифференциация — правилами sing-box: source_ip_cidr
// (ВЫДЕЛЕННАЯ relay-гранула 127.0.0.0/8 в голове матрицы — relay-путь входит
// с source 127.0.0.1, политика = первый сегмент ПОРЯДКА ДЕКЛАРАЦИИ
// tun.segments; сегментная гранула — только подсеть сегмента; устройство —
// MAC→IP по ndm host-таблице, /32) × network (tcp/udp; не-завёрнутый
// протокол → direct) × geoip/geosite (ось split; ru-ось — direct|tunnel).
// ICMP правил не имеет: sing-box не маршрутизирует ICMP per-outbound, ICMP
// следует за осью all на уровне ядра.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// Ратифицированные параметры tun data-path (ADR-0002 п.2/5).
const (
	// tunIfaceName — имя tun-интерфейса: ip-rule prio 7900 → таблица 5401
	// → default dev utkg (ADR-0002 п.5, таблица приоритетов).
	tunIfaceName = "utkg"
	// tunInboundTag — маркер tun-инбаунда: пересборка опознаёт свой артефакт
	// по type (см. buildTunSingBoxConfig), тег — для логов/диагностики.
	tunInboundTag = "tun-in"
	// tunInetAddress6 — ULA v6-нога tun, ратифицировано (ADR-0002 п.2/5).
	tunInetAddress6 = "fd5a:1f:5401::1/126"
	// tunInetAddress4 — v4-нога tun: форма /30 вне LAN-диапазонов. ADR-0002
	// ратифицировал только v6-ULA; точное v4-значение — проба M1 (kgate-011):
	// смена = один констант, тесты завязаны на поле.
	tunInetAddress4 = "10.54.1.1/30"
	// tunMTU — MTU рендера по умолчанию (= model.TunDefaultMTU; пин на
	// совпадение — configgen-тест): декларация tun.mtu рендерится из поля,
	// 0/не задано (легаси) — это значение, поведение байт-в-байт.
	tunMTU = model.TunDefaultMTU

	// directOutbound — тег direct-outbound скелета (kgate-константа).
	directOutbound = "direct"
	// redirectInboundType — redirect-инбаунд (:1081): в tun-режиме не
	// генерится (ADR-0002 п.5/7); mixed :1080 остаётся до фазы L.
	redirectInboundType = "redirect"
	// legacyRedirectPort — порт redirect-инбаунда легаси-формы (шаблон deploy
	// и legacySingBoxConfig). redirect-in :1081 — fallback-режим tun-матрицы.
	legacyRedirectPort = 1081

	// RU-класс целей: rule_set-теги скелета (ADR-0002 п.14, ось ru).
	geositeRURuleSet = "geosite-category-ru"
	geoipRURuleSet   = "geoip-ru"

	// relayLoopbackCIDR — источник relay-пути (ADR-0001, ADR-0002 п.8):
	// релей биндится ТОЛЬКО на loopback (relayLoopbackAddr fail-closed), и
	// весь его трафик — LAN-клиенты ndm Proxy0/tun2socks и роутер-локальные
	// потоки — входит в sing-box (mixed :1080) с source 127.0.0.1. ВЛАДЕЛЕЦ
	// семантики relay — ВЫДЕЛЕННАЯ гранула в голове матрицы (tunMatrixRules):
	// источник её политики — ПЕРВЫЙ сегмент ПОРЯДКА ДЕКЛАРАЦИИ tun.segments,
	// не сортировки (каскад DevWave-20.12: клон loopback в каждой сегментной
	// грануле при ≥2 сегментах с разными осями детерминированно отдавал
	// relay первому сегменту ПО СОРТИРОВКЕ ИМЁН — неявная, не
	// задокументированная политика). В /32 оверрайды устройств loopback НЕ
	// входит: sing-box не атрибуцирует relay-трафик устройству (SOCKS несёт
	// только назначение), а loopback в первом /32-правиле перехватил бы весь
	// relay-путь (first match wins).
	relayLoopbackCIDR = "127.0.0.0/8"

	// DNS-TUN (дизайн B, тикет 0a756639): LAN-мост sing-box DNS inbound.
	dnsInboundTag = "dns-in"

	// dnsCacheCapacity — ёмкость кэша dns-блока в детур-режиме (1.14.4:
	// cache_capacity с 1.11.0, <1024 молча игнорируется — 4096 с запасом).
	dnsCacheCapacity = 4096

	// dnsStrategy — стратегия dns-блока в детур-режиме: ipv4_only консистентна
	// с AAAA-фильтром (dns.aaaa: deny — v6-резолв LAN не отдаётся).
	dnsStrategy = "ipv4_only"
)

// tunDeviceInput — резолвнутый per-узловый оверрайд (ADR-0002 п.14): MAC
// устройства решён в IP по ndm host-таблице; оси — EFFECTIVE-значения
// (оверрайд-цепочка устройство → сегмент → дефолт через model.Policies).
type tunDeviceInput struct {
	MAC       string
	IP        string
	Protocols string // all|tcp|udp
	Split     string // geo|off
	RU        string // direct|tunnel
	// RUExit — per-device RU-EXIT v1.18.8 (решение владельца, инцидент
	// 2e7193f4): устройство из opt-in списка subscription.ru_exit.exit_devices,
	// разрешённое в VPN-политику и IP, при ВКЛЮЧЁННОМ режиме (off = правил
	// нет независимо от списка). Гео-ветка /32-гранулы целятся в
	// ExitDevicesTag сегмента вместо сегментной ноги; тега нет (outbound
	// ru-exit недоступен) — гранула в reject (fail-closed, не молча direct).
	RUExit bool
}

// tunSegmentInput — сегмент tun-матрицы с резолвнутыми подсетями. Подсети —
// ПОЛНЫЕ слайсы из единого источника (readIfaceSubnets, каскад P2:
// мультиадресность/PD-делегирование больше не теряются).
type tunSegmentInput struct {
	Name      string   // ndm-имя (Home) — вербальный токен политики
	Iface     string   // мост сегмента (Bridge0) — ключ fail-fast v6-блока
	CIDR4s    []string // v4-подсети (192.168.1.0/24); пусто = не резолвились
	CIDR6s    []string // v6-префиксы (fd72:…/64, без link-local); пусто = не резолвились
	IPv6      string   // effective: tunnel|block (ADR-0002 п.1)
	Protocols string   // all|tcp|udp
	Split     string   // geo|off
	RU        string   // direct|tunnel (применяется при split: geo)
	// RUFailoverTag — RU-FAILOVER v1.18.4 (ru_failover.go): цель флипа
	// RU-geo-правил этой гранулы ("" = OFF — гео-ветка → direct как прежде;
	// непустой тег — гео-ветка целятся в failover-outbound). Ставится тиком
	// из эпизода монитора (валидирован против живого скелета). Устройства
	// наследуют тег сегмента (флип глобален).
	RUFailoverTag, RUDirectTag string // RUDirectTag: direct-ru | reject; пусто = legacy direct
	// ExitDevicesTag — per-device RU-EXIT v1.18.8 (tun_apply, on-ветка):
	// цель гео-ветки устройств с RUExit=true (валидированный тег ru-exit
	// против живого скелета, ruFlipTagFor; "" = ru-exit-ноги нет — RUExit-
	// гранулы в reject, fail-closed). Ставится тиком на ВСЕ сегменты —
	// свойство режима, не сегмента.
	ExitDevicesTag string
	Devices        []tunDeviceInput
}

// buildTunSingBoxConfig строит конфиг tun-режима из скелета. skel — текущий
// конфиг на роутере (источник истины по outbounds/dns/rule_set). mtu —
// декларация tun.mtu (≤0 = дефолт tunMTU). Без сегментов матрицы (легаси) —
// skel байт-в-байт, без перекодирования JSON.
func buildTunSingBoxConfig(skel []byte, segs []tunSegmentInput, mtu int) ([]byte, error) {
	return buildTunSingBoxConfigFull(skel, segs, nil, mtu, "")
}

// finishRenderedConfig — DNS-POISON ИНВАРИАНТ рендер-выхода (hotfix3, поле
// 20.12: dns-секция едет в движковый конфиг из мердж-скелета/подписки МИМО
// yaml-декларации; апстрим 77.88.8.8:853 + SNI dns.yandex.ru при серте
// *.dot.dns.yandex.net = x509 hostname-mismatch каждого обмена = шторм
// health-проб, load 25.61). Санитизация аддендума-4 TL: poison-апстрим
// вырезается из dns.servers, dns.final/ссылки на вырезанный тег
// переназначаются на первый ЧИСТЫЙ апстрим; fail-loud только если вся
// dns-секция ядо (шипить все-ядо = шторм без изменений). Чистый конфиг —
// байт-в-байт no-op. Громкие строки — в stderr демона (S99 редиректит в
// kgate.log — наблюдаемо).
func finishRenderedConfig(b []byte) ([]byte, error) {
	clean, rep, err := policy.SanitizeDNSPoison(b)
	if err != nil {
		return nil, fmt.Errorf("dns-инвариант рендера: %w", err)
	}
	for _, l := range rep.LoudLines() {
		fmt.Fprintf(os.Stderr, "kgate: %s\n", l)
	}
	return clean, nil
}

// buildTunSingBoxConfigFull — генерация с dns-блоком из здоровых апстримов
// (kgate-015 п. 3). dnsUps пуст/nil → dns-секция НЕ трогается вовсе:
//   - секция dns.upstreams пуста (легаси) — поведение байт-в-байт как сегодня;
//   - секция задана, но здоровых нет — fail-current: старый (последний
//     живой) dns-блок продолжает работать, пустой блок никому не помогает.
//
// bridgeHost — валидированный адрес моста ndnproxy→dns-in (Config.DNSBridgeHost):
// bind dns-in и ndm-верб моста живут на одном адресе (ndm отвергает loopback —
// модель/model.DNSBridgeHost). Обязателен в детур-режиме (fail-closed).
//
// COMПРОМИСС СПЕЦЫ (kgate-015 п. 3): sing-box dns обновляется ТОЛЬКО в
// составе полной перегенерации (apply/tunTick-дрейф матрицы/DHCP); отдельного
// рестарта движка ради DNS-здоровья нет — 3с-штраф рестарта хуже несвежего
// dns-блока (решение о применении — tunTick, см. tun_apply.go).
func buildTunSingBoxConfigFull(skel []byte, segs []tunSegmentInput, dnsUps []model.DNSUpstream, mtu int, bridgeHost string) ([]byte, error) {
	return buildTunSingBoxConfigGuarded(skel, segs, dnsUps, mtu, bridgeHost, tunGuardInput{})
}

// buildTunSingBoxConfigGuarded — генерация с anti-loop guard'ом (нога
// route-loop v1.19.x): private-литералы uplink'ов фида пинуются на
// стабильную прямую ногу (bind_interface живой не-VPN интерфейс),
// декларированные пулы throw'ятся перед catch-all ip_is_private→direct.
// Нулевой guard инертен — вывод байт-в-байт как buildTunSingBoxConfigFull.
// K6 24.12: guard-правила (pin/throw) рендерятся назначением через
// route-rule поле ip_cidr + source-маркер 0.0.0.0/0 — поле field-verified
// на 1.14.10/1.14.11/1.15.0-beta.6 (пробы 24.12), а dest_ip не существует
// upstream ни в одной версии (json: unknown field на всех трёх) —
// верси-гейт P1/sbcaps для guard'а снят, полная anti-loop защита на ВСЕХ
// ядрах без легаси-ветки.
// Легаси-путь без сегментов и dns-блоков (ранний возврат) guard'а НЕ
// получает осознанно: там kgate файл не перегенерирует (контракт
// байт-в-байт), а declaration-гейт model требует tun.segments для
// private_throws.
func buildTunSingBoxConfigGuarded(skel []byte, segs []tunSegmentInput, dnsUps []model.DNSUpstream, mtu int, bridgeHost string, guard tunGuardInput) ([]byte, error) {
	if len(segs) == 0 && len(dnsUps) == 0 {
		// легаси-гарантия: вывод байт-в-байт как сегодня — ДЛЯ ЧИСТОГО
		// скелета (санитайзер no-op); poison-скелет санитизируется инвариантом
		return finishRenderedConfig(skel)
	}
	// fail-closed по гранулам: конфиг с пустой подсетью/мостом сегмента
	// маршрутизировал бы молча — отказ до записи
	for _, s := range segs {
		if len(s.CIDR4s) == 0 {
			return nil, fmt.Errorf("tun: сегмент %q без v4-подсети — матрица не собирается (fail-closed)", s.Name)
		}
		if s.Iface == "" {
			return nil, fmt.Errorf("tun: сегмент %q без ndm-id моста — v6 fail-fast и лимиты не строятся", s.Name)
		}
	}
	// cross-check (каскад P2): v4-нога tun не должна пересекаться с подсетью
	// сегмента — коллизия маршрутизировала бы сегмент в собственный tun-адрес;
	// fail-closed до записи конфига (точное значение адреса — проба M1).
	for _, s := range segs {
		for _, c := range s.CIDR4s {
			if overlapsCIDR(tunInetAddress4, c) {
				return nil, fmt.Errorf("tun: сегмент %q: подсеть %s пересекается с v4-ногой tun %s — коллизия, матрица не собирается (fail-closed)", s.Name, c, tunInetAddress4)
			}
		}
	}
	var cfg map[string]any
	if err := json.Unmarshal(skel, &cfg); err != nil {
		return nil, fmt.Errorf("скелет sing-box конфига: %w", err)
	}
	// путь туннеля — route.final скелета (hy2-out статично; sub-proxy в
	// подписочном merge): генератор не хардкодит тег туннеля
	tunnelTag := "hy2-out"
	route, _ := cfg["route"].(map[string]any)
	if route != nil {
		if f, ok := route["final"].(string); ok && f != "" {
			tunnelTag = f
		}
	}
	// geo rule_set'ы скелета нужны ТОЛЬКО при geo-гранулах (каскад P2):
	// конфиг, где все гранулы split:off / ru:tunnel, geo-правил не генерит —
	// требовать rule_set было бы ложным fail-closed
	if matrixNeedsGeoRuleSets(segs) {
		if err := verifyRuleSets(route, []string{geositeRURuleSet, geoipRURuleSet}); err != nil {
			return nil, err
		}
	}
	// ---- anti-loop guard (нога route-loop v1.19.x, см. секцию guard'а ниже) ----
	uplinks := privateLiteralUplinks(cfg)
	// канонизация декларации (defense-in-depth: Validate нормализацию не
	// делал, а host-форма 10.54.1.5/30 и сетевая обязаны сойтись в один
	// дест-лист; кривая форма, дожившая до рендера, = fail-closed генерации)
	throwsIn := make([]string, 0, len(guard.PrivateThrows))
	for _, p := range guard.PrivateThrows {
		_, netp, err := net.ParseCIDR(strings.TrimSpace(p))
		if err != nil {
			return nil, fmt.Errorf("tun: private_throws: %q — не CIDR (model.Validate обязан отклонять до рендера; defense-in-depth, fail-closed)", p)
		}
		throwsIn = append(throwsIn, netp.String())
	}
	for _, p := range throwsIn {
		for _, s := range segs {
			for _, c := range s.CIDR4s {
				if overlapsCIDR(p, c) {
					return nil, fmt.Errorf("tun: private_throws: пул %q пересекается с подсетью сегмента %q (%s) — throw съел бы гранулы матрицы этого сегмента (fail-closed, до записи)", p, s.Name, c)
				}
			}
		}
	}
	pinIface := guard.UplinkIface
	if len(uplinks) == 0 {
		pinIface = "" // пустой set — только снятие артефактов прошлого рендера
	}
	augmentUplinkPins(cfg, pinIface, uplinks, hasPrivateCatchAll(cfg))
	throws := guardThrowPools(throwsIn, uplinks, pinIface)

	var drift []string // громкие строки сноса посторонних dest-only правил
	if len(segs) > 0 {
		cfg["inbounds"] = rebuildInbounds(cfg["inbounds"], mtu)
		rules, d, err := rebuildRouteRules(route, segs, tunnelTag)
		if err != nil {
			return nil, err
		}
		drift = d
		// guard-блок вставляется строго перед catch-all ip_is_private (он в
		// ДО-гео базе, раньше матрицы — first match wins; иначе правило
		// мертво). Артефакты прошлого рендера помечены source_ip_cidr —
		// вычищены той же ногой чистки в rebuildRouteRules.
		rules, _, _ = guardPrivateCatchAll(rules, throws, uplinks, pinIface)
		if route == nil {
			route = map[string]any{}
		}
		route["rules"] = rules
		cfg["route"] = route
	}
	if len(dnsUps) > 0 {
		if err := rebuildDNSBlock(cfg, dnsUps, tunnelTag, bridgeHost); err != nil {
			return nil, err
		}
	}

	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("рендер конфига: %w", err)
	}
	// громкие строки сноса — ТОЛЬКО после сборки кандидата (строка = факт
	// сноса в рендере; паттерн громких строк finishRenderedConfig: stderr
	// демона — S99 редиректит в kgate.log, CLI apply/deploy видят в своём
	// выводе)
	for _, l := range drift {
		fmt.Fprintf(os.Stderr, "kgate: %s\n", l)
	}
	return finishRenderedConfig(append(out, '\n'))
}

// ---- dns-блок sing-box из здоровых апстримов (kgate-015 п. 3) ----

// singboxDNSType — proto декларации → type dns-сервера sing-box (формат
// движка на роутере, sing-box 1.14: udp|tls|https; dot/doh — TLS-транспорт).
func singboxDNSType(proto string) string {
	switch proto {
	case model.DNSProtoDOT:
		return "tls"
	case model.DNSProtoDOH:
		return "https"
	default:
		return "udp"
	}
}

// dnsTLSBlock — tls-опции dot/doh-сервера: server_name из sni (пусто =
// host). SPKI-пин рендерится полем `certificate_public_key_sha256`:
// sing-box НЕ имеет certificate_public_key_pin (M1 field-verified 16.12 на
// пине 1.14.4 — строгий json decode отверг старое имя; 20.12 повторено
// check'ом 1.14.10: тот же unknown field; по исходнику тега v1.14.4
// поле с 1.12 носит имя sha256), семантика trust-on-pin совпадает с
// dnsprobe.spkiVerifier байт-в-байт: InsecureSkipVerify + VerifyPeerCertificate
// = sha256(SPKI листового сертификата) — ровно значение, что валидирует
// model.spkiRE. Пин применим в обоих режимах (у sing-box CA-цепочка ТСПУ
// тоже не валидна). insecure всегда false: ПРОД-конфиг.
func dnsTLSBlock(up model.DNSUpstream, host string) map[string]any {
	sn := up.SNI
	if sn == "" {
		sn = host
	}
	tls := map[string]any{"enabled": true, "insecure": false, "server_name": sn}
	if up.SPKI != "" {
		tls["certificate_public_key_sha256"] = up.SPKI
	}
	return tls
}

// rebuildDNSBlock — замена dns-секции конфига на блок из здоровых апстримов
// (НЕПУСТАЯ секция dns.upstreams = kgate владеет dns-блоком sing-box).
// Приоритет proto: dot/doh > udp (отдельной TCP-оси нет — TCP-транспорт
// живёт в DoT; компромисс ратифицирован спекой kgate-015); внутри proto —
// priority desc, порядок декларации. Теги kgate-up-N детерминированы
// (одинаковый вход → одинаковый конфиг). doh «формат dnsm» — дефолт
// sing-box, поле path из URL; default_domain_resolver перекидывается на
// итоговый final (иначе остался бы dangling-тег старого сервера и check
// отверг бы конфиг). Если точная схема dns-серверов tls/https движком не
// принята — applyGeneratedConfig fail-closed: check отвергает .new, живой
// конфиг не тронут (M1 подтверждает форму).
//
// DNS-TUN (дизайн B, тикет 0a756639): апстрим с detour=tunnel рендерится с
// detour=tunnelTag (запросы идут через туннельный outbound — Dial Fields);
// нетуннельный апстрим (легаси и ноги dns.fallback) — БЕЗ ключа detour
// (plain dialer движка = прямой dial; литерал detour:"direct" = FATAL старта
// sing-box 1.14 — см. dnsDetourOf);
// при хоть одном detour-апстриме включается LAN-мост: direct-inbound dns-in
// (127.0.0.1:DNSInboundPort) + route-правило hijack-dns (правило ОБЯЗАТЕЛЬНО
// и СТРОГО ПЕРВЫМ: dns-in источником имеет ndnproxy 127.0.0.1, а catch-all
// ip_is_private→direct матчит назначение 127.0.0.1 — без опережающего
// hijack DNS-соединение ушло бы direct-ом в самого себя), плюс ключи
// cache_capacity/optimistic/strategy (serve-stale переживает смерть
// апстрима до 3d, ошибки апстрима не кэшируются) и вычистка deprecated
// independent_cache (1.14: семантический конфликт с общим optimistic-кэшем).
// Легаси (все detour="") — байт-в-байт прежняя merge-семантика: kgate
// владеет ТОЛЬКО servers+final, прочие ключи скелета сохраняются.
// rebuildDNSBlock — dns-блок sing-box из декларации (kgate-015 п. 3).
// bridgeHost — адрес моста ndnproxy→dns-in; обязателен при detour-апстримах
// (fail-closed: пустой адрес = отказ генерации до записи конфига).
func rebuildDNSBlock(cfg map[string]any, ups []model.DNSUpstream, tunnelTag string, bridgeHost string) error {
	rank := map[string]int{model.DNSProtoDOT: 0, model.DNSProtoDOH: 1, model.DNSProtoUDP: 2}
	ordered := model.OrderedUpstreams(ups)
	// ДЕКЛАРАЦИЯ ПЕРВИЧНА (v1.18.10, полевой дефект 23.12): синтетические ноги
	// dns.fallback (IsFallbackLeg) всегда ПОСЛЕ декларированных апстримов —
	// dns.final и старшие теги kgate-up-N остаются на декларации, нога не
	// переопределяет первичный путь владельца (прежний чистый proto-rank
	// выводил dot-ногу ПЕРЕД doh-декларацией). Внутри группы — прежний
	// порядок: proto-rank (dot/doh > udp), priority desc, порядок декларации.
	sort.SliceStable(ordered, func(i, j int) bool {
		if li, lj := ordered[i].IsFallbackLeg(), ordered[j].IsFallbackLeg(); li != lj {
			return !li
		}
		return rank[ordered[i].Proto] < rank[ordered[j].Proto]
	})
	servers := make([]any, 0, len(ordered))
	var final string
	for i, up := range ordered {
		tag := fmt.Sprintf("kgate-up-%d", i)
		entry := map[string]any{"type": singboxDNSType(up.Proto), "tag": tag}
		// detour пишем ТОЛЬКО на туннельную ногу: пустая строка dnsDetourOf =
		// direct-путь без ключа detour (plain dialer движка); литерал
		// detour:"direct" = FATAL старта sing-box 1.14 (см. dnsDetourOf).
		if det := dnsDetourOf(up, tunnelTag); det != "" {
			entry["detour"] = det
		}
		switch up.Proto {
		case model.DNSProtoDOT:
			entry["server"] = up.Server
			entry["server_port"] = up.EffPort()
			entry["tls"] = dnsTLSBlock(up, up.Server)
		case model.DNSProtoDOH:
			u, perr := url.Parse(up.Server)
			host := up.Server
			path := ""
			if perr == nil {
				host = u.Hostname()
				path = u.Path
				if p := u.Port(); p != "" {
					if n, cerr := strconv.Atoi(p); cerr == nil {
						entry["server_port"] = n
					}
				}
			}
			entry["server"] = host
			if path != "" && path != "/" {
				entry["path"] = path
			}
			entry["tls"] = dnsTLSBlock(up, host)
		default:
			entry["server"] = up.Server
		}
		servers = append(servers, entry)
		if i == 0 {
			final = tag
		}
	}
	dns, _ := cfg["dns"].(map[string]any)
	if dns == nil {
		dns = map[string]any{}
	}
	dns["servers"] = servers
	dns["final"] = final
	if model.DetourModeOf(ups) {
		if bridgeHost == "" {
			return fmt.Errorf("dns.detour: пуст адрес моста ndnproxy→dns-in (Config.DNSBridgeHost) — генерация отклонена (fail-closed)")
		}
		dns["cache_capacity"] = dnsCacheCapacity
		dns["optimistic"] = true
		dns["strategy"] = dnsStrategy
		delete(dns, "independent_cache") // deprecated 1.14 — в генерённый конфиг не тащим (ресёрч v1.14.4)
		addDNSInbound(cfg, bridgeHost)
		addHijackDNSRule(cfg)
	}
	cfg["dns"] = dns
	if route, ok := cfg["route"].(map[string]any); ok {
		switch ddr := route["default_domain_resolver"].(type) {
		case map[string]any:
			ddr["server"] = final
		case string:
			// строковая форма (тег старого сервера) — приводим к map-форме:
			// dangling-тег заменённого dns-секции недопустим (check отверг бы)
			route["default_domain_resolver"] = map[string]any{"server": final}
		}
	}
	return nil
}

// dnsDetourOf — detour dns-сервера: tunnel → туннельный outbound скелета
// (route.final: hy2-out / sub-proxy); НЕ tunnel → пустая строка = ключ detour
// в entry НЕ пишется (единственная валидная direct-форма sing-box 1.14:
// сервер без detour получает plain dialer — прямой dial по OS-маршрутизации,
// мимо туннеля; при смерти туннеля дефолт роутера падает на WAN — нога
// dot_direct выживает).
//
// ИСТОРИЯ (полевой дефект 23.12, фикс v1.18.10): прежняя форма возвращала
// здесь directOutbound, и entry уезжал в движок с "detour": "direct" —
// синтетическая нога dns.fallback.dot_direct стала первым нетуннельным
// апстримом в детур-декларации поля и вскрыла мину (лежала с kgate-015,
// тот же класс у старого подписочного шаблона — docs/admin/requirements.md):
// sing-box 1.14 инициализирует detour-диалер в transport Start и отвергает
// detour на встроенный пустой direct-outbound — FATAL «detour to an empty
// direct outbound makes no sense» (common/dialer/detour.go). `sing-box check`
// класс НЕ ловит (конструирует box без Start — детур-инициализации нет):
// check→swap→restart проходил гейт и убивал движок на старте, LAN-DNS падал.
// Fail-loud слой против повторного дрейфа — configlint (stray-detour находка
// на нетуннельном сервере).
func dnsDetourOf(up model.DNSUpstream, tunnelTag string) string {
	if up.Detour == model.DNSDetourTunnel {
		return tunnelTag
	}
	return ""
}

// addDNSInbound — LAN-мост: direct-inbound dns-in на адресе роутера (host —
// LAN-адрес из декларации; ndm-верб моста указывает туда же — см.
// model.DNSBridgeHost). Идемпотентно: артефакт прошлого прогона (tag dns-in)
// вычищается, свежий — хвостом (mirage rebuildInbounds). Скелет без inbounds —
// секция создаётся.
func addDNSInbound(cfg map[string]any, host string) {
	ins, _ := cfg["inbounds"].([]any)
	out := make([]any, 0, len(ins)+1)
	for _, in := range ins {
		m, _ := in.(map[string]any)
		if tag, _ := m["tag"].(string); tag == dnsInboundTag {
			continue
		}
		out = append(out, in)
	}
	cfg["inbounds"] = append(out, map[string]any{
		"type":        "direct",
		"tag":         dnsInboundTag,
		"listen":      host,
		"listen_port": model.DNSInboundPort,
	})
}

// addHijackDNSRule — route-правило hijack-dns для dns-in, СТРОГО ПЕРВЫМ
// (см. rebuildDNSBlock: назначение 127.0.0.1 ловится catch-all
// ip_is_private→direct — опережение обязательно). Идемпотентно: прошлый
// артефакт (правило с inbound dns-in) вычищается. Скелет без route/rules —
// секции создаются.
func addHijackDNSRule(cfg map[string]any) {
	route, _ := cfg["route"].(map[string]any)
	if route == nil {
		route = map[string]any{}
	}
	rules, _ := route["rules"].([]any)
	cleaned := make([]any, 0, len(rules)+1)
	for _, r := range rules {
		m, _ := r.(map[string]any)
		if ruleTouchesInbound(m, dnsInboundTag) {
			continue
		}
		cleaned = append(cleaned, r)
	}
	route["rules"] = append([]any{map[string]any{"inbound": dnsInboundTag, "action": "hijack-dns"}}, cleaned...)
	cfg["route"] = route
}

// ruleTouchesInbound — правило адресует инбаунд (sing-box 1.14: inbound —
// Listable[string]; генерённый артефакт — строка, список читается
// оборонительно для чужих конфигов).
func ruleTouchesInbound(rule map[string]any, tag string) bool {
	switch v := rule["inbound"].(type) {
	case string:
		return v == tag
	case []any:
		for _, s := range v {
			if s, _ := s.(string); s == tag {
				return true
			}
		}
	}
	return false
}

// rebuildInbounds — inbounds tun-режима: убираются redirect-in (:1081) и
// артефакт прошлого прогона (tun-инбаунд по type); mixed :1080 и прочие
// инбаунды сохраняются, tun добавляется хвостом. mtu — декларация tun.mtu
// (поле 16.12: MTU 9000 — эксперимент на Ultra arm64); ≤0 = дефолт tunMTU —
// легаси-рендер байт-в-байт как сегодня.
func rebuildInbounds(v any, mtu int) []any {
	if mtu <= 0 {
		mtu = tunMTU
	}
	var out []any
	if arr, ok := v.([]any); ok {
		for _, in := range arr {
			m, _ := in.(map[string]any)
			t, _ := m["type"].(string)
			if t == redirectInboundType || t == "tun" {
				continue
			}
			out = append(out, in)
		}
	}
	return append(out, map[string]any{
		"type":           "tun",
		"tag":            tunInboundTag,
		"interface_name": tunIfaceName,
		"address":        []string{tunInetAddress4, tunInetAddress6}, // sing-box 1.12+: address-список объединяет v4/v6 (легаси inet4/inet6_address удалены 1.12 — M1 field-verified 16.12 на 1.14.4)
		"mtu":            mtu,
		"auto_route":     false, // ратифицировано: маршрутизацию v4+v6 ведёт супервизор (ADR-0002 п.5)
	})
}

// ruleSetDiskProbe — сеам дисковой проверки rule_set (прод: os.Stat; тесты
// подменяют — файлы /opt/etc/sing-box/rulesets существуют только на роутере).
// Возвращает размер файла (0 = пустой) или ошибку.
var ruleSetDiskProbe = prodRuleSetDiskProbe

func prodRuleSetDiskProbe(path string) (int64, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// verifyRuleSets — geo-правила матрицы ссылаются на rule_set-теги скелета;
// недостающий тег валит sing-box на старте — отказ до записи конфига.
//
// ДИСКОВАЯ НОГА (ночной инцидент 20.12, тикет eb5fe082): sing-box с
// отсутствующим/пустым .srs файлом СТАРТУЕТ — правило матчит ничего, и
// трафик молча уходит не туда (ya.ru проваливался в туннель). Поэтому
// помимо тегов проверяется каждый type=local rule_set НА ДИСКЕ: путь из
// declaration скелета обязан существовать и быть непустым. Хэш-сверки нет:
// источника хэшей (.srs едет в payload без манифеста) рядом с демоном нет —
// байт-в-байт равенство гарантирует деплой (cmp против /tmp/px, fail-loud).
func verifyRuleSets(route map[string]any, need []string) error {
	if route == nil {
		return fmt.Errorf("скелет без секции route — geo-матрица не собирается")
	}
	arr, _ := route["rule_set"].([]any)
	have := map[string]bool{}
	for _, rs := range arr {
		m, _ := rs.(map[string]any)
		tag, _ := m["tag"].(string)
		have[tag] = true
	}
	for _, n := range need {
		if !have[n] {
			return fmt.Errorf("в скелете нет rule_set %q — geo-правила матрицы не собираются (нужны %v)", n, need)
		}
	}
	// файлы на диске: каждый local-рулесет скелета (не только need —
	// sing-box грузит ВСЕ declaration'ы секции rule_set)
	for _, rs := range arr {
		m, _ := rs.(map[string]any)
		typ, _ := m["type"].(string)
		if typ != "local" {
			continue // remote/url-рулесеты и объявления без type (тест-фикстуры) — не наша нога
		}
		tag, _ := m["tag"].(string)
		path, _ := m["path"].(string)
		if path == "" {
			return fmt.Errorf("rule_set %q: local-объявление без path — файл не проверить (fail-closed)", tag)
		}
		size, err := ruleSetDiskProbe(path)
		if err != nil {
			return fmt.Errorf("rule_set %q: файл %s не читается (%v) — geo-матрица не собирается: sing-box со отсутствующим rule_set стартует и маршрутизирует молча мимо правила (fail-closed, тикет eb5fe082)", tag, path, err)
		}
		if size <= 0 {
			return fmt.Errorf("rule_set %q: файл %s пуст (0 байт) — правило матчило бы ничего (fail-closed, тикет eb5fe082)", tag, path)
		}
	}
	return nil
}

// matrixNeedsGeoRuleSets — нужен ли в скелете geo rule_set: хоть одна гранула
// (сегмент или устройство с оверрайдом) со split=geo И ru≠tunnel генерит
// geosite/geoip-правила (форма tunGranuleRules: гео-ветка = default-case).
func matrixNeedsGeoRuleSets(segs []tunSegmentInput) bool {
	geo := func(split, ru string) bool { return split != model.SplitOff && ru != model.RUTunnel }
	for _, s := range segs {
		for _, d := range s.Devices {
			if geo(d.Split, d.RU) {
				return true
			}
		}
		if geo(s.Split, s.RU) {
			return true
		}
	}
	return false
}

// overlapsCIDR — пересекаются ли две CIDR-подсети (для канонических
// префикс-форм верно: при пересечении сетевой адрес меньшей всегда внутри
// большей). Кривая форма трактуется как «не пересекается» — гейт fail-closed
// у вызывающего и так валит конфиг до этой проверки.
func overlapsCIDR(a, b string) bool {
	_, na, err1 := net.ParseCIDR(a)
	_, nb, err2 := net.ParseCIDR(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return na.Contains(nb.IP) || nb.Contains(na.IP)
}

// rebuildRouteRules — правила route: базовые правила скелета (порядок не
// ломать) + блок матрицы. Блок вставляется между ДО-гео базовыми правилами
// (sniff/clash_mode/private — исходный порядок) и гео-суффиксом скелета
// (RU-blocked-media → category-ru → geoip-ru — исходный порядок), т.е. ru-ось
// стоит ДО общего category-ru→direct (ADR-0002 п.14). Матрица обязана стоять
// раньше гео-суффикса: catch-alls split:off / ru:tunnel и правило
// не-завёрнутого протокола (udp→direct) должны бить глобальные гео-правила по
// всем осям (TCP-only сегмент не должен заворачивать UDP-медиа в tun).
// Пересборка идемпотентна: прошлые правила-матрицы (source_ip_cidr) вычищены.
// OSC K4 (поле 24.12): посторонние dest-only правила (ip_cidr/dest_ip БЕЗ
// source_ip_cidr) тоже вычищены — генератор dest-семантику без source-маркера
// не рендерит (guard-формы несут source_ip_cidr 0.0.0.0/0, матрица
// source-only; проверено тестом-инвариантом), значит dest-only в базе — не
// его: ручная правка живого конфига, не декларация. K6 24.12: guard ездит
// через ip_cidr (dest_ip не существует upstream) — ip_cidr у генератора
// бывает ТОЛЬКО в связке с source-маркером 0.0.0.0/0, предикат dest-only
// (без source) не задевает его формы. Снос громкий (строки в
// возврате, печатает вызывающий после успешной сборки кандидата) и
// идемпотентный: после свопа скелет чист — строка замолкает сама. Ручные
// правила владельцу не запрещены, но жить должны в yaml-декларации
// (single-control-plane), не в живом конфиге.
func rebuildRouteRules(route map[string]any, segs []tunSegmentInput, tunnelTag string) ([]any, []string, error) {
	var base []any
	if route != nil {
		base, _ = route["rules"].([]any)
	}
	// артефакты прошлой генерации: только правила с source_ip_cidr (снос
	// молча — чистка СВОИХ артефактов прошлого рендера, часть идемпотентности)
	var cleaned []any
	for _, r := range base {
		m, _ := r.(map[string]any)
		if _, ok := m["source_ip_cidr"]; ok {
			continue
		}
		cleaned = append(cleaned, r)
	}
	// посторонние dest-only правила: ip_cidr/dest_ip без source_ip_cidr
	var drift []string
	var kept []any
	for _, r := range cleaned {
		m, _ := r.(map[string]any)
		_, hasDest := m["ip_cidr"]
		if !hasDest {
			_, hasDest = m["dest_ip"]
		}
		if hasDest {
			drift = append(drift, driftStripLine(m))
			continue
		}
		kept = append(kept, r)
	}
	cleaned = kept
	// split: до первого гео-правила скелета (rule_set-правила — суффикс)
	split := len(cleaned)
	for i, r := range cleaned {
		m, _ := r.(map[string]any)
		if _, ok := m["rule_set"]; ok {
			split = i
			break
		}
	}
	var rules []any
	rules = append(rules, cleaned[:split]...)
	for _, r := range tunMatrixRules(segs, tunnelTag) {
		rules = append(rules, r)
	}
	rules = append(rules, cleaned[split:]...)
	return rules, drift, nil
}

// driftStripLine — громкая строка сноса постороннего dest-only правила:
// dest-список и цель (outbound; без тега — action; нет обоих — «—»).
func driftStripLine(m map[string]any) string {
	cidrs := func(key string) string {
		v, _ := m[key].([]any)
		parts := make([]string, 0, len(v))
		for _, c := range v {
			parts = append(parts, fmt.Sprint(c))
		}
		return strings.Join(parts, ",")
	}
	d := cidrs("ip_cidr")
	if d == "" {
		d = cidrs("dest_ip")
	}
	tag, _ := m["outbound"].(string)
	if tag == "" {
		if a, _ := m["action"].(string); a != "" {
			tag = a
		} else {
			tag = "—"
		}
	}
	return "config drift: снято постороннее правило (dest " + d + " → " + tag + ") — конфиг теперь только из декларации; верни волю декларацией (kgate.yaml: tun.private_throws / dns.hosts / соотв. секция) и kgate deploy — ручные правки живого конфига не переживают рендер"
}

// tunMatrixRules — правила матрицы. ГОЛОВОЙ стоит ВЫДЕЛЕННАЯ relay-гранула
// (127.0.0.0/8 — relay-путь входит с source 127.0.0.1): ВЛАДЕЛЕЦ семантики
// relay — эта гранула, источник политики — ПЕРВЫЙ сегмент ПОРЯДКА ДЕКЛАРАЦИИ
// tun.segments (resolveTunSegments собирает вход в порядке декларации, d.cfg.
// Tun.Segments), НЕ сортировки имён. Каскад DevWave-20.12: прежний клон
// loopback в каждой сегментной грануле при ≥2 сегментах с разными осями
// детерминированно отдавал relay-трафик первому сегменту ПО СОРТИРОВКЕ ИМЁН
// (first match wins) — неявная политика, не задокументированная нигде; теперь
// политика объявлена явно (головная гранула), а сегментные гранулы несут
// ТОЛЬКО свои подсети. Далее per-узловые оверрайды (/32 — СТРОЖЕ сегментных,
// выше по порядку: sing-box — first match wins; loopback в них не входит —
// relay-трафик устройству не атрибуцируется), затем сегментные — ПО ВСЕМ
// подсетям сегмента (каскад P2: ПО ПРАВИЛУ НА КАЖДУЮ подсеть,
// source_ip_cidr = []string{cidr} — функционально эквивалентно полному
// слайсу одним правилом, форма соответствует грануле). Порядок внутри групп
// детерминирован (IP/MASC — дрейф DHCP
// не меняет форму конфига без изменения гранул). Идемпотентность пересборки
// держится на чистке ВСЕХ source_ip_cidr-правил — артефакты прежней формы
// [loopback, подсеть] вычищаются той же ногой (см. rebuildRouteRules).
func tunMatrixRules(segs []tunSegmentInput, tunnelTag string) []map[string]any {
	var rules []map[string]any
	if len(segs) > 0 {
		// владелец политики relay — первый сегмент ПОРЯДКА ДЕКЛАРАЦИИ
		owner := segs[0]
		rules = append(rules, tunGranuleRules([]string{relayLoopbackCIDR}, owner.Protocols, owner.Split, owner.RU, tunnelTag, owner.RUFailoverTag, owner.RUDirectTag)...)
	}
	for _, seg := range sortSegments(segs) {
		for _, dev := range sortDevices(seg.Devices) {
			// per-device RU-EXIT v1.18.8: устройство из opt-in списка
			// перекрывает сегментную RU-ногу на ExitDevicesTag (валидация
			// тега — тик, ruFlipTagFor); маркер есть, а тега нет (on, но
			// outbound ru-exit недоступен) — reject, fail-closed (не молча
			// direct: владелец объявил устройству RU-выход через cloud.ru).
			fo, dr := seg.RUFailoverTag, seg.RUDirectTag
			if dev.RUExit {
				if seg.ExitDevicesTag != "" {
					fo = seg.ExitDevicesTag
				} else {
					fo, dr = "", ruDirectReject
				}
			}
			rules = append(rules, tunGranuleRules([]string{dev.IP + "/32"}, dev.Protocols, dev.Split, dev.RU, tunnelTag, fo, dr)...)
		}
	}
	for _, seg := range sortSegments(segs) {
		for _, cidr := range seg.CIDR4s {
			rules = append(rules, tunGranuleRules([]string{cidr}, seg.Protocols, seg.Split, seg.RU, tunnelTag, seg.RUFailoverTag, seg.RUDirectTag)...)
		}
	}
	return rules
}

// tunGranuleRules — правила одной гранулы (узел /32, сегмент-подсеть или
// ВЫДЕЛЕННАЯ relay-гранула, см. tunMatrixRules), ADR-0002 п.14:
//   - ось protocols: завернутый протокол идёт по split/ru; не-завёрнутый →
//     direct (отдельное network-правило);
//   - ось split=off: гео-правил гранулы нет — всё в tun (в т.ч. RU-класс);
//   - ось split=geo + ru=tunnel: гео-правил гранулы нет — RU-класс идёт
//     обычным hy2-out вместе с foreign;
//   - ось split=geo + ru=direct: geosite-category-ru / geoip-ru → direct
//     (RU-FAILOVER v1.18.4: при непустом ruFOTag — в failover-цель вместо
//     direct, ru_failover.go);
//   - ICMP: правил не генерится — следует за осью all на уровне ядра
//     (sing-box не маршрутизирует ICMP per-outbound).
func tunGranuleRules(srcs []string, protocols, split, ru, tunnelTag, ruFOTag, ruDirectTag string) []map[string]any {
	wrapped := func(network string) map[string]any {
		r := map[string]any{"source_ip_cidr": srcs}
		if protocols != model.ProtocolsAll {
			r["network"] = []string{network}
		}
		r["outbound"] = tunnelTag // split:off и ru:tunnel — всё в tun
		return r
	}
	direct := func(network string) map[string]any {
		return map[string]any{
			"source_ip_cidr": srcs,
			"network":        []string{network},
			"outbound":       directOutbound,
		}
	}
	geo := func(rs string) map[string]any {
		r := map[string]any{"source_ip_cidr": srcs, "rule_set": []string{rs}}
		if protocols != model.ProtocolsAll {
			r["network"] = []string{protocols}
		}
		switch {
		case ruFOTag != "":
			r["outbound"] = ruFOTag // RU-FAILOVER: гео-ветка — в failover-цель
		case ruDirectTag == ruDirectReject:
			r["action"] = "reject" // нет живого интерфейса — честный fail, не дефолтный WAN
		case ruDirectTag != "":
			r["outbound"] = ruDirectTag
		default:
			r["outbound"] = directOutbound
		}
		return r
	}
	geoPair := func() []map[string]any {
		return []map[string]any{geo(geositeRURuleSet), geo(geoipRURuleSet)}
	}
	switch {
	case split == model.SplitOff || ru == model.RUTunnel:
		// гео-правил нет (всё в tun / RU-класс вместе с foreign);
		// не-завёрнутый протокол → direct
		switch protocols {
		case model.ProtocolsTCP:
			return []map[string]any{wrapped("tcp"), direct("udp")}
		case model.ProtocolsUDP:
			return []map[string]any{wrapped("udp"), direct("tcp")}
		default:
			return []map[string]any{wrapped("tcp")} // без network — tcp+udp
		}
	default: // split:geo + ru:direct — ru-ось → direct
		switch protocols {
		case model.ProtocolsTCP:
			return append(geoPair(), direct("udp"))
		case model.ProtocolsUDP:
			return append(geoPair(), direct("tcp"))
		default:
			return geoPair()
		}
	}
}

// ---- anti-loop guard (нога route-loop v1.19.x, петля 866b7a56/81a8ce16) ----

// Петля поля 22–23.12: catch-all скелета ip_is_private→direct резолвится
// ядром через main default, а на поле с поднятым ndm-мостом Proxy0 этот
// default = dev t2s0 (hev-socks5-tunnel → relay :1090 → sing-box). Любое
// назначение из «не-назначенных» приватных пулов (mesh-подсети провайдера,
// tun-пул самого релея) и любой RFC1918-uplink туннельной ноги, не
// приписанный route-pin'у, ре-инжектится обратно в движок = цикл ~20с
// (conntrack 73%, fd-шторм EMFILE, хроника с 22.12).
//
// Разрыв на рендер-слое (скелет — собственность провайдера/подписки,
// пересобирается при каждом refresh; правка шаблона = патч чужого
// артефакта, а не продукт):
//   - не-назначенные приватные пулы → явный throw (action:reject) ПЕРЕД
//     catch-all: честный отказ вместо ре-инъекции (значения — декларация
//     tun.private_throws, среда владельца);
//   - uplink-адреса фида (литеральные private IP в outbounds) →
//     стабильная прямая нога: bind_interface на сам аутбаунд (outer-dial
//     ядром мимо main default) + правило ip_cidr→uplink-direct (тот же
//     bind; K6 — dest_ip не существует upstream, шапка sbcaps.go) для
//     ре-инжекта. Механика — прецедент augmentRUDirectBind
//     (direct-ru: живой не-VPN интерфейс, набор проб, sticky).
//
// Оба артефакта несут source_ip_cidr (= маркер генератора, см. шапку
// файла): идемпотентность пересборки держится той же ногой чистки, что и
// матрица. Позиция вставки — строго перед catch-all: в скелете он стоит
// РАНЬШЕ матрицы, правило после него мертво (first match wins).
//
// ВАЖНО про порядок в скелете: [sniff, clash×2, ip_is_private→direct,
// гео-суффикс] — матрица вставляется ПОСЛЕ catch-all, поэтому сегментные
// /32-гранулы приватные назначения не видят; guard — единственная нога,
// которая лезет в ДО-гео базу.

const (
	// uplinkDirectTag — синтетический direct-outbound с bind_interface на
	// живой не-VPN интерфейс: цель правила для uplink-назначений. Тег не
	// конфликтует с direct-ru (тот живёт по RU-машинерии и может не
	// существовать в RU-off).
	uplinkDirectTag = "uplink-direct"
	// guardAnySource — источник throw/pin-правил: любой v4-источник. Роль
	// двойная: семантика (петля приходит с любых src — relay 127.0.0.1,
	// LAN-клиенты, роутер) и маркер артефакта генератора (чистка по
	// наличию source_ip_cidr). v6-источники не матчатся — на поле пути
	// v6-src→v4-dst нет (NAT64 отсутствует), в6-назначения в пулах
	// намеренно не обслуживаются этой формой.
	guardAnySource = "0.0.0.0/0"
)

// tunGuardInput — вход anti-loop guard'а (route-loop leg). Нулевое значение
// полностью инертно: ни throw, ни pin (легаси golden байт-в-байт).
type tunGuardInput struct {
	// PrivateThrows — пулы из декларации tun.private_throws (model: CIDR,
	// private-пространство). Пусто = набор не заводится без живой uplink-ноги
	// (uplink целивается в пин, в throw идут только utkg-ноги).
	PrivateThrows []string
	// UplinkIface — живой не-VPN интерфейс для прямой ноги uplink
	// (currentRUIface, прецедент direct-ru). Пусто = uplink НЕ пинуется
	// (без iface привязка убила бы туннель сильнее петли; громкая строка
	// в тике, summary «iface:none»).
	UplinkIface string
}

// privateLiteralUplinks — литеральные private-IP в поле server outbounds'ов
// фида (hysteria2/tuic/... ; type direct и синтетика без server — мимо).
// ВСЕ ноды, не только активная: entry_failover/ru-sticky переписывают
// server на живый вход, и target флипа обязан иметь непротиворечивый путь с
// первого пакета (смена входа — худшее окно для петли). Hostname-серверы
// пропускаются: пин hostname'а невозможен без резолва, а bootstrap-пин
// (subscribe.resolve) приводит server к литералу — тогда uplink увидит
// следующий рендер. Возврат — детерминированный CIDR-формой /32-список.
func privateLiteralUplinks(cfg map[string]any) []string {
	var out []string
	obs, _ := cfg["outbounds"].([]any)
	for _, o := range obs {
		m, _ := o.(map[string]any)
		if m == nil {
			continue
		}
		if t, _ := m["type"].(string); t == "direct" || t == "block" {
			continue
		}
		srv, _ := m["server"].(string)
		ip := net.ParseIP(srv)
		if ip == nil || !ip.IsPrivate() {
			continue
		}
		out = append(out, toCIDR(ip))
	}
	sorted := sortedCIDRs(out)
	dedup := make([]string, 0, len(sorted))
	for i, c := range sorted {
		if i > 0 && dedup[i-1] == c { // дубль сервера на нодах (hop-нода) — одна запись
			continue
		}
		dedup = append(dedup, c)
	}
	return dedup
}

// toCIDR — IP-литерал в CIDR-форму полного хоста (ip_cidr/server пин-формы
// sing-box одинаково принимают хост; CIDR — канон для дедупа и теста).
func toCIDR(ip net.IP) string {
	if ip.To4() != nil {
		return ip.String() + "/32"
	}
	return ip.String() + "/128"
}

// augmentUplinkPins — привязка uplink-ноги: bind_interface на каждый
// outbound с private-литералом server (outer-dial идёт наисквозь iface,
// минуя main default = t2s0 — рекурсия ядра туннеля снята) + синтетика
// uplink-direct (цель правила для ре-инжекта). Идемпотентно по содержимому
// (паттерн augmentRUDirectBind); iface пуст → артефакты СНЯТОЙ привязки
// вычищаются (устаревший bind к мёртвому iface хуже отсутствия пина).
// Возвращает число запиненных literal-нод.
// addSynth — синтетический uplink-direct outbound нужен ТОЛЬКО когда есть
// правило-цель (catch-all в скелете найден, см. guardPrivateCatchAll);
// иначе висячий outbound — мусор в генерируемом артефакте (no dead code,
// bind'ы при этом ставятся: они чинят outer-dial независимо от правил).
func augmentUplinkPins(cfg map[string]any, iface string, uplinks []string, addSynth bool) int {
	bound := map[string]bool{}
	for _, c := range uplinks {
		bound[strings.TrimSuffix(c, "/32")] = true
		bound[strings.TrimSuffix(c, "/128")] = true
	}
	pinned := 0
	obs, _ := cfg["outbounds"].([]any)
	var kept []any
	synthDone := false
	for _, o := range obs {
		m, _ := o.(map[string]any)
		if m == nil {
			kept = append(kept, o)
			continue
		}
		if tag, _ := m["tag"].(string); tag == uplinkDirectTag {
			if iface == "" || !addSynth || synthDone {
				continue // артефакт прошлого рендера без iface/цели (или дубль) — снят
			}
			m["bind_interface"] = iface // re-point на живую ногу
			kept = append(kept, m)
			synthDone = true
			continue
		}
		if iface != "" {
			if t, _ := m["type"].(string); t != "direct" && t != "block" {
				srv, _ := m["server"].(string)
				if bound[srv] {
					if m["bind_interface"] != iface {
						m["bind_interface"] = iface
					}
					pinned++
					kept = append(kept, m)
					continue
				}
			}
		}
		// снятие устаревшего bind (uplink исчез из фида / iface упал):
		if t, _ := m["type"].(string); t != "direct" && t != "block" {
			srv, _ := m["server"].(string)
			if ip := net.ParseIP(srv); ip != nil && ip.IsPrivate() {
				delete(m, "bind_interface")
			}
		}
		kept = append(kept, m)
	}
	if iface != "" && len(uplinks) > 0 && addSynth && !synthDone {
		kept = append(kept, map[string]any{
			"type":           "direct",
			"tag":            uplinkDirectTag,
			"bind_interface": iface,
		})
	}
	cfg["outbounds"] = kept
	return pinned
}

// guardThrowPools — итоговый throw-набор: канонизированная декларация +
// собственные ноги utkg (v4/v6 tun-адреса движка: direct-dial в них =
// hairpin utkg → tun-in → та же нога — тот же класс петли). Блок
// включается ТОЛЬКО когда активен (есть declared throws или живой
// uplink-pin) — легаси-рендер публичного uplink остаётся байт-в-байт.
func guardThrowPools(throwsIn, uplinks []string, iface string) []string {
	active := len(throwsIn) > 0 || (len(uplinks) > 0 && iface != "")
	if !active {
		return nil
	}
	set := make([]string, 0, len(throwsIn)+2)
	seen := map[string]bool{}
	add := func(c string) {
		if !seen[c] {
			seen[c] = true
			set = append(set, c)
		}
	}
	for _, p := range throwsIn {
		add(p)
	}
	add(tunSelfLegV4())
	add(tunSelfLegV6())
	return sortedCIDRs(set)
}

// tunSelfLegV4/V6 — utkg-ноги движка в CIDR-форме (константы шапки файла:
// 10.54.1.1/30, fd5a:1f:5401::1/126 — сети, не хосты).
func tunSelfLegV4() string { return maskOf(tunInetAddress4) }
func tunSelfLegV6() string { return maskOf(tunInetAddress6) }

// maskOf — адрес/маска → network/prefix (10.54.1.1/30 → 10.54.1.0/30).
func maskOf(addr string) string {
	ip, netp, err := net.ParseCIDR(addr)
	if err != nil {
		return addr
	}
	_ = ip
	return netp.String()
}

// hasPrivateCatchAll — в скелете есть что перекрывать (правило
// ip_is_private; синтетика uplink-direct нужна только тогда, когда
// найдётся и позиция вставки — иначе цель висела бы без правила).
func hasPrivateCatchAll(cfg map[string]any) bool {
	route, _ := cfg["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	for _, r := range rules {
		m, _ := r.(map[string]any)
		if m == nil {
			continue
		}
		if p, _ := m["ip_is_private"].(bool); p {
			return true
		}
	}
	return false
}

// guardPrivateCatchAll — вставка throw/pin-блоков СТРОГО перед catch-all
// ip_is_private. Нет catch-all или нечего вставлять → rules как есть
// (инертность golden). Возвращает (rules, throwCount, pinCount).
// K6 24.12: назначение обеих форм — ip_cidr (поле field-verified на всех
// ядрах; dest_ip не существует upstream — пробы 24.12, шапка sbcaps.go),
// source-маркер guardAnySource обязателен: без него чистка K4 снесла бы
// свои guard-формы как посторонние dest-only.
func guardPrivateCatchAll(rules []any, throws, uplinks []string, iface string) ([]any, int, int) {
	idx := -1
	for i, r := range rules {
		m, _ := r.(map[string]any)
		if m == nil {
			continue
		}
		if p, _ := m["ip_is_private"].(bool); p {
			idx = i
			break
		}
	}
	if idx < 0 || (len(throws) == 0 && (len(uplinks) == 0 || iface == "")) {
		return rules, 0, 0
	}
	var block []any
	if len(uplinks) > 0 && iface != "" {
		block = append(block, map[string]any{
			"source_ip_cidr": []string{guardAnySource},
			"ip_cidr":        uplinks,
			"outbound":       uplinkDirectTag,
		})
	}
	if len(throws) > 0 {
		block = append(block, map[string]any{
			"source_ip_cidr": []string{guardAnySource},
			"ip_cidr":        throws,
			"action":         "reject",
		})
	}
	out := make([]any, 0, len(rules)+len(block))
	out = append(out, rules[:idx]...)
	out = append(out, block...)
	out = append(out, rules[idx:]...)
	return out, len(throws), len(uplinks)
}

// summarizeTunGuard — loud-счётчик рендера по ОТРЕНДЕРЕННОМУ файлу (один
// источник истины — фактическое содержимое, не намерения): «off» |
// «throw=<N> pin=<M> iface=<if>» | «throw=<N> pin=0 iface:none». Строка
// едет в Status.RouteGuard и в log-once вербу тика; sing-box при этом
// пишет reject каждого ре-инжекта в свой лог — счётчики сходятся по
// conntrack-спаду (приёмка поля). K6 24.12: guard рендерится всегда
// (ip_cidr-форма, верси-гейт снят), «off» остался только честным
// инертным состоянием — нечего guardить (публичный uplink, пулов нет)
// или вход не разбирается; был ещё смысл «ядро без dest_ip» — умер
// вместе с полем. F1-маркеры apply=* (apply-канал) при счётчике не менялись.
func summarizeTunGuard(gen []byte) string {
	var cfg struct {
		Outbounds []struct {
			Tag           string `json:"tag"`
			Type          string `json:"type"`
			Server        string `json:"server"`
			BindInterface string `json:"bind_interface"`
		} `json:"outbounds"`
		Route struct {
			Rules []struct {
				SourceIPCIDR []string `json:"source_ip_cidr"`
				IpCidr       []string `json:"ip_cidr"`
				Outbound     string   `json:"outbound"`
				Action       string   `json:"action"`
			} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(gen, &cfg); err != nil {
		return "off"
	}
	throw, pin, iface, pending := 0, 0, "", 0
	for _, ob := range cfg.Outbounds {
		if ob.Tag == uplinkDirectTag && ob.BindInterface != "" {
			iface = ob.BindInterface
		}
		// private-литерал без пина = pending-нода (iface не разрешён —
		// деградация обязана шуметь, не молчать в «off»)
		if ob.Type != "direct" && ob.Type != "block" && ob.BindInterface == "" {
			if ip := net.ParseIP(ob.Server); ip != nil && ip.IsPrivate() {
				pending++
			}
		}
	}
	for _, r := range cfg.Route.Rules {
		if len(r.SourceIPCIDR) != 1 || r.SourceIPCIDR[0] != guardAnySource {
			continue
		}
		switch {
		case r.Action == "reject":
			throw = len(r.IpCidr)
		case r.Outbound == uplinkDirectTag:
			pin = len(r.IpCidr)
		}
	}
	if throw == 0 && pin == 0 && pending == 0 {
		return "off"
	}
	if iface == "" {
		iface = "none"
	}
	// F1 (карточка bc5e68c3, поле 24.12): голый «pin=0» двузначен и лжёт.
	// Различение причин:
	//   throw=N pin=n/a iface=X         — «нечего pinить»: приватных
	//     литералов в фиде нет вовсе (ни непинутых pending, ни уже
	//     связанных) — pin неприменим, ЧЕСТНОЕ состояние, не дефект;
	//   throw=N pin=0 iface=X pending=K — «пин потребован, но не лег»:
	//     литералы есть, живой iface не разрешён — деградация, pending
	//     шумит;
	//   throw=N pin=M iface=X           — pin лег (M литералов).
	pinWord := strconv.Itoa(pin)
	if pin == 0 && pending == 0 {
		pinWord = "n/a"
	}
	s := "throw=" + strconv.Itoa(throw) + " pin=" + pinWord + " iface=" + iface
	if pending > 0 {
		s += " pending=" + strconv.Itoa(pending)
	}
	return s
}

// ---- резолверы (daemon-глюк генератора; тесты подменяют ndmcFn) ----

// resolveTunSegments собирает резолвнутый вход матрицы: ndm-сегменты,
// подсети (show interface <bridge>), MAC→IP оверрайдов по live host-таблице.
// Возвращает также предупреждения (offline-устройства). Ошибка = fail-closed:
// вызывающий не пишет конфиг и не закладывает цепочки.
func (d *Daemon) resolveTunSegments(tbl policy.Table) ([]tunSegmentInput, []string, error) {
	var segs []tunSegmentInput
	var warns []string
	// ---- per-device RU-EXIT v1.18.8: резолв opt-in списка exit_devices ----
	// Имя (hostname из ndm host-таблицы) → host → политика. Не резолвится в
	// host-таблицу/IP или политика не VPN — ГРОМКАЯ строка с именем, тик не
	// валится (offline/аренда ушла — транзиент, гранула соберётся при
	// появлении; опечатка шумит на каждом тике): молчаливый пропуск класса
	// «владелец думает, что устройство на ru-exit, а оно не на нём» запрещён
	// (решение владельца, инцидент 2e7193f4). Список не пуст, а режим off —
	// резолв и warns идут как есть (гигиена декларации), маркер RUExit
	// гранулы не получает: off = правил нет независимо от списка.
	// v1.18.9 (src-fix, routes_exit.go): пре-пас вынесен в
	// resolveExitDeviceHosts — ЕДИНЫЙ источник с kernel exit-правилами
	// route-engine: условие армирования ip-rule = условие рендера
	// /32-гранулы, путь и рендер согласованы по построению.
	ruExitOn := d.cfg.Subscription.RUExit.Enabled
	exitResolved, exitMAC, warns := resolveExitDeviceHosts(d.cfg, tbl)
	for _, name := range d.cfg.Tun.Segments {
		sp, ok := d.cfg.Policies.SegmentBindings[name]
		if !ok {
			return nil, warns, fmt.Errorf("tun: сегмент %q отсутствует в policies.segments", name)
		}
		if sp.Policy != policy.PolicyVPN {
			return nil, warns, fmt.Errorf("tun: сегмент %q с политикой %q не может жить в tun.segments — только VPN (ADR-0002 п.14)", name, sp.Policy)
		}
		seg, serr := policy.ResolveSegment(tbl, name)
		if serr != nil {
			return nil, warns, fmt.Errorf("tun: %v", serr)
		}
		if seg.Id == "" {
			return nil, warns, fmt.Errorf("tun: у сегмента %q не резолвится ndm-id моста — v6 fail-fast и подсети не строятся", name)
		}
		v4, v6, rerr := d.ifaceSubnets(seg.Id)
		if rerr != nil {
			return nil, warns, fmt.Errorf("tun: подсети %s (%s) не читаются: %v — конфиг и цепочки не применяются", seg.Id, name, rerr)
		}
		if len(v4) == 0 {
			return nil, warns, fmt.Errorf("tun: у сегмента %q (%s) нет активной v4-подсети — конфиг и цепочки не применяются", name, seg.Id)
		}
		s := tunSegmentInput{
			Name:      name,
			Iface:     seg.Id,
			CIDR4s:    sortedCIDRs(v4),
			CIDR6s:    sortedCIDRs(v6),
			IPv6:      d.cfg.Policies.EffectiveIPv6(name),
			Protocols: axisOr(sp.Protocols, model.ProtocolsAll),
			Split:     axisOr(sp.Split, model.SplitGeo),
			RU:        axisOr(sp.RU, model.RUDirect),
		}
		seenIP := map[string]bool{}
		addedMAC := map[string]bool{}
		for _, dev := range d.cfg.Policies.Devices {
			isExit := exitMAC[normMAC(dev.MAC)]
			if !isExit && dev.Protocols == "" && dev.Split == "" && dev.RU == "" {
				continue // без оверрайда узел покрыт сегментной гранулой
			}
			if dev.Policy == policy.PolicyNoVPN || dev.Policy == policy.PolicyNone {
				// NO-VPN — явный эскейп: ndm fwmark prio 100–105 ведёт узел мимо
				// tun, персональная гранула не нужна. "none" — НЕ «исключён из
				// туннеля», а unbind-интент: узел наследует сегментную гранулу
				// (осей у none-декларации быть не может — decodeDevice запрещает
				// none × axes), а ru-exit-гранулу рендерит exit-хвост ниже.
				continue
			}
			h := hostByMAC(tbl, dev.MAC)
			if h == nil || h.IP == "" || net.ParseIP(h.IP) == nil {
				if isExit {
					// устройству из списка нужен /32, а MAC не резолвится:
					// громкая строка уже есть от пре-паса (имя → host) — здесь
					// только продолжаем, гранулу соберёт exit-хвост по имени
					continue
				}
				warns = append(warns, "tun: устройство "+dev.MAC+" не резолвится в IP (offline/аренда ушла) — /32-оверрайд соберётся при появлении в host-таблице")
				continue
			}
			if h.Segment != name {
				continue // устройство живёт в другом сегменте
			}
			if seenIP[h.IP] {
				continue // два MAC на один IP: первое правило приоритетно
			}
			seenIP[h.IP] = true
			addedMAC[normMAC(h.MAC)] = true
			s.Devices = append(s.Devices, tunDeviceInput{
				MAC:       h.MAC,
				IP:        h.IP,
				Protocols: d.cfg.Policies.EffectiveProtocols(dev.MAC, name),
				Split:     d.cfg.Policies.EffectiveSplit(dev.MAC, name),
				RU:        d.cfg.Policies.EffectiveRU(dev.MAC, name),
				RUExit:    isExit && ruExitOn,
			})
		}
		// exit_devices: устройства списка БЕЗ записи в policies.devices (или с
		// пропущенной гранулой) — /32-гранула даже без оверрайдов осей (оси —
		// Effective*); устройство в сегменте вне tun.segments гранулы не
		// получает нигде (громкая строка по имени — в пре-пасе).
		if ruExitOn {
			for _, ed := range exitResolved {
				if ed.Segment != name || addedMAC[normMAC(ed.MAC)] {
					continue // другой сегмент / гранула уже собрана в цикле devices
				}
				if seenIP[ed.IP] {
					// два MAC на один IP (первое правило приоритетно) — но
					// молчаливый пропуск opt-in запрещён: громкая строка с
					// именем (P3-3 ревью слайса), как в пре-пасе
					warns = append(warns, "tun: exit_devices: устройство "+strconv.Quote(ed.Name)+": IP "+ed.IP+" занят другим MAC — ru-exit-гранула пропущена")
					continue
				}
				seenIP[ed.IP] = true
				addedMAC[normMAC(ed.MAC)] = true
				s.Devices = append(s.Devices, tunDeviceInput{
					MAC:       ed.MAC,
					IP:        ed.IP,
					Protocols: d.cfg.Policies.EffectiveProtocols(ed.MAC, name),
					Split:     d.cfg.Policies.EffectiveSplit(ed.MAC, name),
					RU:        d.cfg.Policies.EffectiveRU(ed.MAC, name),
					RUExit:    true,
				})
			}
		}
		segs = append(segs, s)
	}
	return segs, warns, nil
}

// ifaceSubnets — живые подсети интерфейса сегмента (каскад P2: ЕДИНЫЙ
// источник подсетей с route-engine — readIfaceSubnets, `ip addr show`, все
// v4-CIDR + глобальные v6-префиксы). run — seam: прод — sh, тесты — фейк.
func (d *Daemon) ifaceSubnets(iface string) ([]string, []string, error) {
	if d.subnetRunFn != nil {
		return readIfaceSubnets(d.subnetRunFn, ipBinFor(), iface)
	}
	return readIfaceSubnets(sh, ipBinFor(), iface)
}

// sortedCIDRs — детерминированный порядок подсетей (ядро отдаёт в порядке
// появления; сортировка = одинаковый вход → одинаковый конфиг/скрипт).
func sortedCIDRs(list []string) []string {
	out := append([]string(nil), list...)
	sort.Strings(out)
	return out
}

// legacySingBoxConfig — обратная сторона buildTunSingBoxConfig (легаси-путь
// для rollback-скрипта, каскад P1): из ТЕКУЩЕГО (tun-режима) конфига
// возвращается легаси-форма — tun-инбаунд снят, redirect-in (:1081) возвращён
// (его генератор tun-режима убирает; mixed :1080 и прочие сохраняются),
// правила-матрицы (source_ip_cidr) вычищены. Всё прочее (outbounds, dns,
// rule_set, experimental) — как в текущем конфиге.
func legacySingBoxConfig(cur []byte) ([]byte, error) {
	var cfg map[string]any
	if err := json.Unmarshal(cur, &cfg); err != nil {
		return nil, fmt.Errorf("текущий конфиг sing-box: %w", err)
	}
	ins, _ := cfg["inbounds"].([]any)
	out := make([]any, 0, len(ins)+1)
	hasRedirect := false
	for _, in := range ins {
		m, _ := in.(map[string]any)
		t, _ := m["type"].(string)
		if t == "tun" {
			continue // артефакт tun-режима — снимается
		}
		if t == redirectInboundType {
			hasRedirect = true
		}
		out = append(out, in)
	}
	if !hasRedirect {
		out = append(out, map[string]any{
			"type":        redirectInboundType,
			"tag":         "redirect-in",
			"listen":      "0.0.0.0",
			"listen_port": legacyRedirectPort,
		})
	}
	cfg["inbounds"] = out
	if route, ok := cfg["route"].(map[string]any); ok {
		if rules, ok := route["rules"].([]any); ok {
			cleaned := make([]any, 0, len(rules))
			for _, r := range rules {
				m, _ := r.(map[string]any)
				if _, bad := m["source_ip_cidr"]; bad {
					continue // правила-матрицы — артефакт tun-режима
				}
				cleaned = append(cleaned, r)
			}
			route["rules"] = cleaned
		}
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("рендер легаси-конфига: %w", err)
	}
	return finishRenderedConfig(append(b, '\n'))
}

func axisOr(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

func hostByMAC(tbl policy.Table, mac string) *policy.Host {
	mac = strings.ToLower(strings.TrimSpace(mac))
	for i := range tbl.Hosts {
		if tbl.Hosts[i].MAC == mac {
			return &tbl.Hosts[i]
		}
	}
	return nil
}

// hostByName — host по hostname (case-insensitive, как hostByMAC): per-device
// RU-EXIT v1.18.8 адресует устройства ИМЕНАМИ из opt-in списка
// subscription.ru_exit.exit_devices (имя — токен владельца; MAC-формы список
// не принимает — машинный идентификатор, а не имя). nil = имени нет.
func hostByName(tbl policy.Table, name string) *policy.Host {
	name = strings.ToLower(strings.TrimSpace(name))
	for i := range tbl.Hosts {
		if strings.ToLower(strings.TrimSpace(tbl.Hosts[i].Hostname)) == name {
			return &tbl.Hosts[i]
		}
	}
	return nil
}

// normMAC — идентичность MAC в картах резолва (как в deploy-стадии и
// model.deviceByMAC: strings.ToLower(strings.TrimSpace)).
func normMAC(mac string) string { return strings.ToLower(strings.TrimSpace(mac)) }

// exitDevicePolicy — ЭФФЕКТИВНАЯ политика устройства из opt-in списка:
// доктрина владельца 26.12 (карточка 9092bdce) «явное > сегмент > дефолт»
// через policy.ResolveDevicePolicy. Явная VPN/NO-VPN декларация устройства
// старше сегмента; сентинел "none" — это СНЯТИЕ привязки (unbind), устройство
// наследует политику сегмента, где host живёт; у сегмента политики нет —
// возврат "" и вызывающий отказывается громко (дефолтной догадки нет).
//
// U4/k8-G (улика 26.12, чинится здесь): device-ветка возвращала RAW
// декларацию, и явный "none" ЗАТЕНЯЛ сегментную политику — пре-пас ru-exit
// отказывал в грануле с `политика "none"`, тогда как ndm держал host на
// сегментном VPN (set-none 25.12 = наследование). Гранула возвращается
// устройству на ближайшей пересборке конфига по новой логике.
func exitDevicePolicy(p model.Policies, mac, segment string) string {
	dev := ""
	for i := range p.Devices {
		if normMAC(p.Devices[i].MAC) == normMAC(mac) {
			dev = p.Devices[i].Policy
			break
		}
	}
	seg := ""
	if sp, ok := p.SegmentBindings[segment]; ok {
		seg = sp.Policy
	}
	eff, _ := policy.ResolveDevicePolicy(dev, seg)
	return eff
}

// sortSegments/sortDevices — детерминированный порядок гранул (имя сегмента /
// числовой IP): одинаковый вход = одинаковый конфиг (тестируемость, честный
// diff при пересборке на тике).
func sortSegments(segs []tunSegmentInput) []tunSegmentInput {
	out := append([]tunSegmentInput(nil), segs...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func sortDevices(devs []tunDeviceInput) []tunDeviceInput {
	out := append([]tunDeviceInput(nil), devs...)
	sort.Slice(out, func(i, j int) bool { return compareIP(out[i].IP, out[j].IP) < 0 })
	return out
}

func compareIP(a, b string) int {
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	if ia == nil || ib == nil {
		return strings.Compare(a, b)
	}
	return bytes.Compare(ia.To16(), ib.To16())
}
