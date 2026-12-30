package daemon

// tun_apply — тик-вайринг tun data-path (kgate-009, ADR-0002 п.5/6/14):
// пересборка конфига sing-box (route-матрица, per-узловые оверрайды — каждый
// тик: дрейф DHCP-аренды приходит и уходит), перезакладка цепочек
// KILLSWITCH4/6 и рестарт движка на фактически изменившийся конфиг.
// Легаси (tun-секции нет) — no-op: поведение байт-в-байт как сегодня.
//
// Fail-closed: любая ошибка резолва/генерации/check — громкий лог, живой
// конфиг и существующие цепочки не тронуты (частичное применение хуже
// честного отказа). Исключение — kill-цепочки: они ОБСЛУЖИВАЮТСЯ КАЖДЫЙ
// тик (гейт G2 в форме волна-Е E1: сверка фактом — killProbeScript — и
// ремонт при дрейфе; steady-тик read-only) и при отказе apply (маркеры
// KGATE_FAIL, каскад P1) не оставляют конфиг «частично применённым» —
// цепочки независимы от конфига. Независимость усилена E1: флап host-
// таблицы (show ip hotspot под штормом ndm) больше НЕ уводит тик мимо
// обслуживания цепочек — ремонт идёт по кэшированному снимку сегментов
// (поле 28.12: окно незащищённости 40–90с = несколько пропущенных тиков
// вместо ≤1; латч-канон 48c03179: транзиент не выключает
// само-восстановление).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kgate/internal/model"
)

// tunDnsOnlyDiff — конфиг изменился ТОЛЬКО dns-блоком (ген без dns совпал с
// живым файлом): рестарт движка ради dns не оправдан (kgate-015 п. 3).
func tunDnsOnlyDiff(gen, genBase, cur []byte) bool {
	return !bytes.Equal(gen, cur) && bytes.Equal(genBase, cur)
}

// tunTick — один проход reconciler'а tun-режима. Вызывается на старте демона
// (до ensure — конфиг готов ДО спавна движка) и каждый супервизорный тик.
func (d *Daemon) tunTick(logger func(string)) {
	// entry-failover hy2-входа (поле 15.12/16.12) — ДО легаси-early-return:
	// hy2-вход общий для tun- и fallback-режимов, фейловер не привязан к
	// tun-секции. Пустой tun.entry_failover = ноль активности внутри.
	d.entryFailoverTick(logger)
	if len(d.cfg.Tun.Segments) == 0 {
		return // легаси: tun data-path выключен декларацией (downgrade — route-engine)
	}
	// Гигиена лога (волна G нога D G5-1): тик-повторы одних и тех же
	// аномалий идут через щеколду с окном/свёрткой (loudroll.go) — полное
	// звучание на первую эмиссию/смену состояния, далее ≤1 строка на окно.
	// Формы строк и словарь вердиктов не тронуты.
	tbl, err := d.hotspotTable()
	if err != nil {
		d.ksWarnRoll(logger, "tick:hosttbl", "tun: host-таблица недоступна: "+err.Error()+" — конфиг не трогаю; kill-цепочки обслуживаю по снимку")
		d.maintainKillChainsStale(logger)
		return
	}
	d.ksClearWarn("tick:hosttbl") // состояние ушло — эпизод закрыт (ре-арм)
	segs, warns, err := d.resolveTunSegments(tbl)
	// exit_devices-семья (routes_exit.go/configgen.go warns) — главный шумящий
	// контур поля v1.19.6 (1479 строк/400 КБ за окно дрейфа): тот же список
	// на каждый тик звучит одним полным рендером + свёртка «повторено ×M»
	// на окно; пропажа строки (устройство разрешилось) — тихий ре-арм.
	d.ksLoudPass(logger, warns)
	if err != nil {
		d.ksWarnRoll(logger, "tick:resolve", "tun: "+err.Error()+" — конфиг не трогаю; kill-цепочки обслуживаю по снимку")
		d.maintainKillChainsStale(logger)
		return
	}
	d.ksClearWarn("tick:resolve")
	cur, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig)
	if err != nil {
		d.ksWarnRoll(logger, "tick:cfgread", "tun: не читаю текущий sing-box конфиг "+d.cfg.Daemon.SingBoxConfig+": "+err.Error()+" — kill-цепочки обслуживаю по снимку")
		d.maintainKillChainsStale(logger)
		return
	}
	d.ksClearWarn("tick:cfgread")
	// RU-FAILOVER v1.18.4 (ru_failover.go) + per-device RU-EXIT v1.18.8
	// (решение владельца, инцидент 2e7193f4):
	// (1) аугментация — ru-exit outbound из декларации subscription.ru_exit.uri
	// (машинерия полной цели; no-op байт-в-байт при пустой декларации/совпадении);
	// (2) цель флипа — per-device: RU-класс ВСЕХ гранул несёт сегментную ногу
	// direct-ru (провайдер, привязка к живому интерфейсу; мёртв — громкий
	// reject), а opt-in список exit_devices перекрывает её на ru-exit ТОЛЬКО
	// у перечисленных устройств (/32-гранулы, валидация тега против живого
	// скелета ruFlipTagFor — несуществующий тег = check отверг бы конфиг).
	// Прежний LAN-wide продюсер (RUFailoverTag=ru-exit на все сегменты,
	// «правила 8/9» source 192.168.1.0/24) заменён: датацентровый RU-егресс
	// cloud.ru по умолчанию для всего LAN = антифрод-пейволл OTT-подписок
	// при валидной учётке. RUFailoverTag остаётся формой рендера гранулы
	// (тесты/будущие цели), продюсера в тике больше нет.
	// Пустой список = ноль ru-exit-правил при любом режиме (on ≡ off по
	// поверхности правил, outbound рендерится как раньше).
	// P2-блокер: curFile — байты живого файла, снятые ДО аугментации и пина:
	// «изменился ли рендер» сравнивается с ФАЙЛОМ, не с мутированной копией —
	// иначе URI/pin-only смена узла (route ru node beget) скипала посадку
	// нового фронта; Same class: вкл/выкл/смена DNS-BLOCKLIST.
	curFile := cur
	cur = d.augmentRUExitOutbound(cur, logger)
	if d.cfg.Subscription.RUExit.Enabled {
		d.ruPrevEnabled = true
		pinned, pinErr := d.pinRUExitFront(cur, logger)
		exitTag := ""
		if pinErr != nil {
			// отказ выбора фронта бьёт только списочные устройства (их
			// гранулы — reject ниже: ExitDevicesTag не ставится); RU-нога
			// остальных — direct-ru/провайдер, от здоровья ru-exit не зависит
			d.ksWarnOnce(logger, "ru-exit:noselect", "RU-EXIT: FAIL-LOUD: "+pinErr.Error()+" — устройства exit_devices в reject, не ухожу на sub-proxy/NL")
		} else {
			cur = pinned
			exitTag = d.ruFlipTagFor(cur, logger)
		}
		// RU-нога всех гранул — direct-ru (провайдер) или reject, когда живого
		// интерфейса нет (громкая строка в applyRUDirect): матрица владельца
		// «по умолчанию ВСЕ устройства — RU напрямую».
		d.applyRUDirect(logger, &cur, segs)
		if exitTag != "" {
			for i := range segs {
				segs[i].ExitDevicesTag = exitTag
			}
		}
	} else {
		// off — детерминированный direct (решение TL по семантике владельца):
		// сброс перехода ДО любых решений рендера; цель монитора при рендере
		// игнорируется — никакого автоматического увода на ru-exit/sub-proxy,
		// прямой путь мёртв → громкий reject, не молча ru-exit.
		d.ruTransitionOff(logger)
		if d.ruDirectArmed && d.currentRUIface() == "" {
			if d.cfg.Subscription.RUExit.URI != "" {
				d.ksWarnOnce(logger, "ru-direct:dead-uri", "RU-EXIT: прямой путь мёртв — RU в reject, не молча ru-exit; включите auto или ru-node (kgate route ru auto)")
			} else {
				d.ksWarnOnce(logger, "ru-direct:none", "RU-DIRECT: FAIL-LOUD: живого не-VPN интерфейса нет — RU-direct не уходит в дефолтный WAN")
			}
		}
		d.applyRUDirect(logger, &cur, segs)
	}
	// dns-блок (kgate-015): генерируется ТОЛЬКО из healthy-апстримов и ТОЛЬКО
	// в составе полной перегенерации. Пустой healthy (все деградировали/мертвы
	// или проб ещё не было) → nil → dns-секция скелета не тронута (fail-current:
	// последний живой блок продолжает работать).
	dnsUps := d.healthyDNSUpstreams()
	// DNS-FAILOVER (dns_failover.go): смерть туннеля вешала LAN-резолв
	// (detour-апстримы через мёртвый транспорт). ON — dns-блок из direct-
	// апстримов декларации владельца (поля сохраняются), синтетик — только
	// при их отсутствии; OFF — декларация.
	dnsUps = d.dnsUpsForFailover()
	// DNS-BLOCKLIST (dns_blocklist.go): домены из декларации/include-файла,
	// громкие строки применён/снят по факту состояния. Смена состояния —
	// содержательное изменение: dns-only-дефер ниже её не гасит (владельческое
	// намерение обязано доехать до движка этим же тиком).
	bl := d.dnsBlocklistDomains(logger)
	blChanged := d.dnsBlocklistTick(bl, logger)
	// адрес моста ndnproxy→dns-in: один источник истины — host декларации
	// (валидация в Config.Validate на старте демона; невалидный host здесь —
	// fail-closed генерации: конфиг не пишется). Причина НЕ глотается: ветка
	// недостижима при текущем Validate, но при будущем config-reload станет
	// живой — log-once per состояние, восстановление молчит (каскад
	// DevWave-20.12: контракт loud-строки, молча-обобщённый отказ запрещён).
	bridgeHost, err := d.cfg.DNSBridgeHost()
	if err != nil {
		// ключ = класс причины (микро-волна-2 п.5): смена ПРИЧИНЫ внутри
		// эпизода (оператор правил host) обязана логироваться заново, повтор
		// той же — молчит
		d.ksWarnOnce(logger, "bridge-host:"+firstLine(err.Error()),
			"tun: адрес моста ndnproxy→dns-in не разрешён из декларации: "+err.Error())
		bridgeHost = ""
	} else {
		d.ksClearWarnPrefix("bridge-host")
	}
	// Отказ генерации (в т.ч. дисковая нога verifyRuleSets, eb5fe082) НЕ уводит
	// тик мимо обслуживания kill-цепочек и sysctl: они от генерации не зависят,
	// инвариант шапки файла — перезакладка КАЖДЫЙ тик (каскад DevWave-20.12:
	// прежний early-return оставлял strict-kill-switch дрейфовать всё окно
	// отказа — ndm снёс цепочки, трафик шёл мимо kill-switch). Шум — log-once
	// per состояние (персистентная пропажа .srs не штормит строкой каждые ~15с;
	// соседи стоят на ksWarnOnce).
	// DNS-BLOCKLIST: NXDOMAIN-правило в dns.rules (паттерн skel-аугментации,
	// идемпотентно по контенту; OFF — чистка артефактов = снятие).
	cur = d.augmentDNSBlocklist(cur, bl, logger)
	// ANTI-LOOP guard (нога route-loop v1.19.x, петли 866b7a56/81a8ce16):
	// uplink-литералы фида пинуются bind_interface на живой не-VPN интерфейс
	// (ТОТ ЖЕ выбор ноги, что у direct-ru — currentRUIface: refresh едет
	// стартом/монитором, тик читает кэш; iface пуст = пин не едет, только
	// громкая строка в summary), пулы из tun.private_throws режут catch-all
	// ip_is_private→direct строго перед ним.
	guard := tunGuardInput{PrivateThrows: d.cfg.Tun.PrivateThrows, UplinkIface: d.currentRUIface()}
	// K6 24.12: guard рендерится ВСЕГДА (ip_cidr-форма, field-verified на
	// 1.14.10/1.14.11/1.15.0-beta.6; dest_ip не существует upstream) —
	// верси-гейт P1/sbcaps (destIPRules + NoDestIP) снят с пути рендера;
	// сам зонд жив как инфраструктура (sbcaps.go, потребителей нет).
	gen, gerr := buildTunSingBoxConfigGuarded(cur, segs, dnsUps, d.cfg.Tun.MTU, bridgeHost, guard)
	if gerr != nil {
		// ключ = класс причины (микро-волна-2 п.5): причина отказов разная
		// (пропажа .srs, мусор в живом конфиге, коллизия подсетей…) — смена
		// причины внутри эпизода логируется заново, повтор той же молчит
		d.ksWarnOnce(logger, "genfail:"+firstLine(gerr.Error()),
			"tun: генерация конфига не удалась: "+gerr.Error()+" — файл не пишу; kill-цепочки и sysctl обслуживаю ниже")
	} else {
		d.ksClearWarnPrefix("genfail")
		// успешная генерация состоялась: запоминаем (первая за жизнь процесса
		// — dns-only-дефер на ней не действует, см. комментарий у условия ниже)
		firstGen := !d.tunGenSeen.Swap(true)
		// loud-счётчик guard'а (route-loop leg): summary последнего рендера
		// едет в Status.RouteGuard; log-once по СОСТОЯНИЮ (смена iface/пулов
		// = новая верба, повтор = тишина; off — ключ снят). sing-box при
		// этом пишет каждый reject в свой лог — приёмка поля: спад
		// conntrack/fd против базы 866b7a56.
		sum := summarizeTunGuard(gen)
		d.routeGuard.Store(sum)
		if sum != "off" {
			d.ksWarnOnce(logger, "routeguard:"+sum, "tun: anti-loop guard: "+sum+" — re-инъекция приватных назначений в direct перекрыта (петли 866b7a56/81a8ce16)")
		} else {
			d.ksClearWarnPrefix("routeguard")
		}
		if !bytes.Equal(gen, curFile) {
			// Рестарт движка ради ТОЛЬКО dns-блока не делаем (спека kgate-015 п. 3:
			// 3с-штраф рестарта хуже несвежего dns-сервера в sing-box): если без
			// dns-обновления конфиг совпадает с живым — dns-уедет при следующей
			// содержательной перегенерации (дрейф матрицы/DHCP) или деплое.
			// genBase — тот же guard, без dns-блока: иначе dns-only-diff
			// сверка ловила бы guard-дельту как «не только dns» (guard
			// одинаков в gen/genBase — дельта остаётся строго dns)
			genBase, berr := buildTunSingBoxConfigGuarded(cur, segs, nil, d.cfg.Tun.MTU, "", guard)
			// DNS-DEFER НЕ ДЕЙСТВУЕТ НА ПЕРВОЙ ГЕНЕРАЦИИ ЖИЗНИ ПРОЦЕССА (п.1
			// К5-hardening, поле 24.12: doh-декларация не доезжала до живого
			// конфига движка). Конфиг на диске мог остаться от OSC-отката или
			// прошлого демона ДО смены декларации — dns-only-дефер глотал
			// декларационную дельту dns-блока НАВСЕГДА (дальнейшей содержательной
			// перегенерации в тихом доме нет, т.е. сервер из декларации не
			// появлялся). На буте рестарт бесплатен: tunTick идёт ДО ensure —
			// движок спавнится на конфиг с диска, swap ничего не стоит.
			// Mid-run компромисс kgate-015 п.3 (dns-only без рестарта) сохранён.
			if berr == nil && tunDnsOnlyDiff(gen, genBase, curFile) && !blChanged && !firstGen {
				d.ksWarnOnce(logger, "dns-defer", "tun: изменился ТОЛЬКО dns-блок ("+strconv.Itoa(len(dnsUps))+" healthy) — рестарт движка не оправдан, dns-блок уедет при следующей перегенерации")
			} else {
				// дефер разрешён применением: dns-блок уезжает в составе полной
				// перегенерации — повторный dns-only дефер снова громкий (микро-
				// волна-2 п.7: ключ прежде не очищался вовсе)
				d.ksClearWarn("dns-defer")
				// check-отказ НЕ блокирует цепочки ниже: конфиг и цепочки независимы,
				// перезакладка цепочек (гейт G2) обязательна каждый тик
				d.applyGeneratedConfig(gen, logger) // write .new → sing-box check → swap → restart
			}
		} else {
			// конфиг сошёлся (dns-блок доехал, напр. внешним деплоем) — дефер
			// разрешён: ключ жив ровно пока дефер не разрешён
			d.ksClearWarn("dns-defer")
		}
	}
	// цепочки обслуживаются каждый тик (гейт G2, форма волна-Е E1): сверка
	// фактом — полный листинг filter-таблиц (цепочка, гард -o utkg, джуп
	// FORWARD на позиции 1, INPUT-accept, kill-REJECT при strict+WAN) — и
	// ремонт только при расхождении/смене контента. Полевой контур 28.12
	// («KILLSWITCH4 применяется тиком и сносится без единой строки в
	// логе») закрывается порядком: PREЖДЕ unconditional apply ставил
	// цепочки ДО сверки, и внешний снос (rewrite v4-таблицы под штормом
	// ndm) был физически невидим; теперь снос детектируется, озвучивается
	// и чинится тем же тиком. kill-вход слоя (b) — discovery каждый тик
	// (netlink, не ndm): ndm-марки per-device привязок и WAN-интерфейс —
	// живое состояние, меняется в ndm без рестарта демона.
	kill := d.killInput(logger, d.discFor())
	d.tunKsSegs = cloneTunSegs(segs)
	d.tunKsSegsAt = d.entryNow()
	// fresh-резолв: stale-семейство warns снимается (следующий эпизод
	// hotspot-down должен зашуметь заново — log-once per состояние)
	d.ksClearWarn("ks-stale")
	d.ksClearWarn("ks-nosnap")
	d.maintainKillChains(logger, segs, kill)
	// NO-MASQUERADE исключение (v1.18.10 L2, полевое доказательство M1 23.12):
	// ndm маскарадит LAN-src на utkg в 10.54.1.1 — реальный src exit-устройств
	// не доживает до /32-гранул ноги C (RU-egress оставался NL). Исключение
	// вооружается ТЕМ ЖЕ резолвом, что гранулы (Devices[].RUExit из segs —
	// единый resolveExitDeviceHosts), и перезакладывается каждый тик, как
	// kill-цепочки: от исхода генерации конфига не зависит (правила 96/97 и
	// маскарад живут в ядре независимо от того, доехал ли новый конфиг).
	// Контракт и форма — exit_nat.go.
	d.applyExitNat(logger, d.exitNatIPs(logger, segs))
	// sysctl-персистентность (поле 16.12): ядра буферы ≥16MB для окон
	// QUIC/hy2 на пути 76мс RTT — reboot сбрасывает ручные правки /proc,
	// демон переживает их. Идемпотентно: read-before-write, значения УЖЕ
	// ≥ целевых не понижаются; отказ верба — KGATE_FAIL, log-once.
	d.applySysctls(logger, d.shRun)
}

// applyKillChain — прогон kill-скрипта: ERR-префикс sh ИЛИ маркер KGATE_FAIL
// мутирующего верба (каскад P1) — громкий log-once (скрипт доезжает до конца,
// применившееся — применено); восстановление — следующий тик перезакладывает
// цепочки безусловно.
func (d *Daemon) applyKillChain(logger func(string), chain, script string) {
	out := d.shRun(script)
	if iptablesApplyFailed(out) {
		d.ksWarnOnce(logger, "apply:"+chain, "tun: "+chain+" применилась С ОТКАЗАМИ (маркеры/ERR) — "+firstLine(out)+" — повтор на следующем тике")
		return
	}
	d.ksClearWarn("apply:" + chain)
}

// capHashlimit — capability-проба xt_hashlimit (sync.Once на жизнь процесса):
// Entware-iptables на Ultra собран без hashlimit (поле 16.12, probe: «No
// chain/target/match by that name» на -m hashlimit; REJECT/connlimit/TCPMSS
// живы). false = killswitchScript4 пропускает rate-лимиты icmp/tcp — честная
// деградация с маркером в скрипте, DoS-гард несёт connlimit.
func (d *Daemon) capHashlimit(logger func(string)) bool {
	d.ksHLOnce.Do(func() {
		probe := "/opt/sbin/iptables -t filter -N KGHLPROBE 2>/dev/null\n" +
			"/opt/sbin/iptables -t filter -A KGHLPROBE -p tcp -m hashlimit --hashlimit-above 1/second --hashlimit-burst 1 --hashlimit-mode srcip --hashlimit-srcmask 32 --hashlimit-name kg_hl_probe -j ACCEPT || echo KGATE_FAIL:hl\n" +
			"/opt/sbin/iptables -t filter -F KGHLPROBE 2>/dev/null\n" +
			"/opt/sbin/iptables -t filter -X KGHLPROBE 2>/dev/null\n"
		ok := !iptablesApplyFailed(d.shRun(probe))
		d.ksHLok.Store(ok)
		if !ok {
			logger("tun: xt_hashlimit недоступен в Entware-iptables (probe) — rate-лимиты icmp/tcp деградированы, DoS-гард несёт connlimit (log-once, кэш на жизнь процесса)")
		}
	})
	return d.ksHLok.Load()
}

// ---- наблюдаемое обслуживание kill-цепочек (волна-Е E1) ----

// killProbe — комбинированная read-only свёрка обеих filter-таблиц (один
// sh-вызов): биты фактов против desired на этом тике, ЧИТАЕМОСТЬ ПО СЕМЬЯМ
// (фикс-подсрез C1, F-1: нечитаемая v6 — KN-норма с IPv6-off, а не снос
// всего гарда). ok=false по семье — UNKNOWN этой семьи: разрушающий/слепой
// верб по неизвестному не принимается, «зелёный» факт не рапортуется;
// вторая семья обслуживается штатно.
func (d *Daemon) killProbe(kill ksKill, want4, want6 string) (b4, b6 ksFamilyBits, ok4, ok6 bool) {
	out := d.shRun(killProbeScript())
	f4, f6, ok4, ok6 := killProbeFamilies(out)
	// reqKill — обязанность по desired, не по флагу: non-tunnel/v4-пустые
	// сегменты REJECT-ветки не эмитят, требовать их с листа — вечный sig2
	req := kill.Strict && kill.wanOK()
	if ok4 {
		b4 = killParseFamily(f4, ksChain4, kill, req && strings.Contains(want4, "-o "+kill.Wan+" "), want4)
	}
	if ok6 {
		b6 = killParseFamily(f6, ksChain6, kill, req && strings.Contains(want6, "-o "+kill.Wan+" "), want6)
	}
	return b4, b6, ok4, ok6
}

// ksFingerprint — контентdesired обеих цепочек (хэш скриптов): смена
// сегментов/подсетей/kill-входа/xt_hashlimit-капа меняет желаемое состояние
// даже когда существующие цепочки структурно «зелёны» (гарды на месте) —
// по fingerprint применяется полный цикл, в steady — ноль мутаций.
func ksFingerprint(want4, want6 string) string {
	h := sha256.Sum256([]byte(want4 + "\n" + want6))
	return hex.EncodeToString(h[:])
}

// maintainKillChains — один цикл обслуживания: свёрка фактом → (снос/дрейф/
// смена контента) → apply → пост-свёрка. Порядок иерархичен сверке:
// внешний teardown теперь НАБЛЮДАЕМ (loud-строка + факт в статусе), а не
// замазан предварительным apply. Без лестницы ретраев (no-retry-ladder):
// ровно один мутационный цикл на тик, повтор — следующий тик до зелёной
// сигнатуры. Пишется под tickMu (тело tunTick/stale-веток).
//
// Фикс-подсрез C1 (F-1): решения ПО СЕМЬЯМ. Нечитаемая семья (rc≠0 пробы —
// KN-хост без ip6tables, транзиент модуля) = UNKNOWN, не снос: она не
// блокирует read-only тик живой семьи, мутирующих вербов по неизвестному не получает,
// озвучена РОВНО ОДНОЙ строкой на состояние. Зелёность/эпизоды — per-family
// (ksEverGood4/6): снос v4 после зелёного v4 гремит, даже если v6 не жила
// никогда.
func (d *Daemon) maintainKillChains(logger func(string), segs []tunSegmentInput, kill ksKill) {
	want4 := killswitchScript4(segs, kill, d.capHashlimit(logger))
	want6 := killswitchScript6(segs, kill)
	fp := ksFingerprint(want4, want6)
	b4, b6, ok4, ok6 := d.killProbe(kill, want4, want6)
	d.storeKsObserved(b4, b6, ok4, ok6, kill)
	bad4 := ok4 && !b4.good(kill) // читаемая и не зелёная — чиним
	bad6 := ok6 && !b6.good(kill)
	if !bad4 && !bad6 && fp == d.ksFp {
		// steady-state: verified fact == desired, read-only тик (идемпотентность
		// apply к steady — волна-Е E1 п.3); нечитаемые семьи — unknown-строка
		d.ksClearWarn("sig")
		d.ksClearWarn("sig2")
		if unk := d.ksUnknownApplicable(ok4, ok6); unk != "" {
			d.ksWarnOnce(logger, "sig-unknown", "tun: kill-проба не читается ("+unk+
				") — unknown, мутирующих вербов по неизвестному нет; читаемые семьи сверены, steady read-only жив")
		} else {
			// KN-норма (design F-7): нечитаемая семья вне применимости
			// (v6 без декларированного tunnel) — unknown-строка НЕ
			// вооружается и снимается: гард зелёный в применимой области,
			// warn-once на каждый бут — шум, не сигнал.
			d.ksClearWarn("sig-unknown")
		}
		return
	}
	if (bad4 && d.ksEverGood4) || (bad6 && d.ksEverGood6) {
		// снос/дрейф НАБЛЮДЕН после зелёного факта СЕМЬИ — ровно эта строка
		// обязана быть в логе (поле 28.12 «снос без единой строки»): раньше
		// apply шёл до сверки и teardown был физически невидим
		d.ksWarnOnce(logger, "sig", "tun: KILLSWITCH обнаружен снос/дрейф: v4["+ksFamilyVerdict(b4, ok4, ksChain4, kill)+
			"] v6["+ksFamilyVerdict(b6, ok6, ksChain6, kill)+"] — пере-apply (само-восстановление, цепочки НЕ сношу)")
	}
	// F-1 scoped apply: нечитаемая семья слепо не перекладывается; живая
	// зелёная при неизменном desired не трогается; смена контента (fp) —
	// полный цикл обеих семей (install-путь первого тика именно таков).
	if bad4 || fp != d.ksFp {
		d.applyKillChain(logger, ksChain4, want4)
	}
	if bad6 || fp != d.ksFp {
		d.applyKillChain(logger, ksChain6, want6)
	}
	d.ksFp = fp
	b4b, b6b, ok4b, ok6b := d.killProbe(kill, want4, want6)
	d.storeKsObserved(b4b, b6b, ok4b, ok6b, kill)
	if ok4b && b4b.good(kill) {
		d.ksEverGood4 = true
	}
	if ok6b && b6b.good(kill) {
		d.ksEverGood6 = true
	}
	bad4b := ok4b && !b4b.good(kill)
	bad6b := ok6b && !b6b.good(kill)
	if !bad4b && !bad6b {
		// читаемый масштаб сошёлся (нечитаемые семьи — не препятствие и не
		// цель вердикта): эпизод закрыт, log-once снимается — иначе на
		// KN-хосте с мёртвой v6 «sig» залипал бы навсегда и следующий снос
		// v4 молчал бы (тот же класс no-silent-teardown, что лечила волна-Е)
		d.ksClearWarn("sig")
		d.ksClearWarn("sig2")
		if d.ksUnknownApplicable(ok4b, ok6b) == "" {
			d.ksClearWarn("sig-unknown")
		}
		return
	}
	d.ksWarnOnce(logger, "sig2", "tun: KILLSWITCH-цепочки НЕ сошлись после apply — повтор на следующем тике (без лестницы: один цикл на тик; iptables-модули/цепочки проверит проба M1)")
}

// ksFamilyVerdict — вердикт семьи для loud-строк: читаемая — fact-verdict,
// нечитаемая — честно «проба не читается» (не «пусто», не «absent»).
func ksFamilyVerdict(b ksFamilyBits, ok bool, chain string, kill ksKill) string {
	if !ok {
		return "проба не читается"
	}
	return b.verdict(chain, kill)
}

// ksUnknownApplicable — имена нечитаемых семей, входящих в обязанности
// гарда на этом хосте (design F-7): v4 всегда; v6 — только при
// декларированном tunnel (см. v6KillApplicable). Пустая строка = весь
// unknown лежит вне применимости (KN с IPv6-off при block/undeclared) —
// sig-unknown-строка не вооружается, а снимается.
func (d *Daemon) ksUnknownApplicable(ok4, ok6 bool) string {
	var u []string
	if !ok4 {
		u = append(u, ksChain4)
	}
	if !ok6 && d.v6KillApplicable() {
		u = append(u, ksChain6)
	}
	return strings.Join(u, ", ")
}

// maintainKillChainsStale — тики с недоступной host-таблицей/резолвом/
// конфигом (флэкающий ndm — ровно момент флапа гарда в поле 28.12):
// обслуживание НЕ пропускается — сегментный снимок последнего успешного
// резолва + живой netlink kill-вход. Снимка нет (первые тики жизни при
// мёртвом ndm): read-only свёрка в факт статуса + одна честная строка —
// флор-скрипт с пустыми segs -F'ом снёс бы живые сегментные правила
// прошлой эпохи, это хуже ожидания.
func (d *Daemon) maintainKillChainsStale(logger func(string)) {
	kill := d.killInput(logger, d.discFor())
	if d.tunKsSegs == nil {
		// desired без снимка сегментов неизвестен — reqKill false (флор-
		// скрипт без segs не эмитит REJECT), свёрка проверяет только
		// структурные биты; мутирующих вербов на этом пути нет
		b4, b6, ok4, ok6 := d.killProbe(kill, "", "")
		d.storeKsObserved(b4, b6, ok4, ok6, kill)
		d.ksWarnOnce(logger, "ks-nosnap", "tun: kill-цепочки не перекладываю: снимка сегментов ещё нет (host-таблица недоступна до первого успешного резолва) — сверка/факт статуса идут, мутирующих вербов ноль")
		return
	}
	d.ksWarnOnce(logger, "ks-stale", "tun: host-таблица недоступна — kill-цепочки обслуживаю по снимку сегментов (возраст снимка "+strconv.Itoa(int(d.entryNow().Sub(d.tunKsSegsAt).Seconds()))+"с); конфиг не трогаю")
	d.maintainKillChains(logger, d.tunKsSegs, kill)
}

// storeKsObserved — наблюдаемый факт гарда для статуса (kill_switch_observed):
// per-family вердикты-биты + возраст; ЧИТАЕМОСТЬ ПО СЕМЬЯМ (C1 F-1). allGood —
// обе семьи читаемы и зелёны; переход в ЧИТАЕМЫЙ bad запоминает badSince
// (age сноса для статуса). F-3: нечитаемая проба — unknown: badSince НЕ
// двигается ни вперёд, ни сбросом (неизвестное — не факт сноса и не факт
// здоровья), возраст последнего ЧИТАЕМОГО факта помнится отдельно (factAt —
// свёрка, давшая ХОТЬ ОДНУ читаемую семью, ok4||ok6; тексты статуса/снапа
// приведены к коду, C4/W2-4).
//
// C4 (quality W2-5): эпизоды ВЕДУТСЯ ПО СЕМЬЯМ (ksBadSince4/6) вместо одного
// поля: прежний scopeGood сбрасывал возраст на partially-unknown тике
// (v4-bad → v4-нечитаема + v6-зелёная → эпизод v4 терялся, «снос Ns» врал).
// Нечитаемый тик семьи её эпизод не трогает; сброс — только по ЧИТАЕМОЙ
// зелёной семье; st.badSince — старейший из живых эпизодов.
//
// C4 (design F-7): scopeV4Only — KN-норма: v4 зелёная, v6 нечитаема И семья
// не применима по декларации (ЭФФЕКТИВНАЯ v6-ось ≠ tunnel: глобальный mode
// И ни один сегмент снимка не в tunnel — C5/W3q-1, см. v6KillApplicable) —
// статус подаёт аддитивную present-форму со scope вместо вечного unknown
// (гард зелёный в применимой области; см. killSwitchObservedField).
// atomic.Value — читает status() без tickMu из HTTP-горутин (паттерн
// routeGuard). Пишется только тиковой горутиной под tickMu.
func (d *Daemon) storeKsObserved(b4, b6 ksFamilyBits, ok4, ok6 bool, kill ksKill) {
	now := d.entryNow()
	st := ksObsSnap{seen: true, at: now}
	if ok4 {
		st.v4 = b4.verdict(ksChain4, kill)
	} else {
		st.v4 = ksChain4 + "=unreadable"
	}
	if ok6 {
		st.v6 = b6.verdict(ksChain6, kill)
	} else {
		st.v6 = ksChain6 + "=unreadable"
	}
	if ok4 || ok6 {
		d.ksFactAt = now // «последний факт» = возраст последней свёрки, давшей хоть один читаемый факт
	}
	st.factAt = d.ksFactAt
	bad4 := ok4 && !b4.good(kill)
	bad6 := ok6 && !b6.good(kill)
	st.anyBad = bad4 || bad6
	st.allGood = ok4 && ok6 && !bad4 && !bad6
	// per-family эпизоды (W2-5): установка — только по читаемому bad этой
	// семьи; сброс — только по читаемому зелёному этой семьи; нечитаемый
	// тик — не трогает (F-3 по каждой семье отдельно).
	switch {
	case ok4 && bad4:
		if d.ksBadSince4.IsZero() {
			d.ksBadSince4 = now
		}
	case ok4:
		d.ksBadSince4 = time.Time{}
	}
	switch {
	case ok6 && bad6:
		if d.ksBadSince6.IsZero() {
			d.ksBadSince6 = now
		}
	case ok6:
		d.ksBadSince6 = time.Time{}
	}
	st.badSince = oldestBadSince(d.ksBadSince4, d.ksBadSince6)
	st.scopeV4Only = ok4 && !bad4 && !ok6 && !d.v6KillApplicable()
	d.ksObs.Store(st)
}

// oldestBadSince — старейший из живых per-family эпизодов (zero, когда
// эпизодов нет).
func oldestBadSince(a, b time.Time) time.Time {
	if a.IsZero() {
		return b
	}
	if b.IsZero() || a.Before(b) {
		return a
	}
	return b
}

// v6KillApplicable — обязан ли гард KILLSWITCH6 на этом хосте по декларации:
// v6-ось tunnel (v6-трафик едет через tun — fail-fast/лимиты обязательны).
// При block/undeclared v6 data-path спит, и нечитаемая из-за отсутствующих
// ip6tables семья — НЕ unknown-дыра, а KN-норма (design F-7): observed
// подаёт scope-форму, sig-unknown-строка не вооружается.
// C5 (колесо-3 W3q-1): предикат по ЭФФЕКТИВНОЙ оси, не только глобальной:
// сегментный override EffectiveIPv6 (config.go, ADR-0002 п.1) сильнее режима —
// при глобальном block и tunnel-привязке сегмента v6-гард декларирован, и
// прежний глобальный предикат молча подавал scope-форму («v6 off/undeclared»)
// вместо честного unknown — обязательный v6-гард отсутствовал необнаружимо
// (пятая форма observed врёт). Источник сегментов — снимок тика d.tunKsSegs
// (пишется тиковой горутиной до свёрки). C8 (quality W4q-1): пустой/nil
// снимок — НЕ «только глобальная декларация», а cfg-фолбэк по EffectiveIPv6
// сегментных биндингов (boot-race до первого успешного резолва).
// C9 (design P3-2): cfg-сторона больше НЕ «фолбэк на пустом снимке» — ось
// смешивала источник-факт и источник-намерения: сегмент, добавленный/
// переведённый в tunnel ПОСЛЕ последнего успешного резолва (или при мёртвом
// ndm на stale-ветке), непустым снимком перекрывался, и обязательный по
// намерению v6-гард выпадал из применимости — тот же W3q-1-класс, но на
// stale, а не nil, снимке. Семантика — OR двух независимых источников
// (fail-toward-applicable, консервативно к применимости гарда). Ложного
// удвоения нет: пустой cfg ничего не добавляет к снимку (обязанность =
// tunnel где-либо в одном из источников), sig-unknown/«обязан»-потребители
// (ksUnknownApplicable, scopeV4Only) остаются warn-once на эпизод.
func (d *Daemon) v6KillApplicable() bool {
	if d.cfg != nil {
		// источник-намерение: глобальная ось или сегментный EffectiveIPv6
		// (живая inherit-цепочка Policies.EffectiveIPv6, model/config.go —
		// хост-таблица не нужна; C8/W4q-1 ряд никуда не делся, просто
		// применяется при любом снимке).
		if d.cfg.Policies.IPv6.Mode == model.IPv6Tunnel {
			return true
		}
		for name := range d.cfg.Policies.SegmentBindings {
			if d.cfg.Policies.EffectiveIPv6(name) == model.IPv6Tunnel {
				return true
			}
		}
	}
	// источник-факт: снимок последнего успешного резолва.
	for _, s := range d.tunKsSegs {
		if s.IPv6 == model.IPv6Tunnel {
			return true
		}
	}
	return false
}

// cloneTunSegs — копия снимка сегментов (slice-backed; тик переиспользует
// backing store на следующем резолве, а кэш обязан остаться стабильным).
func cloneTunSegs(segs []tunSegmentInput) []tunSegmentInput {
	out := make([]tunSegmentInput, len(segs))
	for i, s := range segs {
		cp := s
		cp.CIDR4s = append([]string(nil), s.CIDR4s...)
		cp.CIDR6s = append([]string(nil), s.CIDR6s...)
		out[i] = cp
	}
	return out
}

// killInput — discovery kill-слоя (b) на тик (kgate-014, ADR-0002 п.6b):
// WAN-интерфейс из main default route + ndm-fwmark из правил prio 100–105
// (оба семейства; routes.go discover*, kgate-017: netlink-структуры вместо
// листинга `ip rule`). Контракт fail-closed: пустой/неопознанный
// результат НЕ компенсируется догадкой — исключение остаётся пустым (REJECT
// без mark-матча накроет и per-device NO-VPN), REJECT при неопознанном WAN
// не ставится вовсе; каждый вырожденный случай громко логируется один раз
// на состояние (log-once, паттерн pinWarned), восстановление молчит.
// discFor — discovery seam по полю (nil = прод netlinkDiscovery(); тесты
// подменяют discFn детерминированным ndm-ландшафтом без живого netlink).
func (d *Daemon) discFor() routeDiscovery {
	if d.discFn != nil {
		return d.discFn()
	}
	return netlinkDiscovery()
}

// disc — seam: прод — netlinkDiscovery(), тесты — фейки.
func (d *Daemon) killInput(logger func(string), disc routeDiscovery) ksKill {
	k := ksKill{
		Wan:   discoverWanIface(disc),
		Marks: discoverNdmMarks(disc),
		// каскад P1: kill-направление слоя (b) действует только при strict —
		// backup это осознанный ISP-fallback (ADR-0002 п.6)
		Strict: d.cfg.Tun.KillSwitch != model.KillSwitchBackup,
	}
	if k.wanOK() {
		d.ksClearWarn("wan")
	} else {
		reason := "не опознан (main default route пуст или не читается)"
		if k.Wan == tunIfaceName {
			reason = "discovery вернул " + tunIfaceName + " — REJECT на tun недопустим"
		}
		if k.Strict {
			d.ksWarnOnce(logger, "wan", "tun: kill-слой(b): WAN-интерфейс "+reason+" — REJECT-вербы слоя (b) не ставлю, повтор на следующем тике")
		}
	}
	if len(k.Marks) == 0 {
		d.ksWarnOnce(logger, "marks", "tun: kill-слой(b): ndm-fwmark не обнаружены (ip rule prio 100–105) — исключение пустое: сегментный REJECT накроет и per-device NO-VPN (fail-closed до вердикта пробы M1)")
	} else {
		d.ksClearWarn("marks")
	}
	return k
}

// ksWarnOnce / ksClearWarn — log-once per состояние (паттерн pinWarned /
// routeEngine.warnOnce): аномалия discovery kill-слоя шумит один раз,
// восстановление молчит. Ключ может нести КЛАСС ПРИЧИНЫ («genfail:<первая
// строка>», «bridge-host:<…>», микро-волна-2 п.5): смена причины внутри
// эпизода логируется заново, повтор той же молчит — очистка таких семейств
// префиксом (ksClearWarnPrefix), симметрично форме ключа.
func (d *Daemon) ksWarnOnce(logger func(string), key, msg string) {
	if d.ksKillWarned == nil {
		d.ksKillWarned = map[string]bool{}
	}
	if d.ksKillWarned[key] {
		return
	}
	d.ksKillWarned[key] = true
	logger(msg)
}

func (d *Daemon) ksClearWarn(key string) {
	delete(d.ksKillWarned, key)
	d.loudRoll.clear(key) // одна дисциплина ре-арма для обеих щеколд (G5-1)
}

// ksClearWarnPrefix — очистка всего семейства cause-class-ключей (симметрия
// к ключам «prefix:<причина>» из ksWarnOnce): успех гасит ВСЕ причины сразу,
// не только последнюю — иначе смена причины A→B→успех→A ушла бы молча.
func (d *Daemon) ksClearWarnPrefix(prefix string) {
	for k := range d.ksKillWarned {
		if strings.HasPrefix(k, prefix+":") {
			delete(d.ksKillWarned, k)
		}
	}
	d.loudRoll.clearPrefix(prefix) // тот же ре-арм для щеколды-свёртки (G5-1)
}

// applyGeneratedConfig — валидация и атомарная подмена конфига + ЗАЯВКА на
// recycle движка (паттерн deploy.PushConfig, адаптированный под демон: check
// по .new до подмены, живой конфиг не обрезается in place; рестарт — через
// окно коалесинга reconfigRecycleTick, v1.19.0 leg-1 п.3c). Мутации:
//   - режим 0600 (каскад P3: конфиг содержит пароли аплинков/подписок —
//     world-readable файл на многопользовательском Entware — утечка);
//   - пути в sh-верб — sh-одинарные кавычки shQuote (каскад P3: strconv.Quote
//     — Go-литерал, а не shell; "$(…)" и backticks в нём исполняются).
func (d *Daemon) applyGeneratedConfig(gen []byte, logger func(string)) {
	tmp := d.cfg.Daemon.SingBoxConfig + ".new"
	// F1 (карточка bc5e68c3, поле 24.12): apply-отказ — отдельная причина
	// «нечем применить» в route_guard: статус различает «guard отрендерен,
	// но инфраструктура применить отказала» (маркер apply=*) от честного
	// «guard выключен/неприменим». Маркер перезаписывается следующим
	// успешным рендером (Store в тике идёт до apply) — живёт ровно до
	// первого apply без отказа.
	if err := os.WriteFile(tmp, gen, 0600); err != nil {
		logger("tun: запись " + tmp + " не удалась: " + err.Error())
		d.routeGuard.Store(summarizeTunGuard(gen) + " apply=write-failed")
		return
	}
	check := d.shRun(shQuote(d.cfg.Daemon.SingBoxBin) + " check -c " + shQuote(tmp))
	if strings.HasPrefix(check, "ERR(") {
		os.Remove(tmp)
		logger("tun: sing-box check отверг пересобранный конфиг: " + check + " — живой конфиг не тронут")
		d.routeGuard.Store(summarizeTunGuard(gen) + " apply=check-rejected")
		return
	}
	if err := os.Rename(tmp, d.cfg.Daemon.SingBoxConfig); err != nil {
		os.Remove(tmp)
		logger("tun: подмена конфига не удалась: " + err.Error())
		d.routeGuard.Store(summarizeTunGuard(gen) + " apply=swap-failed")
		return
	}
	// Коалесинг (v1.19.0 leg-1, архком п.3c): swap исполняется сразу, recycle
	// откладывается в окно тишины. Полевая сигнатура: одна логическая правка
	// давала 2 полных рестарта движка через 7-14с (31 recycle/сутки,
	// c1b97885) — вторая (третья) декларация внутри окна переставляет
	// pending-цель («последняя декларация побеждает»: конфиг на диске уже
	// последний), reconfigRecycleTick заводит один верифицированный recycle.
	// Crash-путь (mgr.ensure) не затронут: смерть движка переспавнит его на
	// новый конфиг с диска даже быстрее.
	d.requestReconfigRecycle(logger)
}

// reconfigRecycleWindow — window for coalescing target reconfig restarts
// (archcom 23.12 п.3c, position SRE c1b97885: field pairs 7-14s, window 15s
// covers them with margin; risk «an edit is applied with a delay of ≤15s»
// is accepted by the committee). var — test seam.
var reconfigRecycleWindow = 15 * time.Second

// requestReconfigRecycle — declaration of a pending recycle: marks the target
// as pending, restarts the quiescent window from this moment. The config is already on disk,
// so the pending target is not stored — the last declaration has
// won by the fact of the swap; here the window and the counter are folded.
func (d *Daemon) requestReconfigRecycle(logger func(string)) {
	rc := &d.reconfigRecycle
	first := !rc.pending
	rc.pending = true
	rc.since = d.entryNow()
	rc.count++
	if first {
		logger(fmt.Sprintf("tun: конфиг sing-box пересобран (инбаунды/route-матрица) — recycle отложен в окно коалесинга %v (последняя декларация побеждает)", reconfigRecycleWindow))
		return
	}
	logger(fmt.Sprintf("tun: ещё одна правка в окне коалесинга (%d слито) — pending-цель переставлена, recycle после %v тишины", rc.count, reconfigRecycleWindow))
}

// reconfigRecycleTick — флуш pending- recycle на тике супервизора (под tickMu,
// до tunTick): triggers after the quiescent window of reconfigRecycleWindow
// has elapsed since the last declaration. Rules:
//   - через deploy.epoch не переносим: in the deploy window CLI/S99 restart
//     the engine themselves — pending is canceled, the next tick will re-render
//     and re-declare if content still differs (the 23.12 field race «tick restart during CLI gate»
//     gives a false verdict);
//   - if the engine has already spawned after the last swap (supervisor's ensure/crash path,
//     boot) — it is running the new config from disk, recycle is not needed;
//   - recycle failure — pending is kept with immediate retry on the next tick
//     (the old behavior «re-confirm on the next tick» did not actually work:
//     the config on disk already equals gen, no diff — no request).
func (d *Daemon) reconfigRecycleTick(logger func(string)) {
	rc := &d.reconfigRecycle
	if !rc.pending {
		return
	}
	if d.deployInFlight() {
		rc.pending = false
		rc.count = 0
		logger("tun: отложенный recycle снят: идёт deploy (deploy.epoch) — деплой рестартует движок сам, тик перезаявит при надобности")
		return
	}
	if d.entryNow().Sub(rc.since) < reconfigRecycleWindow {
		return
	}
	if len(d.mgr.procs) == 0 {
		// процесса движка в менеджере нет (легаси-сборка без sing-box) —
		// рестартить нечего, pending закрыт
		rc.pending = false
		rc.count = 0
		return
	}
	if d.mgr.procs[0].lastStart.After(rc.since) {
		// the engine has spawned after the last declaration — it read the new config from disk
		rc.pending = false
		rc.count = 0
		return
	}
	err := error(nil)
	if d.reconfigRestartFn != nil {
		err = d.reconfigRestartFn()
	} else if len(d.mgr.procs) > 0 {
		// BUG-S99: вердикт честный — recycle верифицирован внутри restart
		// (старый pid → новый живой pid, 1 ретрай), а не «перезапущен» на веру.
		err = d.mgr.restart(d.mgr.procs[0])
	}
	if err != nil {
		logger("tun: recycle из окна коалесинга НЕ ПОДТВЕРЖДЁН: " + err.Error() + " — повтор на следующем тике")
		return // pending live: retry until success or restart by the crash path
	}
	n := rc.count
	rc.pending = false
	rc.count = 0
	// C1 design F-2: штатная пересборка движка = СВЕЖИЙ старт — окно прогрева
	// взводится на подтверждённом recycle (прод-путь идёт и через хук start();
	// явный вызов здесь покрывает seam-путь тестов и фиксирует намерение).
	d.markEngineStart(time.Now())
	logger(fmt.Sprintf("tun: окно коалесинга закрыто — движок перезапущен под последний конфиг (%d правка(ок) слито в один recycle, recycle подтверждён)", n))
	d.conntrackRecycle(logger) // строка на recycle (v1.19.0 п.2, conntrack_obs.go; гармонизация поезда: хук перенесён с legacy-вербы на вербу коалесинга — L1 п.3c)
}

// recycleStability — окно наблюдения за новым движком после спавна (BUG-S99):
// процесс, не закрывший exitCh за окно, считается поднятым. var — seam тестов
// (тесты ужимают окно; прод 2s — «пережил спавн», config уже прошёл check).
var recycleStability = 2 * time.Second

// readPidfile — pid из pidfile или 0 при ЛЮБОЙ неудаче (нет файла, мусор,
// обрыв записи, гонка rm извне). var — seam тестов (форс ветки newPID ==
// oldPID без надежды на переиспользование pid в тестовой среде).
// spawnHook — seam счётчика спавнов (тест «ровно 2 попытки» ретрай-цикла).
var spawnHook func()

var readPidfile = func(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

// killOwner — SIGKILL владельцу pidfile со сверкой comm (cascade wave-2 P3):
// pidfile — данные, не истина; после ребута/переиспользования pid он может
// указывать на ЧУЖОЙ процесс — kill без сверки = снятие произвольного процесса
// от root. comm нечитаем = процесса уже нет (kill будет ESRCH — безобиден).
// Не-ESRCH ошибка доставки возвращается: процесс мог выжить, спавн поверх =
// два движка на один конфиг и порт.
func (m *procManager) killOwner(p *proc, pid int) error {
	if comm, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm"); err == nil {
		if name := strings.TrimSpace(string(comm)); name != filepath.Base(p.bin) {
			return fmt.Errorf("pidfile %s указывает на чужой процесс (comm=%q, ожидался %q) — kill отменён", p.pidfile, name, filepath.Base(p.bin))
		}
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
		return fmt.Errorf("kill %d (%s): %v — процесс НЕ подтверждённо снят", pid, p.name, err)
	}
	return nil
}

// restart перезапускает процесс по pidfile: SIGKILL (семантика killAll —
// у sing-box нет graceful-требований, deploy использует killall -9), чистка
// pidfile и спавн заново. BUG-S99 (поле 16.12.2026: S99-рестарт отработал
// как NO-OP): спавн больше не «выстрелил и забыл» — фиксируется старый pid,
// после спавна верифицируется recycle (новый pid отличен от старого и
// пережил stability-окно без выхода); при неуспехе — ОДИН ретрай, честная
// ошибка возвращается вызывающему. Раньше ошибка старта глоталась (_ =
// m.start), а вызывающий логировал «движок перезапущен» безусловно.
// Вызывается под tickMu — суммарное окно ожиданий ограничено (~7s худший
// случай на постоянный отказ), тик растягивается осознанно.
func (m *procManager) restart(p *proc) error {
	oldPID := readPidfile(p.pidfile)
	var lastErr error
	for attempt := 1; attempt <= 2; attempt++ {
		if attempt > 1 {
			time.Sleep(time.Second) // пауза перед ретраем (долив листенеров)
		}
		if m.alive(p) {
			if pid := readPidfile(p.pidfile); pid > 0 && pid != os.Getpid() {
				if err := m.killOwner(p, pid); err != nil {
					lastErr = err
					continue // спавн поверх неубитого процесса = два движка
				}
			}
			time.Sleep(time.Second) // движок должен успеть закрыть листенеры
		}
		os.Remove(p.pidfile)
		if err := m.start(p); err != nil {
			lastErr = fmt.Errorf("спавн %s не удался: %w", p.name, err)
			continue
		}
		newPID := readPidfile(p.pidfile)
		if newPID <= 0 {
			// defensive: pidfile только что записан start(); пусто = внешняя
			// гонка rm (чужой процесс/скрипт чистит /opt/var/run)
			lastErr = fmt.Errorf("pidfile %s после спавна пуст/нечитаем (внешняя гонка rm?)", p.pidfile)
			continue
		}
		if oldPID > 0 && newPID == oldPID {
			lastErr = fmt.Errorf("recycle не подтверждён: pid %d не сменился", newPID)
			continue
		}
		// stability-окно: exitCh закрылся = новый движок умер сразу после
		// спавна (порт занят, скрытый дефект конфига) — ретрай, а не тихий
		// «перезапущен» в расчете на ensure() следующего тика.
		select {
		case <-p.exitCh:
			lastErr = fmt.Errorf("новый %s (pid %d) умер сразу после спавна", p.name, newPID)
			continue
		case <-time.After(recycleStability):
			return nil
		}
	}
	return lastErr
}
