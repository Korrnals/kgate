package daemon

// c4_daemon_fix_test — фикс-итерация каскада-Е, нога C4-DAEMON (колесо-2
// находки security N1/N2/N4, quality W2-1/W2-2, design F-1/F-2, QA Q-4,
// security N5/N6). Каждый контур — КРАСНЫЙ до кода задачи (проверялось на
// базе b08cda7; фейки моделируют СТАРОЕ поведение, красный поведенческий).
//
// N1 [P1, capture iptables-nft 1.8.11 в netns, доказан security-ногой]:
// set-сверка F-2/C1 никогда не сходится с РЕАЛЬНОЙ печатью `iptables -S`:
// обе печати (nft и legacy) вставляют НЕЯВНЫЕ протокольные модули, которых
// нет в desired-литералах эмиттера (`-p tcp -m tcp --tcp-flags`, `-p icmp
// -m icmp --icmp-type 8`, `-p ipv6-icmp -m icmp6 --icmpv6-type 128`), а
// rate/unit печатаются по print_rate libxt_hashlimit.c (таблица
// day/hour/min/sec; C5/W3-QA: 120/minute возвращается печатью «120/min»,
// НЕ «2/sec» — канонизация к pps на стороне ключа). connlimit nft печатает
// под протокольным алиасом «-m tcp» (C5/N1). Фейк C1 хранил desired-текст
// дословно → слеп. Следствие: missing[] вечен → applyKillChain каждый тик
// (perma-flap дыра гарда) + observed врёт drift.
//
// N2 [P2, security]: ksFields не знает backslash-экран `\"` внутри
// --comment (реальный xtables печатает "a\" -i utkg -j ACCEPT") →
// рассинхрон кавотации, хвост парсится полями → S3-подделка возвращается.
//
// key-значения [P2, QA Q-4 + security N6]: key() опускал семантические
// значения (--hashlimit-above/-burst/-mode, --ctstate, --tcp-flags,
// --icmp-type) → подмена лимита читается present, DoS-гард тихо ослаблен.
// --mark-значения — volatile (discovery каждый тик) — остаются ВНЕ ключа
// (арбитраж брифа); структура `!` (инверсия исключения) — в ключе.
//
// N6 [security]: эмиттер писал `--hashlimit-srcip-mask` — в mainline
// iptables такой опции НЕТ (libxt_hashlimit.c 1.8.11 знает только
// `hashlimit-srcmask`), т.е. на хостах с живым xt_hashlimit rate-вербы
// KGATE_FAIL'ят вечно иcaption вечно сидят в missing[]. Cap-проба
// опцию не валидирует (щупает verb БЕЗ srcmask) → чинится опция, не кап.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- N1: verbatim-фикстуры РЕАЛЬНОЙ печати `-S` против desired ----

// c4NFTListing4 — СТРОГО байт-в-байт capture iptables-nft 1.8.11
// security-ноги колеса-2 (netns-проба, /tmp/kgw2sec/probe2_w2sec_test.go).
// C5 (колесо-3, QA F-1/N1): прежняя фикстура была написана ОТ РУКИ и врала
// подписью «verbatim»: connlimit печатался как «-m connlimit», тогда как
// capture даёт «-p tcp -m tcp --connlimit-above» (протокольный алиас вместо
// имени модуля), rate — «2/sec» вместо capture-спеллинга «120/min», mark —
// без маски «/0x7000000». Capture-форма на прежнем ключе даёт missing=1
// (перма-flap на живом железе при зелёной фиксации — находка QA W3).
// Прочие черты реальной печати: неявные -m tcp/-m icmp при опциях
// протокола, --icmp-type числом (8), --hashlimit-srcmask = default семьи
// элидирован (hashlimit_mt_save: печать «srcmask != dmask»).
func c4NFTListing4(cidr string) string {
	return strings.Join([]string{
		"-N KILLSWITCH4",
		"-A KILLSWITCH4 -o utkg -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A KILLSWITCH4 -i utkg -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A KILLSWITCH4 -s " + cidr + " -p icmp -m icmp --icmp-type 8 -m hashlimit --hashlimit-above 30/sec --hashlimit-burst 10 --hashlimit-mode srcip --hashlimit-name kgate_ks4_icmp -j REJECT --reject-with icmp-admin-prohibited",
		"-A KILLSWITCH4 -s " + cidr + " -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset",
		"-A KILLSWITCH4 -s " + cidr + " -p tcp -m tcp --connlimit-above 256 --connlimit-mask 32 -j REJECT --reject-with tcp-reset",
		"-A KILLSWITCH4 -s " + cidr + " -o utkg -j ACCEPT",
		"-A KILLSWITCH4 -s " + cidr + " -o eth3 -m mark ! --mark 0x7000000/0x7000000 -j REJECT --reject-with icmp-host-prohibited",
		"-A FORWARD -j KILLSWITCH4",
		"-A INPUT -i utkg -j ACCEPT",
	}, "\n")
}

// c4LegacyListing4 — legacy-ВЕТВЬ (iptables-legacy). C5 (находка F-3 QA):
// capture-байтов legacy на стенде НЕ снималось, поэтому подпись честная:
// форма СОБРАНА ПО ИСТОЧНИКАМ той же сборки 1.8.11, что и capture nft
// (print_match_save, xshared.c:1130 — «-m %s» безусловно для каждого
// match, включая протокольные; connlimit_save4 — имя модуля сохраняется,
// mask печатается всегда; hashlimit_mt_save — srcmask элидируется при
// = default семьи; print_rate — таблица day/hour/min/sec, т.е. КОРОТКИЕ
// unit-спеллинги, а не «120/minute»: прежняя фикстура под old-1.4.x
// легендой прикрывалась словом «capture»). Длинные спеллинги до-1.6 —
// отдельный synthetic-ряд TestC4_SetCompare_LegacyOldLongUnits (без
// притязаний на verbatim).
func c4LegacyListing4(cidr string) string {
	return strings.Join([]string{
		"-N KILLSWITCH4",
		"-A KILLSWITCH4 -o utkg -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A KILLSWITCH4 -i utkg -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A KILLSWITCH4 -s " + cidr + " -p icmp -m icmp --icmp-type 8 -m hashlimit --hashlimit-above 30/sec --hashlimit-burst 10 --hashlimit-mode srcip --hashlimit-name kgate_ks4_icmp -j REJECT --reject-with icmp-admin-prohibited",
		"-A KILLSWITCH4 -s " + cidr + " -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset",
		"-A KILLSWITCH4 -s " + cidr + " -p tcp -m connlimit --connlimit-above 256 --connlimit-mask 32 -j REJECT --reject-with tcp-reset",
		"-A KILLSWITCH4 -s " + cidr + " -o utkg -j ACCEPT",
		"-A KILLSWITCH4 -s " + cidr + " -o eth3 -m mark ! --mark 0x7000000/0x7000000 -j REJECT --reject-with icmp-host-prohibited",
		"-A FORWARD -j KILLSWITCH4",
		"-A INPUT -i utkg -j ACCEPT",
	}, "\n")
}

// c4LegacyListing6 — legacy-v6. C5 (W3q-5: «verbatim legacy-v6 фикстуры
// нет» — требовали security и QA ноги): синтетическая форма, capture-байтов
// НЕТ — честно помечена synthetic-leg. Форма — print_match_save (xshared.c,
// «-m %s» безусловно каждому match) + исторические v6-алиасы модулей
// до-1.6 libip6t (tcp6/icmp6): ключ обязан сворачивать и алиас-имена, и
// именованные (connlimit), и длинные unit-спеллинги. Отличие от nft-v6
// ряда: connlimit под СВОИМ именем модуля, а не протокольным алиасом.
func c4LegacyListing6(cidr6, blockIface string) string {
	return strings.Join([]string{
		"-N KILLSWITCH6",
		"-A KILLSWITCH6 -i " + blockIface + " -j REJECT --reject-with icmp6-adm-prohibited",
		"-A KILLSWITCH6 -s " + cidr6 + " -p ipv6-icmp -m icmp6 --icmpv6-type 128 -m hashlimit --hashlimit-above 30/second --hashlimit-burst 10 --hashlimit-mode srcip --hashlimit-name kgate_ks6_icmp -j REJECT --reject-with icmp6-adm-prohibited",
		"-A KILLSWITCH6 -s " + cidr6 + " -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 120/minute --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-srcmask 128 --hashlimit-name kgate_ks6_tcp -j REJECT --reject-with icmp6-adm-prohibited",
		"-A KILLSWITCH6 -s " + cidr6 + " -p tcp -m connlimit --connlimit-above 256 --connlimit-mask 128 -j REJECT --reject-with icmp6-adm-prohibited",
		"-A KILLSWITCH6 -o utkg -p tcp -m tcp6 --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A KILLSWITCH6 -i utkg -p tcp -m tcp6 --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A KILLSWITCH6 -s " + cidr6 + " -o utkg -j ACCEPT",
		"-A KILLSWITCH6 -s " + cidr6 + " -o eth3 -m mark ! --mark 0x7000000 -j REJECT --reject-with icmp6-adm-prohibited",
		"-A FORWARD -j KILLSWITCH6",
		"-A INPUT -i utkg -j ACCEPT",
	}, "\n")
}

// c4NFTListing6 — v6-стиль nft (C5, честная подпись: СИНТЕТИЧЕСКАЯ форма
// по capture-механике v4-ряда — capture-байтов v6 на стенде не снималось,
// W3q-5): connlimit под протокольным алиасом «-m tcp», implicit icmp6,
// v6-маски hashlimit/connlimit 128 (srcmask = default семьи элидирован),
// rate в коротких спеллингах. Ключ выводит модуль из флагов — форма
// сворачивается с desired независимо от печатаемого алиаса.
func c4NFTListing6(cidr6, blockIface string) string {
	return strings.Join([]string{
		"-N KILLSWITCH6",
		"-A KILLSWITCH6 -i " + blockIface + " -j REJECT --reject-with icmp6-adm-prohibited",
		"-A KILLSWITCH6 -s " + cidr6 + " -p ipv6-icmp -m icmp6 --icmpv6-type 128 -m hashlimit --hashlimit-above 30/sec --hashlimit-burst 10 --hashlimit-mode srcip --hashlimit-name kgate_ks6_icmp -j REJECT --reject-with icmp6-adm-prohibited",
		"-A KILLSWITCH6 -s " + cidr6 + " -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name kgate_ks6_tcp -j REJECT --reject-with icmp6-adm-prohibited",
		"-A KILLSWITCH6 -s " + cidr6 + " -p tcp -m tcp --connlimit-above 256 --connlimit-mask 128 -j REJECT --reject-with icmp6-adm-prohibited",
		"-A KILLSWITCH6 -o utkg -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A KILLSWITCH6 -i utkg -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A KILLSWITCH6 -s " + cidr6 + " -o utkg -j ACCEPT",
		"-A KILLSWITCH6 -s " + cidr6 + " -o eth3 -m mark ! --mark 0x7000000/0x7000000 -j REJECT --reject-with icmp6-adm-prohibited",
		"-A FORWARD -j KILLSWITCH6",
		"-A INPUT -i utkg -j ACCEPT",
	}, "\n")
}

func c4Segs() []tunSegmentInput {
	return []tunSegmentInput{{
		Name:   "Home",
		Iface:  "Bridge1",
		IPv6:   model.IPv6Tunnel,
		CIDR4s: []string{"10.54.1.0/24"},
		CIDR6s: []string{"fd5a:1234::/64"},
	}}
}

func c4Kill() ksKill {
	return ksKill{Wan: "eth3", Marks: []string{"0x7000000"}, Strict: true}
}

// N1 краснота ДО кода: полный РЕАЛЬНО наложенный гард (verbatim-печать)
// должен читаться present; на текущем коде — вечный missing[] (perma-flip).
func TestC4_SetCompare_RealNFTListing_ClosesToPresent(t *testing.T) {
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(c4NFTListing4("10.54.1.0/24"), ksChain4, c4Kill(), true, want)
	for _, m := range b.missing {
		t.Logf("MISSING(nft-печать): %s", m)
	}
	if len(b.missing) != 0 {
		t.Fatalf("полностью наложенный гард (verbatim nft-печать iptables-nft 1.8.11) даёт missing[] %d — set-сверка не сходится с РЕАЛЬНОЙ печатью (N1): вечный apply шторм", len(b.missing))
	}
	if !b.good(c4Kill()) {
		t.Fatalf("good()=false на полном гарде (drift врёт): %s", b.verdict(ksChain4, c4Kill()))
	}
}

func TestC4_SetCompare_RealLegacyListing_ClosesToPresent(t *testing.T) {
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(c4LegacyListing4("10.54.1.0/24"), ksChain4, c4Kill(), true, want)
	for _, m := range b.missing {
		t.Logf("MISSING(legacy-печать): %s", m)
	}
	if len(b.missing) != 0 {
		t.Fatalf("legacy-печать (`-m %s` безусловно для каждого match) даёт missing[] %d (N1, Entware на старом ядре)", "%s", len(b.missing))
	}
	if !b.good(c4Kill()) {
		t.Fatalf("good()=false на полном legacy-гарде: %s", b.verdict(ksChain4, c4Kill()))
	}
}

func TestC4_SetCompare_RealV6Listing_ClosesToPresent(t *testing.T) {
	segs := c4Segs()
	segs = append(segs, tunSegmentInput{Name: "Guest", Iface: "Bridge2", IPv6: model.IPv6Block, CIDR4s: []string{"10.54.2.0/24"}})
	want := killswitchScript6(segs, c4Kill())
	// block-сегмент в killSection REJECT-ветки не несёт — desired без его
	// kill-строк; листинг — verbatim-печать живого v6-гарда tunnel-сегмента.
	b := killParseFamily(c4NFTListing6("fd5a:1234::/64", "Bridge2"), ksChain6, c4Kill(), true, want)
	for _, m := range b.missing {
		t.Logf("MISSING(v6-печать): %s", m)
	}
	if len(b.missing) != 0 {
		t.Fatalf("v6: -p ipv6-icmp -m icmp6 --icmpv6-type 128 не сходится с desired echo-request, missing=%d (N1)", len(b.missing))
	}
	if !b.good(c4Kill()) {
		t.Fatalf("good()=false на полном v6-гарде: %s", b.verdict(ksChain6, c4Kill()))
	}
}

// N1/e2e: с realPrint-фейком (стиль nft) steady-тики обязаны быть
// read-only — прежняя связка «desired-эхо фейк + неверный ключ» давала
// applyKillChain каждый тик.
func TestC4_Maintain_RealPrintSteady_NoApplyStorm(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{printStyle: 1} // фейк печатает -S как iptables-nft 1.8.11
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add) // install
	mark := f.mark()
	logs.lines = nil
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	for _, s := range f.since(mark) {
		if strings.Contains(s, "-A KILLSWITCH") || strings.Contains(s, "-I FORWARD 1 -j KILLSWITCH") || strings.Contains(s, "-I INPUT 1 -i utkg") {
			t.Fatalf("steady штормит мутациями на реальной печати -S (N1 perma-flap): %s", firstLine(s))
		}
	}
	if c := logs.count("снос/дрейф"); c != 0 {
		t.Errorf("вечная loud-строка drift на полностью наложенном гарде (observed врёт): %v", logs.lines)
	}
	if got := d.killSwitchObservedField(d.entryNow()); !strings.HasPrefix(got, "present") {
		t.Errorf("observed не present на полном гарде: %q", got)
	}
}

// ---- key-значения (QA Q-4): подмены семантических значений обязаны
// читаться drift ТОЧНО по подменённой вербе (не «missing непустой» —
// на незамазанном base все missing[] и так ненулевой по N1-модулям:
// красный каждой задачи проверяется НЕПОСРЕДСТВЕННО по значению) ----

func TestC4_KeyTamperHashlimitRate_Flagged(t *testing.T) {
	// capture-спеллинг 120/min (desired 120/minute) → 20000/sec: DoS-гард на
	// новых коннах тихо ослаблен. Верба КОНТЕНТ-СОВПАДАЕТ на незамазанном
	// коде (ctstate/rate вне ключа, mods одинаковы) → до фикса missing по
	// ней пуст → красный именно по значению (Q-4).
	listing := strings.ReplaceAll(c4NFTListing4("10.54.1.0/24"),
		"--hashlimit-above 120/min", "--hashlimit-above 20000/sec")
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
	if !missingHas(b.missing, "kgate_ks4_tcp") {
		t.Fatalf("подмена hashlimit-above (120/min→20000/sec) не в missing[] — ключ без значений лимита (Q-4): missing=%v", b.missing)
	}
	if len(b.missing) != 1 {
		t.Fatalf("гранула: кроме подменённой вербы в missing ничего быть не должно (capture-ряд сходится целиком): %v", b.missing)
	}
	if b.good(c4Kill()) {
		t.Fatal("good()=true при ослабленном rate-лимите")
	}
}

func TestC4_KeyTamperCtstate_Flagged(t *testing.T) {
	// --ctstate NEW → ESTABLISHED: лимит считает не новые конны. Верба на
	// незамазанном коде совпадала (ctstate вне ключа) → красный точный.
	listing := strings.ReplaceAll(c4NFTListing4("10.54.1.0/24"),
		"--ctstate NEW", "--ctstate ESTABLISHED")
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
	if !missingHas(b.missing, "kgate_ks4_tcp") {
		t.Fatalf("подмена --ctstate не читается drift (ключ без значения): missing=%v", b.missing)
	}
}

func TestC4_KeyTamperTcpFlags_Flagged(t *testing.T) {
	// --tcp-flags SYN,RST SYN → FIN,ACK SYN на ОДНОМ clamp-вербе (-o utkg):
	// флаг-маска вне ключа → верба читалась present (тихая MTU-дыра).
	// Точность: в missing обязан попасть -o кламп и НЕ попасть -i кламп
	// (незамазанный код роняет оба через модули N1 — красный по грануле).
	listing := c4NFTListing4("10.54.1.0/24")
	lines := strings.Split(listing, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "-A KILLSWITCH4 -o utkg") {
			lines[i] = strings.Replace(l, "--tcp-flags SYN,RST SYN", "--tcp-flags FIN,ACK SYN", 1)
		}
	}
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(strings.Join(lines, "\n"), ksChain4, c4Kill(), true, want)
	if !missingHas(b.missing, "-o utkg") || !missingHas(b.missing, "TCPMSS") {
		t.Fatalf("подмена --tcp-flags не в missing[]: %v", b.missing)
	}
	if missingHasInOnly(b.missing, "-i utkg") {
		t.Fatalf("неподменённый -i clamp не должен быть missing (сверка по значению, не по всей строке): %v", b.missing)
	}
}

func TestC4_KeyTamperIcmpType_Flagged(t *testing.T) {
	// --icmp-type 8 (echo-request) → 0 (echo-reply): лимит съехал с
	// flood-вектора на ответный трафик. Точность: после канонизации в
	// missing обязана попасть ТОЛЬКО icmp-верба.
	listing := strings.ReplaceAll(c4NFTListing4("10.54.1.0/24"), "--icmp-type 8", "--icmp-type 0")
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
	if !missingHas(b.missing, "kgate_ks4_icmp") {
		t.Fatalf("подмена --icmp-type не читается drift: missing=%v", b.missing)
	}
	if len(b.missing) != 1 {
		t.Fatalf("кроме подменённой вербы ничего быть в missing (канонизация full-listing): %v", b.missing)
	}
}

func TestC4_KeyTamperMarkNegation_Flagged(t *testing.T) {
	// `-m mark ! --mark X` → `-m mark --mark X`: исключение per-device
	// NO-VPN инвертировано — REJECT бьёт по помеченным (kill-слой ломает
	// чужую политику). Значения mark — volatile (discovery), но структура
	// инверсии семантична и обязана быть в ключе. Kill-REJECT верба на
	// незамазанном коде совпадала ПОЛНОСТЬЮ (ничего не в missing по ней) →
	// точный красный до фикса.
	listing := strings.ReplaceAll(c4NFTListing4("10.54.1.0/24"), "-m mark ! --mark", "-m mark --mark")
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
	if !missingHas(b.missing, "-o eth3") {
		t.Fatalf("инверсия mark-исключения читается present — `!` вне ключа: missing=%v", b.missing)
	}
	if len(b.missing) != 1 {
		t.Fatalf("полный listing после канонизации обязан сходиться кроме подмены: %v", b.missing)
	}
}

func TestC4_KeyVolatileMarkValue_StillPresent(t *testing.T) {
	// Обратный край (бриф: volatile-значения остаются вне ключа): смена
	// ФОРМЫ печати mark (capture security: «0x7000000/0x7000000», legacy
	// save — тоже с маской; desired-литерал — без) не должна пложить
	// missing[] — переприменение desired решает рассинхрон fp-каналом того
	// же тика. Здесь пин: синхронный desired и снятая маска печати mark
	// сверку НЕ ломают.
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(c4NFTListing4("10.54.1.0/24"), ksChain4, c4Kill(), true, want)
	if len(b.missing) != 0 {
		t.Fatalf("sync listing должен сходиться: %v", b.missing)
	}
	b2 := killParseFamily(strings.ReplaceAll(c4NFTListing4("10.54.1.0/24"),
		"--mark 0x7000000/0x7000000", "--mark 0x7000000"), ksChain4, c4Kill(), true, want)
	if len(b2.missing) != 0 {
		t.Fatalf("печать mark без явной маски (volatile-форма) не должна пложить missing: %v", b2.missing)
	}
}

// N6: mainline iptables (и Entware) не знают --hashlimit-srcip-mask;
// кап-проба опцию не валидирует → чинится эмиттер.
func TestC4_EmitterHashlimitSrcmask(t *testing.T) {
	s4 := killswitchScript4(c4Segs(), c4Kill(), true)
	s6 := killswitchScript6(c4Segs(), c4Kill())
	for _, s := range []string{s4, s6} {
		if strings.Contains(s, "srcip-mask") {
			t.Fatal("эмиттер пишет --hashlimit-srcip-mask — в mainline libxt_hashlimit такой опции нет (1.8.11: только hashlimit-srcmask) — на хостах с живым xt_hashlimit верб KGATE_FAIL'ит вечно (N6)")
		}
	}
	if !strings.Contains(s4, "--hashlimit-srcmask 32") {
		t.Error("KILLSWITCH4 потерял --hashlimit-srcmask 32 (v4 per-srcip)")
	}
	if !strings.Contains(s6, "--hashlimit-srcmask 128") {
		t.Error("KILLSWITCH6 потерял --hashlimit-srcmask 128 (v6 per-srcip, каскад P2)")
	}
	// кап-проба обязана валидировать форму верба, которым пользуется эмиттер
	d := &Daemon{shRunFn: func(string) string { return "" }}
	var probe string
	d.shRunFn = func(script string) string { probe = script; return "" }
	d.capHashlimit(func(string) {})
	if !strings.Contains(probe, "--hashlimit-srcmask") {
		t.Error("capHashlimit-проба не покрывает опцию srcmask — кап «валиднее» только если пробует реальный верб (N6)")
	}
}

// missingHas — хотя бы одна missing-строка (desired-формат, см.
// ksDesiredRules: без префикса бинаря) содержит frag.
func missingHas(missing []string, frag string) bool {
	for _, m := range missing {
		if strings.Contains(m, frag) {
			return true
		}
	}
	return false
}

// missingHasInOnly — есть ли в missing строка с "-i utkg" (для гранулярной
// проверки TCPMSS: подменён только -o кламп).
func missingHasInOnly(missing []string, frag string) bool {
	for _, m := range missing {
		if strings.Contains(m, "-i utkg") && strings.Contains(m, frag) {
			return true
		}
	}
	return false
}

// ---- N2: backslash-экран внутри кавычного --comment ----

func TestC4_KsFields_EscapedQuote(t *testing.T) {
	fs, qs, unbal := ksFields(`-A INPUT -m comment --comment "a\" -i utkg -j ACCEPT"`)
	if len(fs) != 6 || !qs[5] {
		t.Fatalf("экранированная кавычка ломает склейку comment-токена (N2): fields=%d quoted=%v (%v)", len(fs), qs, fs)
	}
	if fs[5] != `a" -i utkg -j ACCEPT` {
		t.Errorf("comment-значение исказилось: %q", fs[5])
	}
	if unbal {
		t.Error("сбалансированная строка с экранированием помечена unbalanced")
	}
	// экранированный обратный слэш: "a\\" → текст a\ (следующий символ literal)
	fs2, qs2, _ := ksFields(`--comment "a\\" -j ACCEPT`)
	if len(fs2) != 4 || !qs2[1] || fs2[1] != `a\` {
		t.Fatalf("\\\\ внутри кавычки должен давать literal-слэш, а не экранировать кавычку: %q (quoted=%v)", fs2, qs2)
	}
	// legacy-сырая печать (нечётные кавычки, неэкранированный " внутри) —
	// unbalanced: строка не разбивается полями (fail-safe, нет present-вердикта)
	if _, _, ub := ksFields(`-A INPUT -m comment --comment "a" -i utkg -j ACCEPT"`); !ub {
		t.Error("нечётное число кавычек должно давать unbalanced (legacy-сырая печать)")
	}
}

// Векторы S3-рецидива (capture security-ноги): экранированная кавычка в
// comment не должна подделывать guard/INPUT/kill-биты.
func TestC4_EscapedComment_NoForgery(t *testing.T) {
	nftInput := `-A INPUT -p tcp -m comment --comment "a\" -i utkg -j ACCEPT"`
	if b := killParseFamily(nftInput, ksChain4, ksKill{}, false, ""); b.inputOK {
		t.Fatal("FORGERY (nft-экран): comment подделал INPUT-accept tun")
	}
	guardNft := "-N KILLSWITCH4\n" + `-A KILLSWITCH4 -p tcp -m comment --comment "g\" -o utkg"`
	if b := killParseFamily(guardNft, ksChain4, ksKill{}, false, ""); b.guardOK {
		t.Fatal("FORGERY (nft-экран): хвост comment подделал гард -o utkg")
	}
	killNft := "-N KILLSWITCH4\n" + `-A KILLSWITCH4 -s 10.54.1.0/24 -m comment --comment "k\" -o eth3 -j REJECT --reject-with icmp-host-prohibited"`
	if b := killParseFamily(killNft, ksChain4, ksKill{Wan: "eth3"}, true, ""); b.killOK {
		t.Fatal("FORGERY (nft-экран): хвост comment подделал kill-REJECT")
	}
	// legacy-сырая (неэкранированная) печать comment с кавычкой — строка с
	// рваной кавотацией не даёт ни одного поля (unbalanced-скип)
	if b := killParseFamily(`-A INPUT -m comment --comment "a" -i utkg -j ACCEPT"`, ksChain4, ksKill{}, false, ""); b.inputOK {
		t.Fatal("FORGERY (legacy-сырая): нечётная кавычка подделала INPUT-accept")
	}
	if g := killGhostClasses(`-A SBRAW -m comment --comment "was: -N KILLSWITCH4 + -A INPUT -i utkg -j ACCEPT" -j RETURN`, "", true, true); len(g) != 0 {
		t.Fatalf("экранированный comment раздул ghost-детект: %v", g)
	}
	// обратный край: настоящий INPUT-accept по-прежнему читается
	if b := killParseFamily("-A INPUT -i utkg -j ACCEPT", ksChain4, ksKill{}, false, ""); !b.inputOK {
		t.Fatal("легитимный INPUT-accept перестал читаться")
	}
}

// ---- ОБЩИЙ ПРИМИТИВ окна: dnshealth-близнец обязан уважать mtime-границу
// (rows живут в reinstall_survivor_test.go/TestWindowProbeParity…; здесь —
// прямой контур зонда с контролируемым mtime) ----

func TestC4_WindowProbe_MtimeBounded(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()
	write := func(body string, mtAgo time.Duration) {
		p := filepath.Join(dir, "reinstall.window")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := time.Now().Add(-mtAgo)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	probe := fileOperationWindowProbe(dir)
	// битое тело + mtime старше TTL: окно НЕ вечно (прежний зонд: owns=true
	// навсегда — W2-2/F-2 незакрытый близнец)
	write("total junk {{{", reinstallSurvivorTTL+2*time.Minute)
	if who, owns := probe(); owns {
		t.Fatalf("битый штамп с протухшим mtime владеет машиной вечно (dnshealth-близнец не мигрирован): %q", who)
	}
	// то же тело, свежий mtime — fail-closed живое сохраняется
	write("total junk {{{", time.Minute)
	if _, owns := probe(); !owns {
		t.Fatal("битый штамп со свежим mtime обязан быть живым (fail-closed до границы)")
	}
	// LEGACY с часами писателя вперёд + mtime старше TTL — тоже снятие
	write(fmt.Sprintf("opened=%d\nop=reinstall\n", now+3600), reinstallSurvivorTTL+time.Minute)
	if who, owns := probe(); owns {
		t.Fatalf("LEGACY future-opened с протухшим mtime = вечное окно у зонда: %q", who)
	}
	// строгий будущий opened + свежий mtime — fail-closed живое
	write(fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/var/rollback/blue\n", now+3600), time.Minute)
	if _, owns := probe(); !owns {
		t.Fatal("future-opened со свежим mtime обязан быть живым")
	}
}

// ---- N4 (routes-зона): мусорный штамп с древним mtime ≠ вечный отказ ----

func TestC4_RoutesRollback_CorruptStampStaleMtime_Passes(t *testing.T) {
	dir := t.TempDir()
	d := &Daemon{intentPath: filepath.Join(dir, "intent")}
	p := d.reinstallWindowStampPath()
	if err := os.WriteFile(p, []byte("opened=не-число\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Add(-reinstallSurvivorTTL - 3*time.Minute)
	if err := os.Chtimes(p, ts, ts); err != nil {
		t.Fatal(err)
	}
	var logs []string
	if err := d.RoutesRollbackCoordinationRefusal(func(s string) { logs = append(logs, s) }); err != nil {
		t.Fatalf("непарсируемый штамп с mtime старше TTL даёт ВЕЧНЫЙ отказ rollback (N4; паритет MtimeBounded reinstall/self-stop): %v", err)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "mtime") || !strings.Contains(joined, "ГРОМКО") {
		t.Errorf("проход обязан быть ГРОМКО озвучен с mtime-причиной (не тихий): %v", logs)
	}
}

func TestC4_RoutesRollback_CorruptStampFreshMtime_StillRefuses(t *testing.T) {
	dir := t.TempDir()
	d := &Daemon{intentPath: filepath.Join(dir, "intent")}
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte("opened=не-число\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.RoutesRollbackCoordinationRefusal(func(string) {}); err == nil {
		t.Fatal("битый штамп со СВЕЖИМ mtime обязан отказывать (fail-closed в границе)")
	}
}

// ---- boundary recheck (design F-1): тихий skip при живом окне ----

func TestC4_QuietSkip_RecheckAtWindowExpiry(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	d.cfg.Daemon.AutoupDelay = "1ms"
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSelfStopStamp(t, d, 3*time.Second)
	// окно деплоя умирает через ~3с (возраст почти = TTL; Unix() целое —
	// margin ≥2с, чтобы к моменту сверки возраст гарантированно пересёк TTL)
	rem := 3 * time.Second
	ep := time.Now().Add(-(deployInFlightWindow - rem)).Unix()
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(ep)), 0o644); err != nil {
		t.Fatal(err)
	}
	d.consumeSelfStopAtBoot(func(string) {})
	var mu sync.Mutex
	var lines []string
	log := func(s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() }
	d.bootAutoup(log)
	mu.Lock()
	joined := strings.Join(lines, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "пропущен") || !strings.Contains(joined, "живо") {
		t.Fatalf("precondition: тихий skip с названным владельцем окна: %q", joined)
	}
	// деплой умер посреди окна (штамп не пере-поднят): через TTL-остаток
	// туннель низ при intent=down неотличим от операторского off (сломан
	// дискриминатор AL M6.2) — до C2 была хоть ГРОМКАЯ строка, теперь
	// обязательна отложенная одноразовая сверка.
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		joined = strings.Join(lines, "\n")
		mu.Unlock()
		if strings.Contains(joined, "ГРОМКО") && strings.Contains(joined, "kgate toggle on") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("quiet-skip при умершем посреди окна операции — тихая дыра навсегда (F-1: нет отложенной сверки на истечение TTL): %q", joined)
		}
		time.Sleep(25 * time.Millisecond)
	}
	// одноразовость: ещё пара интералов — новой ГРОМКОЙ строки нет
	n := strings.Count(joined, "ГРОМКО")
	time.Sleep(3 * rem)
	mu.Lock()
	joined = strings.Join(lines, "\n")
	mu.Unlock()
	if got := strings.Count(joined, "ГРОМКО"); got != n {
		t.Fatalf("сверка не одноразовая (шум повторяется): %v", joined)
	}
}

func TestC4_QuietSkip_WindowReArmed_StaysSilent(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	d.cfg.Daemon.AutoupDelay = "1ms"
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSelfStopStamp(t, d, 3*time.Second)
	ep := time.Now().Add(-(deployInFlightWindow - 5*time.Second)).Unix()
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(ep)), 0o644); err != nil {
		t.Fatal(err)
	}
	d.consumeSelfStopAtBoot(func(string) {})
	var mu sync.Mutex
	var lines []string
	log := func(s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() }
	d.bootAutoup(log)
	// операция пережила nominal-экспайр: за 100мс до срабатывания — свежий
	// штамп (долгий деплой). Живое окно владеет машиной — НЕ кричать
	// (обратный край: не вернуть шум на каждом живом деплое).
	time.Sleep(150 * time.Millisecond)
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(time.Now().Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	mu.Lock()
	joined := strings.Join(lines, "\n")
	mu.Unlock()
	if strings.Contains(joined, "ГРОМКО") {
		t.Fatalf("громкая строка при ЖИВОМ (перезаряженном) окне — шум на деплое вернулась: %q", joined)
	}
}

// ---- scope-форма KN (design F-7): v6 off/undeclared ≠ unknown ----

func TestC4_Observed_KNIPv6Off_ScopePresent(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{ip6Broken: true} // KN-норма: ip6tables на хосте нет
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.cfg.Policies.IPv6.Mode = "" // не декларирован (fillDefaults-минимум тестов)
	d.tunTick(logs.add)
	mark := f.mark()
	logs.lines = nil
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	// C5 (QA F-4/W3): мёртвая строка была ассертом — латинская «b» в
	// «kill-прoba» не встречалась НИ в проде, НИ в пине ниже, и `_ = c`
	// глушил это. Теперь проверка реальная: если продакшн-текст набит
	// латиницей (опечатка), русскоязычный пин ниже даст 0 == 0 и смолчит —
	// ловим прямо здесь.
	if c := logs.count("kill-прoba не читается"); c != 0 {
		t.Errorf("продакшн-строка набита латиницей («прoba») — пин ниже слеп: %v", logs.lines)
	}
	if c := strings.Count(strings.Join(logs.lines, "\n"), "kill-проба не читается"); c != 0 {
		t.Errorf("sig-unknown warn на хосте, где v6 семья не применима (undeclared mode) — warn-storm каждый бут (F-7): %v", logs.lines)
	}
	got := d.killSwitchObservedField(d.entryNow())
	if !strings.HasPrefix(got, "present") {
		t.Fatalf("гард зелёный в применимой области, а observed не present: %q", got)
	}
	if !strings.Contains(got, "v6 off/undeclared") {
		t.Errorf("adдитивная scope-форма потерялась: %q", got)
	}
	if strings.Contains(got, "unknown") {
		t.Errorf("v6-нечитаемая при недекларированной оси всё ещё unknown: %q", got)
	}
	_ = mark
	// обратный край: задекларированный tunnel — v6 в обязанности входит,
	// нечитаемая проба обязана оставаться честным unknown
	d2, logs2 := tunTickKS4Daemon(t, &ksStateTables{ip6Broken: true}, &hok, &wok)
	d2.cfg.Policies.IPv6.Mode = model.IPv6Tunnel
	d2.tunTick(logs2.add)
	logs2.lines = nil
	d2.tunTick(logs2.add)
	if got := d2.killSwitchObservedField(d2.entryNow()); !strings.Contains(got, "unknown (проба не читается") {
		t.Errorf("tunnel-режим при нечитаемой v6 обязан оставаться unknown (fail-closed доктрина): %q", got)
	}
	if c := strings.Count(strings.Join(logs2.lines, "\n"), "kill-проба не читается"); c != 1 {
		t.Errorf("tunnel-режим потерял sig-unknown warn-once (ровно 1 надо): %d", c)
	}
	// C5 (W3q-1) binding-ряд: глобальная ось НЕ декларирована/заблокирована,
	// но сегмент привязан в tunnel (EffectiveIPv6 сильнее mode, ADR-0002 п.1).
	// Прежний предикат читал только глобальный mode → scope-форма
	// «v6 off/undeclared» при декларированном через сегмент v6-гарде:
	// обязательный гард отсутствовал МОЛЧА, sig-unknown не вооружался,
	// 5-я форма observed врела. Тот же хост без ip6tables.
	d3, logs3 := tunTickKS4Daemon(t, &ksStateTables{ip6Broken: true}, &hok, &wok)
	d3.cfg.Policies.IPv6.Mode = model.IPv6Block
	sb := d3.cfg.Policies.SegmentBindings["Home"]
	sb.IPv6 = model.IPv6Tunnel
	d3.cfg.Policies.SegmentBindings["Home"] = sb
	d3.tunTick(logs3.add)
	logs3.lines = nil
	d3.tunTick(logs3.add)
	if got := d3.killSwitchObservedField(d3.entryNow()); !strings.Contains(got, "unknown (проба не читается") || strings.Contains(got, "v6 off/undeclared") {
		t.Errorf("сегментный tunnel не делает v6 обязательной (binding-ряд W3q-1): %q", got)
	}
	if c := strings.Count(strings.Join(logs3.lines, "\n"), "kill-проба не читается"); c != 1 {
		t.Errorf("binding-tunnel потерял sig-unknown warn-once (ровно 1 надо): %d", c)
	}
}

// ---- per-family episode-возраст (quality W2-5) ----

func TestC4_BadSince_PerFamilyEpisodeSurvivesUnreadableTick(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	good := ksFamilyBits{chainPresent: true, guardOK: true, jumpPos1: true, inputOK: true}
	bad := ksFamilyBits{chainPresent: true} // guard/джуп/INPUT сняты
	// тик 1: v4 читаемый bad — эпизод v4 начался
	d.storeKsObserved(bad, good, true, true, ksKill{})
	s1 := d.ksObs.Load().(ksObsSnap)
	if s1.badSince.IsZero() {
		t.Fatal("precondition: bad-эпизод v4 не запомнен")
	}
	// тик 2: v4 СВАЛИЛАСЬ в нечитаемую, v6 зелёная — прежний scopeGood
	// сбрасывал badSince и эпизод v4 терялся (W2-5)
	d.storeKsObserved(ksFamilyBits{}, good, false, true, ksKill{})
	s2 := d.ksObs.Load().(ksObsSnap)
	if s2.badSince.IsZero() || !s2.badSince.Equal(s1.badSince) {
		t.Fatalf("эпизод v4 потерян на partially-unknown тике (badSince сброшен): было %v, стало %v", s1.badSince, s2.badSince)
	}
	// тик 3: v4 вернулась читаемой bad — тот же эпизод (возраст продолжает
	// считаться от перехода), а не новый обнулённый счётчик
	d.storeKsObserved(bad, good, true, true, ksKill{})
	s3 := d.ksObs.Load().(ksObsSnap)
	if s3.badSince.IsZero() || !s3.badSince.Equal(s1.badSince) {
		t.Fatalf("возраст эпизода v4 пересчитан (tik3): %v vs %v", s3.badSince, s1.badSince)
	}
	// выздоровление v4 читаемо-зелёным — эпизод закрыт
	d.storeKsObserved(good, good, true, true, ksKill{})
	s4 := d.ksObs.Load().(ksObsSnap)
	if !s4.badSince.IsZero() {
		t.Fatalf("читаемое восстановление не сбросило эпизод: %v", s4.badSince)
	}
}

// ---- facts/per-family (а): тексты vs код (ok4||ok6) — комментарий-пин ----

func TestC4_FactAt_TextsMatchCode(t *testing.T) {
	// код storeKsObserved двигает ksFactAt при ЛЮБОЙ читаемой семье
	// (ok4||ok6); тексты поля/структуры обязаны говорить то же (W2-4).
	d := &Daemon{cfg: &model.Config{}}
	good := ksFamilyBits{chainPresent: true, guardOK: true, jumpPos1: true, inputOK: true}
	d.storeKsObserved(ksFamilyBits{}, good, false, true, ksKill{}) // только v6 читаема
	if d.ksFactAt.IsZero() {
		t.Fatal("факт с единственной читаемой семьёй не обновил ksFactAt (тексты обещают ok4||ok6, код должен соответствовать)")
	}
	// пин формулировок: «полностью читаемая» в комментах зоны C4
	for _, f := range []string{"daemon.go", "tun_apply.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("%s не читается: %v", f, err)
		}
		if strings.Contains(string(b), "полностью читаемой свёрки") || strings.Contains(string(b), "полностью читаемая свёрка") {
			t.Errorf("%s: текст «полностью читаемая свёрка» разъезжается с кодом (ok4||ok6) — W2-4", f)
		}
	}
}

// ---- cfg-interval ETA (security N5 + design F-5) ----

func TestC4_TickBase_FromConfigInterval(t *testing.T) {
	mk := func(interval string) *Daemon {
		cfg := &model.Config{}
		cfg.Tun.EntryFailover = []string{"hy2-a", "hy2-b"}
		cfg.Daemon.Interval = interval
		return &Daemon{cfg: cfg}
	}
	if got := mk("60s").failoverStatusField(); !strings.Contains(got, "~"+fmt.Sprint(entryProbeEveryTicks*60)+"s)") {
		t.Fatalf("pending-строка при interval=60s: %q — ETA должно выводиться из ЭФФЕКТИВНОГО интервала cfg (2×60=120s), не из константы ×15 (N5/F-5)", got)
	}
	if got := mk("").failoverStatusField(); !strings.Contains(got, "~"+fmt.Sprint(entryProbeEveryTicks*int(supervisorTickDefault/time.Second))+"s)") {
		t.Fatalf("недекларированный interval должен давать дефолт %v: %q", supervisorTickDefault, got)
	}
}

// ---- ksRealPrint — конвертер desired-литералов фейка в реальную -S-печать ----

// Стиль 1 — iptables-nft 1.8.11 (capture security-ноги), стиль 2 — legacy
// (Entware, `-m %s` безусловно, длинные unit-спеллинги). Применяется
// ksStateTables.listing() к цепочечным правилам (printStyle≠0).
func ksRealPrint(lines []string, style int) []string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		switch style {
		case 1:
			l = strings.ReplaceAll(l, "-p tcp --tcp-flags", "-p tcp -m tcp --tcp-flags")
			l = strings.ReplaceAll(l, "-p icmp --icmp-type echo-request", "-p icmp -m icmp --icmp-type 8")
			l = strings.ReplaceAll(l, "-p ipv6-icmp --icmpv6-type echo-request", "-p ipv6-icmp -m icmp6 --icmpv6-type 128")
			l = strings.ReplaceAll(l, "--hashlimit-above 30/second", "--hashlimit-above 30/sec")
			// C5 (W3-QA N1/F-3): capture nft 1.8.11 печатает coarse-unit'ом
			// (print_rate таблица day/hour/min/sec): 120/minute → «120/min»,
			// НЕ «2/sec» (прежний фейк выдумывал секундный спеллинг); и
			// connlimit — под протокольным алиасом «-m tcp», а не именем
			// модуля (verbatim-строка capture).
			l = strings.ReplaceAll(l, "--hashlimit-above 120/minute", "--hashlimit-above 120/min")
			l = strings.ReplaceAll(l, "-p tcp -m connlimit --connlimit-above", "-p tcp -m tcp --connlimit-above")
			l = strings.ReplaceAll(l, "--hashlimit-srcip-mask 32 ", "")
			l = strings.ReplaceAll(l, "--hashlimit-srcip-mask 128 ", "")
			l = strings.ReplaceAll(l, "--hashlimit-srcmask 32 ", "")
			l = strings.ReplaceAll(l, "--hashlimit-srcmask 128 ", "")
		case 2:
			// legacy-ветвь 1.8.11 (xshared.c print_match_save «-m %s» всем
			// match'ам — desired и так печатает имена, конвертер трогает
			// только implicit-модули и rate): hashlimit_mt_save — те же
			// print_rate короткие спеллинги, connlimit — СВОИМ именем.
			l = strings.ReplaceAll(l, "-p tcp --tcp-flags", "-p tcp -m tcp --tcp-flags")
			l = strings.ReplaceAll(l, "-p icmp --icmp-type echo-request", "-p icmp -m icmp --icmp-type 8")
			l = strings.ReplaceAll(l, "-p ipv6-icmp --icmpv6-type echo-request", "-p ipv6-icmp -m icmp6 --icmpv6-type 128")
			l = strings.ReplaceAll(l, "--hashlimit-above 30/second", "--hashlimit-above 30/sec")
			l = strings.ReplaceAll(l, "--hashlimit-above 120/minute", "--hashlimit-above 120/min")
			l = strings.ReplaceAll(l, "--hashlimit-srcip-mask 32 ", "")
			l = strings.ReplaceAll(l, "--hashlimit-srcip-mask 128 ", "")
			l = strings.ReplaceAll(l, "--hashlimit-srcmask 32 ", "")
			l = strings.ReplaceAll(l, "--hashlimit-srcmask 128 ", "")
		}
		out = append(out, strings.TrimSpace(l))
	}
	return out
}
