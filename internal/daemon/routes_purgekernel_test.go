// routes_purgekernel_test.go — v1.19.8 H5 (волна-H, директивы архкома):
// роутерный kernel-движок purge.
//
// Покрытие приёмки:
//   - ГЭП-4: правила 96/97 в свипе (ourPrefs) + del-до-пустого структурой:
//     ТРИ правила pref 97 = ТРИ opRuleDel (фикстура «3 правила pref 97»);
//   - ГЭП-3 plant «ложный ноль при подавленной ошибке busybox»: mock-ip
//     через ШВА KGATE_DAEMON_TRANSPORT=sh/KGATE_DAEMON_IP_BIN (real sh exec)
//     — табличные вербы рвутся rc=1 в stderr (Verbatim-форма Entware
//     busybox), вердикт обязан быть НЕ ok (unverified), а не чистота;
//   - ГЭП-6: non-default остатки таблиц — flush по ВСЕМ четырём таблицам
//     (pre-fix diffOps-селект пропускал таблицу без default-сигнатуры);
//   - ГЭП-1: классификация main-default (isp|kgate|none|unreadable),
//     снос kgate-строк + восстановление via/dev (round-trip mock);
//   - ГЭП-2: t2s0/hev — до PostNDM легитимны (не входят в left), после —
//     остатки; hev kill TERM→KILL с grace-seams;
//   - смешанные пары (маршрут жив при снятых цепях и наоборот) = FAIL;
//   - гейт: живой purge-lease авторизует, отсутствие/мёртвый/mусор — отказ.
package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- fake-транспорт с purge-kernel seam (netlink-подобная семантика) ----

type fakePKTransport struct {
	rules  []liveRule
	counts map[string]int // tableKey(fam,tbl) → число маршрутов
	// default-маршруты main (канонические строки)
	defs []string
	// defTables — tableKey → «в таблице ЕСТЬ default» (формирование
	// default-центричных сигнатур ReadLive — см. комментарий там)
	defTables map[string]bool
	// линки (utkg/t2s0)
	links map[string]bool
	// инъекции
	failReadLive int    // N>0: первые N вызовов ReadLive ошибаются (после — ок)
	refuseFlush  bool   // Apply: opTableFlush refuses
	refuseRule   bool   // Apply: opRuleDel refuses
	failLinkDel  string // DelLink этого линка = ошибка транспорта
	defsErr      bool   // DefaultRoutes = ошибка
	countsErr    bool   // TableCount = ошибка (busybox-класс на netlink-фейке)
	linkErr      bool   // LinkState = ошибка

	readCalls   int
	ops         []routeOp // записанные Apply-операции (порядок)
	delDefaults []string
	addDefault  []string // "via dev"
	delLinksLog []string
}

func (f *fakePKTransport) ReadLive() (liveSnapshot, error) {
	f.readCalls++
	if f.failReadLive > 0 {
		f.failReadLive--
		return liveSnapshot{}, fmt.Errorf("RTNETLINK: transport down (fake)")
	}
	snap := liveSnapshot{tables: map[string]string{}}
	snap.rules = append(snap.rules, f.rules...)
	for _, fam := range []routeFamily{famV4, famV6} {
		for _, tbl := range ownedTables(fam) {
			key := tableKey(fam, tbl)
			// сигнатура default-центрична (как в прод-транспортах): таблица с
			// non-default маршрутами даёт "" — тот самый класс пропуска
			// rollbackRoutes-селекта, который H5 обязан накрывать.
			if f.defTables[key] {
				snap.tables[key] = tunSignature
			}
		}
	}
	return snap, nil
}

func (f *fakePKTransport) Apply(ops []routeOp, logger func(string)) (int, bool) {
	fail := false
	for _, op := range ops {
		switch op.kind {
		case opRuleDel:
			if f.refuseRule {
				fail = true
				continue
			}
			for i, r := range f.rules {
				if r.id() == op.live.id() {
					f.rules = append(f.rules[:i:i], f.rules[i+1:]...)
					break
				}
			}
		case opTableFlush:
			if f.refuseFlush {
				fail = true
				continue
			}
			for _, k := range []string{tableKey(op.table.fam, op.table.table)} {
				delete(f.counts, k)
			}
		default:
			fail = true
		}
		f.ops = append(f.ops, op)
	}
	return len(ops), fail
}

func (f *fakePKTransport) TunPresent() bool { return f.links[tunIface] }

func (f *fakePKTransport) Subnets(string) ([]string, []string, error) {
	return nil, nil, nil
}

func (f *fakePKTransport) TableNonEmpty(fam routeFamily, table string) bool {
	return f.counts[tableKey(fam, table)] > 0
}

// purgeKernelTransport-сторона

func (f *fakePKTransport) DefaultRoutes() ([]string, error) {
	if f.defsErr {
		return nil, fmt.Errorf("main route read (fake): transport down")
	}
	return append([]string(nil), f.defs...), nil
}

func (f *fakePKTransport) DelDefault(route string) (int, error) {
	f.delDefaults = append(f.delDefaults, route)
	n := 0
	out := f.defs[:0]
	for _, l := range f.defs {
		if l == route {
			n++
			continue
		}
		out = append(out, l)
	}
	f.defs = out
	return n, nil
}

func (f *fakePKTransport) AddDefault(via, dev string) error {
	line := "default dev " + dev
	if via != "" {
		line = "default via " + via + " dev " + dev
	}
	f.defs = []string{line}
	f.addDefault = append(f.addDefault, via+" "+dev)
	return nil
}

func (f *fakePKTransport) LinkState(name string) (bool, error) {
	if f.linkErr {
		return false, fmt.Errorf("link %s: fake unreadable", name)
	}
	return f.links[name], nil
}

func (f *fakePKTransport) DelLink(name string) (bool, error) {
	if f.failLinkDel == name {
		return false, fmt.Errorf("link del %s: fake refused", name)
	}
	f.delLinksLog = append(f.delLinksLog, name)
	if !f.links[name] {
		return false, nil
	}
	f.links[name] = false
	return true, nil
}

func (f *fakePKTransport) TableCount(fam routeFamily, table string) (int, error) {
	if f.countsErr {
		return 0, fmt.Errorf("route show table %s: Invalid argument (fake)", table)
	}
	return f.counts[tableKey(fam, table)], nil
}

func newFakePK() *fakePKTransport {
	return &fakePKTransport{
		counts:    map[string]int{},
		links:     map[string]bool{},
		defTables: map[string]bool{},
	}
}

// ---- ГЭП-4 (корневая сторона): rollbackRoutes покрывает exit-правила 96/97,
// включая ТРИ правила на pref 97 (del-до-пустого структурой) ----

func TestRouteRollback_ExitPrefs96_97_H5(t *testing.T) {
	f := newFakeTransport()
	f.rules = []liveRule{
		{fam: famV4, pref: 96, tail: "from 192.168.1.86/32 to 192.168.1.0/24 lookup main"},
		{fam: famV4, pref: 97, tail: "from 192.168.1.86/32 lookup 5401"},
		{fam: famV4, pref: 97, tail: "from 192.168.1.87/32 lookup 5401"},
		{fam: famV4, pref: 97, tail: "from 192.168.1.88/32 lookup 5401"},
		{fam: famV4, pref: 102, tail: "from all fwmark 0x7300000 lookup 1007"},
	}
	e := &routeEngine{transport: f, warned: map[string]bool{}}
	n, err := e.rollbackRoutes(func(string) {})
	if err != nil {
		t.Fatalf("rollbackRoutes: %v", err)
	}
	if n < 4 {
		t.Fatalf("rollback должен снять 4 exit-правила (96 + 3×97), ops=%d", n)
	}
	del97 := 0
	for _, op := range f.ops {
		if op.kind == opRuleDel && op.live.pref == 97 {
			del97++
		}
	}
	if del97 != 3 {
		t.Errorf("три правила pref 97: del-ops %d, хочу 3 (ГЭП-4 del-до-пустого)", del97)
	}
	for _, r := range f.rules {
		if ourPrefs[r.pref] {
			t.Errorf("exit-правило pref=%d пережило rollback", r.pref)
		}
	}
	if len(f.rules) != 1 || f.rules[0].pref != 102 {
		t.Errorf("чужое правило ndm-марки не цело: %+v", f.rules)
	}
}

// ---- ГЭП-4: 96/97 в свипе + del-до-пустого при трёх pref 97 ----

func TestPurgeKernel_Rules96_97DelUntilEmpty_H5(t *testing.T) {
	f := newFakePK()
	f.rules = []liveRule{
		{fam: famV4, pref: 97, tail: "from 192.168.1.86/32 lookup 5401"},
		{fam: famV4, pref: 97, tail: "from 192.168.1.87/32 lookup 5401"},
		{fam: famV4, pref: 97, tail: "from 192.168.1.88/32 lookup 5401"},
		{fam: famV4, pref: 96, tail: "from 192.168.1.86/32 to 192.168.1.0/24 lookup main"},
		{fam: famV4, pref: 7900, tail: "from 192.168.1.0/24 lookup 5401"},
		// чужие (ndm-марки) — не трогаем
		{fam: famV4, pref: 102, tail: "from all fwmark 0x7300000 lookup 1007"},
		{fam: famV4, pref: 32766, tail: "from all lookup main"},
	}
	verdict, report := RunPurgeKernel(f, PurgeKernelOpts{Sweep: true, DelLinks: []string{tunIface}}, func(string) {})
	del97, del96 := 0, 0
	for _, op := range f.ops {
		if op.kind == opRuleDel && op.live.pref == 97 {
			del97++
		}
		if op.kind == opRuleDel && op.live.pref == 96 {
			del96++
		}
	}
	if del97 != 3 {
		t.Fatalf("три правила pref 97 обязаны дать ТРИ opRuleDel (ГЭП-4), got %d (ops=%d)", del97, len(f.ops))
	}
	if del96 != 1 {
		t.Fatalf("pref 96 (exit-LAN) не входит в свип — ourPrefs-покрытие ГЭП-4 потеряно, got %d", del96)
	}
	for _, r := range f.rules {
		if ourPrefs[r.pref] {
			t.Errorf("kgate-правило pref=%d пережило свип", r.pref)
		}
	}
	if len(f.rules) != 2 {
		t.Errorf("чужие правила пострадали: %+v", f.rules)
	}
	if verdict != "ok" {
		t.Fatalf("verdict %q, want ok\nотчёт:\n%s", verdict, strings.Join(report, "\n"))
	}
	// отчёт: PRE-факты видят 5 kgate-правил, POST — ноль
	if !strings.Contains(strings.Join(report, "\n"), "KGPK-PRE-RULES=5") ||
		!strings.Contains(strings.Join(report, "\n"), "KGPK-POST-RULES=0") {
		t.Fatalf("RULES-факты рассинхронизованы:\n%s", strings.Join(report, "\n"))
	}
}

// ---- ГЭП-6: non-default остатки таблиц flush'атся (rollback-селект их
// пропускал: default-центричная сигнатура) ----

func TestPurgeKernel_NonDefaultTableResidue_Flushed_H5(t *testing.T) {
	f := newFakePK()
	// таблица 5401 v4 ЖИВАЯ по маршрутам, но БЕЗ default-маршрута →
	// liveSnapshot-сигнатура "" — прежний diffOps rollback не ставил бы
	// opTableFlush вовсе (правила ушли, таблица жива: mixed-pair ложной чистоты)
	f.counts[tableKey(famV4, tblTunV4)] = 2
	verdict, report := RunPurgeKernel(f, PurgeKernelOpts{Sweep: true}, func(string) {})
	flushed := 0
	for _, op := range f.ops {
		if op.kind == opTableFlush && op.table.table == tblTunV4 {
			flushed++
		}
	}
	if flushed != 1 {
		t.Fatalf("non-default таблица 5401 не попала в flush (rollback-селект вернулась?): ops=%d", len(f.ops))
	}
	// все четыре таблицы flush-ятся безусловно (идемпотентность — прод-семантика)
	nFlush := 0
	for _, op := range f.ops {
		if op.kind == opTableFlush {
			nFlush++
		}
	}
	if nFlush != 4 {
		t.Fatalf("flush обязан идти по всем четырём таблицам (5401-5404, v4+v6), got %d", nFlush)
	}
	if verdict != "ok" {
		t.Fatalf("verdict %q, want ok\n%s", verdict, strings.Join(report, "\n"))
	}
	if !strings.Contains(strings.Join(report, "\n"), "KGPK-POST-KTABT=5401=empty") {
		t.Fatalf("KTABT-постфакт 5401 не пуст?:\n%s", strings.Join(report, "\n"))
	}
}

// ---- ГЭП-1: main-default классификация + снос + восстановление ----

func TestPurgeKernel_MainDefault_FlipRestore_H5(t *testing.T) {
	f := newFakePK()
	// инцидент 31.12 живьём: kernel-дефолт на Proxy0-устройство (ndm-литерал
	// «Proxy0» в листинге отсутствует — ГЭП-1 прежнего вердикта)
	f.defs = []string{"default dev t2s0 scope link"}
	f.counts = map[string]int{}
	// PRE-вердикт: kgate-флип виден (не «isp», не «unreadable»)
	_, pre := RunPurgeKernel(f, PurgeKernelOpts{}, func(string) {})
	if !strings.Contains(strings.Join(pre, "\n"), "KGPK-PRE-DEF=kgate") {
		t.Fatalf("flip default dev t2s0 не классифицирован kgate:\n%s", strings.Join(pre, "\n"))
	}
	// sweep с явным сносом + восстановлением ISP (литералы из routeBefore,
	// валидированные вызывающим)
	verdict, report := RunPurgeKernel(f, PurgeKernelOpts{
		Sweep:      true,
		DelDefault: []string{"default dev t2s0 scope link"},
		DefaultVia: "176.109.101.84",
		DefaultDev: "ppp0",
		BadVia:     []string{"203.0.113.77", "77.88.8.8"},
	}, func(string) {})
	joined := strings.Join(report, "\n")
	if !strings.Contains(joined, "KGPK-OP=default-del=1") {
		t.Fatalf("default-del не отчитался снесённым:\n%s", joined)
	}
	if !strings.Contains(joined, "KGPK-POST-DEF=isp") {
		t.Fatalf("после восстановления main-default не isp:\n%s", joined)
	}
	if verdict != "ok" {
		t.Fatalf("verdict %q, want ok (восстановленный ISP-дефолт)\n%s", verdict, joined)
	}
	// via из BadVia-множества тоже флип (И1: левый next-hop — не ISP-база)
	f2 := newFakePK()
	f2.defs = []string{"default via 203.0.113.77 dev eth3"}
	_, rep2 := RunPurgeKernel(f2, PurgeKernelOpts{BadVia: []string{"203.0.113.77"}}, func(string) {})
	if !strings.Contains(strings.Join(rep2, "\n"), "KGPK-PRE-DEF=kgate") {
		t.Fatalf("default via <kgate-ip> не классифицирован kgate:\n%s", strings.Join(rep2, "\n"))
	}
	// НЕТ дефолта вообще → none (ГЭП-1: «нет ISP-дефолта» отдельный класс)
	f3 := newFakePK()
	_, rep3 := RunPurgeKernel(f3, PurgeKernelOpts{}, func(string) {})
	if !strings.Contains(strings.Join(rep3, "\n"), "KGPK-PRE-DEF=none") {
		t.Fatalf("пустой main-default не классифицирован none:\n%s", strings.Join(rep3, "\n"))
	}
	// нечитаемый main → unreadable + unverified-вердикт (не «isp» вслепую)
	f4 := newFakePK()
	f4.defsErr = true
	verdict4, rep4 := RunPurgeKernel(f4, PurgeKernelOpts{}, func(string) {})
	if verdict4 == "ok" || !strings.Contains(strings.Join(rep4, "\n"), "KGPK-PRE-DEF=unreadable") {
		t.Fatalf("нечитаемый main-default обязан давать unverified-вердикт, verdict=%q\n%s", verdict4, strings.Join(rep4, "\n"))
	}
}

// t2s0/hev до PostNDM легитимны, после — остатки (ГЭП-2)

func TestPurgeKernel_T2S0Hev_Lifecycle_H5(t *testing.T) {
	savedPids := purgeHevPids
	defer func() { purgeHevPids = savedPids }()
	purgeHevPids = func() ([]string, bool) { return nil, true } // процессов нет

	// pre-ndm: t2s0 present + utkg present НЕ красят left (штатный data-path)
	f := newFakePK()
	f.links = map[string]bool{"utkg": false, "t2s0": true}
	verdict, report := RunPurgeKernel(f, PurgeKernelOpts{Sweep: true, DelLinks: []string{"t2s0", tunIface}, KillHev: true}, func(string) {})
	joined := strings.Join(report, "\n")
	if !strings.Contains(joined, "KGPK-OP=linkdel:t2s0=skipped(pre-ndm)") {
		t.Fatalf("pre-ndm снос t2s0 не заблокирован (ndm ещё владеет):\n%s", joined)
	}
	if !strings.Contains(joined, "KGPK-OP=kill-hev=skipped(pre-ndm)") {
		t.Fatalf("pre-ndm kill hev не заблокирован:\n%s", joined)
	}
	if verdict != "ok" {
		t.Fatalf("pre-ndm t2s0-legitimen, verdict должен быть ok, got %q\n%s", verdict, joined)
	}
	// utkg present при Sweep+DelLink utkg удаляется и входит в проверку поста
	f2 := newFakePK()
	f2.links = map[string]bool{"utkg": true, "t2s0": false}
	v2, r2 := RunPurgeKernel(f2, PurgeKernelOpts{Sweep: true, DelLinks: []string{tunIface}}, func(string) {})
	if v2 != "ok" {
		t.Fatalf("utkg удалён, но verdict %q:\n%s", v2, strings.Join(r2, "\n"))
	}
	// utkg НЕУДАЛИМ (transport error) → present в POST → mixed-pair FAIL
	f3 := newFakePK()
	f3.links = map[string]bool{"utkg": true}
	f3.failLinkDel = tunIface
	v3, r3 := RunPurgeKernel(f3, PurgeKernelOpts{Sweep: true, DelLinks: []string{tunIface}}, func(string) {})
	if v3 == "ok" || !strings.Contains(strings.Join(r3, "\n"), "KLINK=utkg=present") {
		t.Fatalf("выживший utkg не покрасил вердикт (смешанная пара):\nverdict=%q\n%s", v3, strings.Join(r3, "\n"))
	}
	// post-ndm: t2s0 present и живые hev = остатки
	purgeHevPids = func() ([]string, bool) { return []string{"4242"}, true }
	savedGrace1, savedGrace2 := hevTermGrace, hevKillGrace
	hevTermGrace, hevKillGrace = time.Millisecond, time.Millisecond
	defer func() { hevTermGrace, hevKillGrace = savedGrace1, savedGrace2 }()
	// hev живы после TERM+KILL (фейк всегда возвращает pid) → left>=1
	f4 := newFakePK()
	f4.links = map[string]bool{"t2s0": true}
	v4, r4 := RunPurgeKernel(f4, PurgeKernelOpts{Sweep: true, PostNDM: true, DelLinks: []string{"t2s0"}, KillHev: true}, func(string) {})
	joined4 := strings.Join(r4, "\n")
	if !strings.Contains(joined4, "KGPK-OP=kill-hev=left:") {
		t.Fatalf("неубиваемый hev не отражён в OP-отчёте:\n%s", joined4)
	}
	if v4 == "ok" || !strings.Contains(joined4, "KGPK-POST-HEV=running=1") || !strings.Contains(joined4, "KLINK=t2s0=present") {
		t.Fatalf("post-ndm остатки t2s0/hev не покрасили вердикт: verdict=%q\n%s", v4, joined4)
	}
	// в pre-ndm-прогоне живые hev НЕ входят в left (легитимный процесс Proxy0)
	f5 := newFakePK()
	v5, r5 := RunPurgeKernel(f5, PurgeKernelOpts{Sweep: true}, func(string) {})
	joined5 := strings.Join(r5, "\n")
	if !strings.Contains(joined5, "KGPK-POST-HEV=running=1") || v5 != "ok" {
		t.Fatalf("pre-ndm живые hev не должны красить вердикт (стек ещё может жить): verdict=%q\n%s", v5, joined5)
	}
}

// hev kill: TERM хватает (перескан пуст) — done; /proc нечитаем — FAIL-строка

func TestPurgeKernel_HevKillPaths_H5(t *testing.T) {
	savedPids := purgeHevPids
	savedT, savedK := hevTermGrace, hevKillGrace
	defer func() { purgeHevPids = savedPids; hevTermGrace, hevKillGrace = savedT, savedK }()
	hevTermGrace, hevKillGrace = time.Millisecond, time.Millisecond

	calls := 0
	purgeHevPids = func() ([]string, bool) {
		calls++
		if calls == 1 {
			return []string{"1"}, true // «пережил» только первый скан
		}
		return nil, true
	}
	dead, detail := purgeHevKill(func(string) {})
	if !dead || !strings.Contains(detail, "сняты") {
		t.Fatalf("TERM-достаточный случай: dead=%v detail=%q", dead, detail)
	}
	purgeHevPids = func() ([]string, bool) { return nil, false }
	dead, detail = purgeHevKill(func(string) {})
	if dead || !strings.Contains(detail, "недоказуема") {
		t.Fatalf("нечитаемый /proc обязан красить: dead=%v %q", dead, detail)
	}
}

// ---- ГЭП-3 plant: busybox mock-ip через sh-шов — ложного нуля нет ----

// mockBusyboxIP — POSIX sh-скрипт «ip» с поведением Entware busybox
// (поле 16.12, KN-1810 28.12): table-семантика отсутствует (route show/flush
// table → Invalid argument rc=1), main-таблица/линки/правила работают.
// Состояние — файлы в $MOCK_STATE (routes.v4/routes.v6/rules.v4/rules.v6/
// link.<name>).
const mockBusyboxIP = `#!/bin/sh
# state — env MOCK_STATE или <dir mock>/state (для env-шва, где sh()
# собирает окружение сам — daemonEnv не наследует os.Environ)
S="${MOCK_STATE:-$(dirname "$0")/state}"
FAM=v4
if [ "$1" = "-6" ]; then FAM=v6; shift; fi
if [ "$1" = "-4" ]; then shift; fi
if [ "$1" = "route" ] && [ "$2" = "show" ] && [ "$3" = "table" ]; then
  echo "Invalid argument \"$4\" to \"table ID\"" >&2; exit 1
fi
if [ "$1" = "route" ] && [ "$2" = "flush" ] && [ "$3" = "table" ]; then
  echo "Invalid argument \"$4\" to \"table ID\"" >&2; exit 1
fi
if [ "$1" = "route" ] && [ "$2" = "show" ]; then
  cat "$S/routes.$FAM" 2>/dev/null; exit 0
fi
if [ "$1" = "route" ] && [ "$2" = "del" ]; then
  shift 2
  pat="$*"
  L="$S/routes.$FAM.tmp"; : > "$L"
  found=0
  if [ -f "$S/routes.$FAM" ]; then
    while IFS= read -r line; do
      if [ "$found" = 0 ] && [ "$line" = "$pat" ]; then found=1; continue; fi
      printf '%s\n' "$line" >> "$L"
    done < "$S/routes.$FAM"
  fi
  if [ "$found" = 0 ]; then rm -f "$L"; echo "RTNETLINK answers: No such process" >&2; exit 2; fi
  mv "$L" "$S/routes.$FAM"; exit 0
fi
if [ "$1" = "route" ] && [ "$2" = "replace" ]; then
  shift 2
  L="$S/routes.$FAM.tmp"; : > "$L"
  if [ -f "$S/routes.$FAM" ]; then
    while IFS= read -r line; do
      case "$line" in default*) continue ;; esac
      printf '%s\n' "$line" >> "$L"
    done < "$S/routes.$FAM"
  fi
  printf 'default %s\n' "$*" >> "$L"
  mv "$L" "$S/routes.$FAM"; exit 0
fi
# листинг правил: и "ip rule", и "ip rule show" (sh-транспорт ReadLive зовёт
# голый rule — routes_sh.go:57, поле 16.12-контракт)
if [ "$1" = "rule" ] && [ "$2" != "del" ]; then cat "$S/rules.$FAM" 2>/dev/null; exit 0; fi
if [ "$1" = "rule" ] && [ "$2" = "del" ] && [ "$3" = "pref" ]; then
  pref="$4"
  L="$S/rules.$FAM.tmp"; : > "$L"
  found=0
  if [ -f "$S/rules.$FAM" ]; then
    while IFS= read -r line; do
      case "$line" in
        "$pref:"*) if [ "$found" = 0 ]; then found=1; continue; fi ;;
      esac
      printf '%s\n' "$line" >> "$L"
    done < "$S/rules.$FAM"
  fi
  if [ "$found" = 0 ]; then rm -f "$L"; echo "RTNETLINK answers: No such file or directory" >&2; exit 2; fi
  mv "$L" "$S/rules.$FAM"; exit 0
fi
if [ "$1" = "link" ] && [ "$2" = "show" ]; then
  if [ -e "$S/link.$3" ]; then echo "$3: <POINTOPOINT,MULTICAST,UP>"; exit 0; fi
  echo "Device \"$3\" does not exist." >&2; exit 1
fi
if [ "$1" = "link" ] && [ "$2" = "del" ]; then
  if [ -e "$S/link.$3" ]; then rm -f "$S/link.$3"; exit 0; fi
  echo "Cannot find device \"$3\"" >&2; exit 1
fi
echo "mock-ip: unexpected: $*" >&2
exit 1
`

func shRun(t *testing.T, stateDir string) func(string) string {
	t.Helper()
	return func(script string) string {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), "MOCK_STATE="+stateDir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "ERR(" + err.Error() + "): " + string(out)
		}
		return string(out)
	}
}

func newMockBusybox(t *testing.T, routesV4 string, rulesV4 string, links []string) (*shTransport, string) {
	t.Helper()
	dir := t.TempDir()
	ipPath := filepath.Join(dir, "ip")
	if err := os.WriteFile(ipPath, []byte(mockBusyboxIP), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "routes.v4"), []byte(routesV4), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "routes.v6"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.v4"), []byte(rulesV4), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.v6"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if err := os.WriteFile(filepath.Join(dir, "link."+l), []byte(l+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return newShTransport(ipPath, shRun(t, dir)), dir
}

// plant «ложный ноль при подавленной ошибке busybox»: sh-шов с mock-ip,
// табличные вербы которого рвутся rc=1 — вердикт НЕ ok, поверхности
// unreadable; прежний sh-счётчик purge на этом роутере печатал чистоту.
func TestPurgeKernel_BusyboxMock_NoFalseZero_H5(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh недоступен")
	}
	st, _ := newMockBusybox(t, "default dev t2s0 scope link\n", "97:\tfrom 192.168.1.86/32 lookup 5401\n", []string{"t2s0"})
	savedPids := purgeHevPids
	defer func() { purgeHevPids = savedPids }()
	purgeHevPids = func() ([]string, bool) { return []string{"4242"}, true }

	verdict, report := RunPurgeKernel(st, PurgeKernelOpts{Sweep: true, PostNDM: true, DelLinks: []string{"t2s0"}, KillHev: true}, func(string) {})
	joined := strings.Join(report, "\n")
	// table-семантика нечитаема → TABLES=unreadable + KTABT=unreadable +
	// KGPK=unverified (ни в коем случае не ok и не left=0)
	if verdict == "ok" {
		t.Fatalf("plant сработал вакуумом: busybox-отказ таблиц дал ok:\n%s", joined)
	}
	if verdict != "unverified" {
		t.Fatalf("неизмеримые таблицы обязаны дать unverified (не измерено = FAIL), got %q\n%s", verdict, joined)
	}
	for _, want := range []string{
		"KGPK-PRE-KTABT=5401=unreadable",
		"KGPK-POST-KTABT=5402=unreadable",
		"KGPK-UNVERIFIED=",
		"KGPK-TRANSPORT=sh-lab",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("busybox-plant отчёт не несёт %q:\n%s", want, joined)
		}
	}
	// main-default при этом ИЗМЕРЯЕМ (main-таблица busybox доступна): flip
	// t2s0 виден и классифицирован — ГЭП-1 на busybox-роутере наблюдаем
	if !strings.Contains(joined, "KGPK-PRE-DEF=kgate") {
		t.Fatalf("flip default dev t2s0 не классифицирован на busybox-модели:\n%s", joined)
	}
	// t2s0 снесён mock-link'ом (link-семантика busybox жива)
	if !strings.Contains(joined, "KGPK-POST-KLINK=t2s0=absent") {
		t.Fatalf("t2s0 не снят mock-линком:\n%s", joined)
	}
}

// через ШВЫ KGATE_DAEMON_TRANSPORT=sh / KGATE_DAEMON_IP_BIN (директива
// архкома): PurgeKernel обязан взять sh-транспорт ровно так же, как демон
// (лабораторный путь), и отчитаться sh-lab provenance'ом на mock-ip.

func TestPurgeKernel_EnvSeam_ShTransport_H5(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh недоступен")
	}
	dir := t.TempDir()
	ipPath := filepath.Join(dir, "ip")
	if err := os.WriteFile(ipPath, []byte(mockBusyboxIP), 0o755); err != nil {
		t.Fatal(err)
	}
	// state — рядом с мок-бинарём: через env-шов sh() исполняется с daemonEnv
	// (os.Environ не наследуется), поэтому MOCK_STATE не проходит — fallback
	// `<dir mock>/state` в самом скрипте
	sd := filepath.Join(dir, "state")
	if err := os.MkdirAll(sd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sd, "routes.v4"), []byte("default via 176.109.101.84 dev ppp0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"routes.v6", "rules.v4", "rules.v6"} {
		if err := os.WriteFile(filepath.Join(sd, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	savedPids := purgeHevPids
	defer func() { purgeHevPids = savedPids }()
	purgeHevPids = func() ([]string, bool) { return nil, true }

	t.Setenv("KGATE_DAEMON_TRANSPORT", "sh")
	t.Setenv("KGATE_DAEMON_IP_BIN", ipPath)
	tr := transportForEnv()
	st, ok := tr.(*shTransport)
	if !ok {
		t.Fatalf("KGATE_DAEMON_TRANSPORT=sh не дал sh-транспорт")
	}
	if st.ipBin != ipPath {
		t.Fatalf("KGATE_DAEMON_IP_BIN не подхвачен: %q", st.ipBin)
	}
	verdict, report := RunPurgeKernel(tr, PurgeKernelOpts{}, func(string) {})
	joined := strings.Join(report, "\n")
	if !strings.Contains(joined, "KGPK-TRANSPORT=sh-lab") {
		t.Fatalf("env-шов не отражён в provenance отчёта:\n%s", joined)
	}
	if !strings.Contains(joined, "KGPK-PRE-DEF=isp") {
		t.Fatalf("ISP-default (main via ppp0) не измерен sh-швом:\n%s", joined)
	}
	// таблицы unreadable → verdict unverified: даже через env-шов ложного нуля нет
	if verdict == "ok" || !strings.Contains(joined, "KTABT=5401=unreadable") {
		t.Fatalf("busybox-модель через env-шов дала %q без unreadable:\n%s", verdict, joined)
	}
}

// ---- смешанные пары (фикс 3) ----

func TestPurgeKernel_MixedPairs_Fail_H5(t *testing.T) {
	// пары «правила сняты, таблица жива» (flush refused)
	f := newFakePK()
	f.rules = []liveRule{{fam: famV4, pref: 97, tail: "from 192.168.1.86/32 lookup 5401"}}
	f.counts[tableKey(famV4, tblTunV4)] = 1
	f.defTables[tableKey(famV4, tblTunV4)] = true
	f.refuseFlush = true
	verdict, report := RunPurgeKernel(f, PurgeKernelOpts{Sweep: true}, func(string) {})
	joined := strings.Join(report, "\n")
	if verdict == "ok" || !strings.Contains(joined, "refused") {
		t.Fatalf("смешанная пара правила-сняты/таблица-жива не покрасила: %q\n%s", verdict, joined)
	}
	// обратная пара: таблицы пусты, default живёт на t2s0 (цепь снята,
	// маршрут жив) — left
	f2 := newFakePK()
	f2.defs = []string{"default dev t2s0 scope link"}
	f2.refuseRule = true
	f2.rules = []liveRule{{fam: famV4, pref: 97, tail: "from 192.168.1.86/32 lookup 5401"}}
	v2, r2 := RunPurgeKernel(f2, PurgeKernelOpts{Sweep: true}, func(string) {})
	if v2 == "ok" || v2 == "unverified" {
		t.Fatalf("refused-rule + kgate-default обязаны дать left=, got %q\n%s", v2, strings.Join(r2, "\n"))
	}
	if !strings.HasPrefix(v2, "left=") {
		t.Fatalf("формат вердикта left: %q", v2)
	}
	// ReadLive стабильно падает → POST unreadable → unverified (транзиентный
	// PRE-отказ при читаемом POST — честное измерение, вердикт не красит)
	f3 := newFakePK()
	f3.failReadLive = 99
	v3, r3 := RunPurgeKernel(f3, PurgeKernelOpts{}, func(string) {})
	if v3 != "unverified" {
		t.Fatalf("нечитаемое живое состояние = FAIL-вердикт, got %q\n%s", v3, strings.Join(r3, "\n"))
	}
	f3b := newFakePK()
	f3b.failReadLive = 1 // только PRE-чтение мимо: POST прочитан — вердикт ok честен
	if v3b, _ := RunPurgeKernel(f3b, PurgeKernelOpts{}, func(string) {}); v3b != "ok" {
		t.Fatalf(" транзиентный PRE-отказ не должен красить вердикт при читаемом POST, got %q", v3b)
	}
}

// ---- координационный гейт purge-режима (фикс 4) ----

func TestRoutesPurgeKernelCoordination_Lease_H5(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate-purge.lock")
	saved := purgeKernelLeasePath
	purgeKernelLeasePath = path
	defer func() { purgeKernelLeasePath = saved }()

	if err := RoutesPurgeKernelCoordinationRefusal(); err == nil {
		t.Fatal("отсутствующий lease обязан отказывать мутирующий режим")
	}
	// мёртвый pid (заведомо несуществующий)
	if err := os.WriteFile(path, []byte("4294967001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RoutesPurgeKernelCoordinationRefusal(); err == nil {
		t.Fatal("мёртвый pid под локом обязан отказывать")
	}
	// мусор
	if err := os.WriteFile(path, []byte("not-a-pid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RoutesPurgeKernelCoordinationRefusal(); err == nil {
		t.Fatal("мусорное тело lease обязан отказывать (fail-closed)")
	}
	// живой lease — pid текущего процесса
	if err := os.WriteFile(path, []byte(fmt.Sprint(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RoutesPurgeKernelCoordinationRefusal(); err != nil {
		t.Fatalf("живой purge-lease должен авторизовать глагол: %v", err)
	}
}

// путь lease обязан совпадать с деплойерским (purgeLeaseAcquireScript /
// реестр run-purge-lock): дрейф literals = гейт слепнет на роутере.
func TestPurgeKernelLeasePathParity_H5(t *testing.T) {
	if purgeKernelLeasePath != "/opt/var/run/kgate-purge.lock" {
		t.Fatalf("purgeKernelLeasePath %q разошёлся с деплойерским lease (run-purge-lock)", purgeKernelLeasePath)
	}
}

// badvia/dev-literals барьеры: sh AddDefault отвергает мусор (защита
// интерполяции), netlink AddDefault — не-IPv4 gateway.

func TestPurgeKernel_LiteralBarriers_H5(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh недоступен")
	}
	st, _ := newMockBusybox(t, "default dev utkg\n", "", nil)
	if err := st.AddDefault("300.1.1.1", ""); err == nil {
		t.Error("AddDefault пропустил не-IPv4 gateway")
	}
	if err := st.AddDefault("", "eth0;rm -rf /"); err == nil {
		t.Error("AddDefault пропустил dev вне charset (интерполяция в sh)")
	}
	if _, err := st.DelDefault("default"); err == nil {
		t.Error("DelDefault обязан требовать каноническую строку round-trip, а не голый default")
	}
	// round-trip del на mock: «default dev utkg» ушёл, state пуст
	n, err := st.DelDefault("default dev utkg")
	if err != nil || n != 1 {
		t.Fatalf("DelDefault round-trip: n=%d err=%v", n, err)
	}
	if _, err := st.LinkState("weird name!"); err == nil {
		t.Error("LinkState пропустил имя вне charset")
	}
}
