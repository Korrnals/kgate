package deploy

// Контент-гвард show-чтений (каскад волна-6/7 P2 + аддендум W6-sec) и
// полный shell-exec cleanliness-гейта. Полевой корень: окна деградации
// ndm-core (20.12) отдают текст ошибки ndmc при нулевой transport-ошибке —
// прежде он принимался за валидный образец, и греп-счётчики на нём давали
// 0 → ложный зелёный гейт при живом осиротевшем мосте.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
)

// ndmcWedgeText — полевая форма текста ошибки ndmc (окно деградации ndm-core
// 20.12 17:05–17:45: непустой вывод при нулевой ssh-ошибке, в поле — одна
// строка ~196Б), развёрнутая в клин-блок из ровно ndmMinConfigLines строк
// (микро-раунд-9 P2, W11-QA; развёртка ОТ КОНСТАНТЫ — мр-10 W12b-QA N-3:
// захардкоженная 100 при подъёме порога молча возвращала маскировку W11 —
// клин переставал доходить до порога и векторы слепли). Зачем развёртка:
// односторонняя фикстура (1 строка) маскировалась ПОРОГОМ — content=1 <
// ndmMinConfigLines, гвард отвергал её пороговой ногой ещё до сигнатуры,
// поэтому регистро-векторы (ToUpper/mixed) не ловили откат ToLower из
// ndmcGuardErrorHit (сюит зелёный — finding волны-11). Порог строк клин
// ПРОХОДИТ, и единственным reject-путём при лживом rc=0 остаётся
// сигнатурная нога — регистро-векторы дискриминативны в обе стороны
// (снятие ToLower красит и матрицу, и обёртку).
var ndmcWedgeText = strings.Repeat("[E] unable to connect to /var/run/ndm.core.socket (101 retries)\n", ndmMinConfigLines)

// belowThresholdLines — вектор «порог-1» (мр-10 W12b-QA N-3): строка на
// единицу НИЖЕ порога обязана отвергаться пороговой ногой — пин точного
// значения ndmMinConfigLines от константы (подъём порога красит вектор,
// без обновления пинов маскировка невозможна молча).
var belowThresholdLines = strings.Repeat("param value option\n", ndmMinConfigLines-1)

// fieldRouteTable — полевой рендер `show ip route` (зонд микро-раунда-7,
// 20.12 18:06 UTC, здоровое окно, pty-канал): ТАБЛИЧНАЯ форма — шапка
// «===…=== / Destination Gateway Interface F Metric», данные — bare-IP
// строки (default через Proxy0, LAN-сети, /32-пины ISP). Публичные адреса
// ISP владельца заменены на TEST-NET (RFC 5737) с сохранением формы —
// sha формы (не адресов) фиксируется: 11 строк данных, 0 ndm-секций.
// Байты (микро-раунд-8 W10-QA, одна оговорка вместо слитых чисел): 1100Б
// после StripANSI (фикстура), 1197Б сырых в поле — дельта = ANSI-хвосты pty
// (\x1b[K), снимаемые StripANSI до валидации. Прежние фикстуры
// «ip route 0.0.0.0/0 ISP» повторяли неверную веру
// в конфиг-форму RQ — общий гвард по ним отвергал ЗДОРОВЫЙ рендер.
const fieldRouteTable = "================================================================================\n" +
	"Destination         Gateway          Interface                        F  Metric\n" +
	"================================================================================\n" +
	"0.0.0.0/0           0.0.0.0          Proxy0                           U  1000\n" +
	"10.42.0.0/24        192.168.1.72     Home                             U  1000\n" +
	"10.54.1.0/30        0.0.0.0                                           U  1000\n" +
	"203.0.113.185/32    198.51.100.1     ISP                              U  1000\n" +
	"198.51.100.0/24     0.0.0.0          ISP                              U  1000\n" +
	"203.0.113.84/32     198.51.100.1     ISP                              U  1000\n" +
	"192.168.1.0/24      0.0.0.0          Home                             U  1000\n" +
	"192.168.2.0/24      0.0.0.0          Bridge1                          U  1000\n" +
	"192.168.3.0/24      0.0.0.0          Bridge2                          U  1000\n" +
	"198.51.100.4/32     198.51.100.1     ISP                              U  1000\n" +
	"198.51.100.5/32     198.51.100.1     ISP                              U  1000\n"

// fieldRouteTableClean — post-sweep форма (после снятия /32 ISP-пинов):
// PINS=0, гейт зелёный — честный рендер чистого роутера в момент гейта.
const fieldRouteTableClean = "================================================================================\n" +
	"Destination         Gateway          Interface                        F  Metric\n" +
	"================================================================================\n" +
	"0.0.0.0/0           0.0.0.0          Proxy0                           U  1000\n" +
	"192.168.1.0/24      0.0.0.0          Home                             U  1000\n"

// TestReadStateValidated_ContentGuard — матрица гварда (валидность образца,
// обе формы: конфиг + табличная) + обёртка end-to-end: невалидный образец =
// провал попытки (3 попытки — 2 ретрая, бэкофф 2s/4s), команда уходит с
// хвостом `; echo "NDMC_RC=$?"` (rc той же инвокации).
func TestReadStateValidated_ContentGuard(t *testing.T) {
	thresholdLines := strings.Repeat("param value option\n", ndmMinConfigLines)

	t.Run("матрица validNDMShowSample (конфиг-форма, ndmShapeConfig явно)", func(t *testing.T) {
		// Обёртка validNDMSample снесена (микро-раунд-8 W10-design, prod-dead):
		// матрица пиннит консервативный дефолт registry (незнакомая команда =
		// конфиг-форма) ЯВНЫМ ndmShapeConfig через реальную функцию гварда.
		cases := []struct {
			name string
			s    string
			want bool
		}{
			{"текст ошибки ndmc + rc=1 — не образец", ndmcWedgeText + "NDMC_RC=1\n", false},
			{"сигнатура ошибки при лживом rc=0", ndmcWedgeText + "NDMC_RC=0\n", false},
			// Вектор регистра (микро-раунд-8, дискриминативность —
			// микро-раунд-9 P2/W11-QA): клин-блок = 100 строк = порог, пороговая
			// нога ПРОПУСКАЕТ, и при снятом ToLower «UNABLE TO CONNECT…101
			// RETRIES» прошёл бы гвард целиком (red-check раунда-9 это ловил).
			{"регистр клин-текста не важен (единый registry)", strings.ToUpper(ndmcWedgeText) + "NDMC_RC=0\n", false},
			{"нет маркера — недоверенный (чей-то текст)", "ip route 0.0.0.0/0 ISP\n", false},
			{"короткий текст без секций и без смысла", "hello\nworld\nNDMC_RC=0\n", false},
			{"порог-1 строк без секций — ниже порога", belowThresholdLines + "NDMC_RC=0\n", false},
			{"порог строк — ровно ndmMinConfigLines", thresholdLines + "NDMC_RC=0\n", true},
			{"мини-конфиг с ndm-секцией", "ip route 0.0.0.0/0 ISP\nNDMC_RC=0\n", true},
			{"спуфинг маркера из тела — последний побеждает", "NDMC_RC=0\nip route 0.0.0.0/0 ISP\nNDMC_RC=1\n", false},
		}
		for _, tc := range cases {
			if got := validNDMShowSample(tc.s, ndmShapeConfig); got != tc.want {
				t.Fatalf("%s: validNDMShowSample=%v, хочу %v (%q)", tc.name, got, tc.want, tc.s)
			}
		}
	})

	t.Run("пер-командная форма: полевой табличный рендер RQ (микро-раунд-7)", func(t *testing.T) {
		// ЗДОРОВЫЙ полевой рендер обязан проходить гвард СВОЕЙ команды:
		// прежде общий конфиг-порог его отвергал (11 строк данных, 0
		// ndm-секций) — destroy кричал красным на здоровом роутере.
		if !validNDMShowSample(fieldRouteTable+"NDMC_RC=0\n", ndmShapeRouteTable) {
			t.Fatalf("полевой табличный рендер не проходит форму show ip route (регрессия P2)")
		}
		// …и отвергается конфиг-формой — это и есть прежний ложный красный
		// (таблица не несёт ndm-секций и короче порога 100 строк)
		if validNDMShowSample(fieldRouteTable+"NDMC_RC=0\n", ndmShapeConfig) {
			t.Fatalf("таблица прошла конфиг-форму — общий гвард вернулся (регрессия P2)")
		}
		// клин-текст и пустая таблица формой не служат
		if validNDMShowSample(ndmcWedgeText+"NDMC_RC=0\n", ndmShapeRouteTable) {
			t.Fatalf("клин-текст принят табличной формой")
		}
		headerOnly := fieldRouteTableClean[:strings.Index(fieldRouteTableClean, "0.0.0.0/0")]
		if validNDMShowSample(headerOnly+"NDMC_RC=0\n", ndmShapeRouteTable) {
			t.Fatalf("шапка без строк данных принята (0 строк данных)")
		}
		// конфиг-форма НЕ проходит как таблица (форма по команде, не общий знаменатель)
		if validNDMShowSample("ip route 0.0.0.0/0 ISP\nNDMC_RC=0\n", ndmShapeRouteTable) {
			t.Fatalf("конфиг-форма принята табличной формой команды")
		}
	})

	t.Run("registry команд → форма", func(t *testing.T) {
		if got := ndmShapeForCmd(`ndmc -c "show ip route"`); got != ndmShapeRouteTable {
			t.Fatalf("show ip route → %v, хочу табличную", got)
		}
		if got := ndmShapeForCmd(`ndmc -c "show running-config"`); got != ndmShapeConfig {
			t.Fatalf("show running-config → %v, хочу конфиг-форму", got)
		}
		if got := ndmShapeForCmd("unknown-show"); got != ndmShapeConfig {
			t.Fatalf("незнакомая команда → %v, хочу консервативную конфиг-форму", got)
		}
	})

	t.Run("обёртка: валидный образец — одна попытка, маркер-эхо в команде", func(t *testing.T) {
		var got []string
		fetch := func(cmd string) (string, error) {
			got = append(got, cmd)
			// ANSI-poison фикстуры волны-5: StripANSI ДО гварда — обязанность
			// обёртки (сырой маркер с \x1b-хвостом не матчился бы)
			return fieldRouteTable + "\x1b[KNDMC_RC=0\x1b[K\n", nil
		}
		out, ok := readStateValidatedRetrying(fetch, `ndmc -c "show ip route"`)
		if !ok {
			t.Fatalf("валидный образец отклонён")
		}
		if !strings.Contains(out, "NDMC_RC=0") {
			t.Fatalf("маркер потерян из вывода: %q", out)
		}
		if len(got) != 1 {
			t.Fatalf("валидный образец не должен ретраиться (%d попыток)", len(got))
		}
		if !strings.HasSuffix(got[0], `; echo "NDMC_RC=$?"`) {
			t.Fatalf("команда без хвоста rc-маркера: %q", got[0])
		}
	})

	t.Run("обёртка: текст ошибки ndmc — провал попытки: 3 попытки (2 ретрая, бэкофф 2s/4s)", func(t *testing.T) {
		attempts := 0
		fetch := func(cmd string) (string, error) {
			attempts++
			return ndmcWedgeText + "NDMC_RC=1\n", nil
		}
		if _, ok := readStateValidatedRetrying(fetch, `ndmc -c "show running-config"`); ok {
			t.Fatalf("текст ошибки ndmc принят за образец")
		}
		if attempts != 3 {
			t.Fatalf("невалидный образец обязан дать 3 попытки, было %d", attempts)
		}
	})

	t.Run("обёртка: RQ в клине (форма=текст ошибки) — тоже провал попытки", func(t *testing.T) {
		attempts := 0
		fetch := func(cmd string) (string, error) {
			attempts++
			return ndmcWedgeText + "NDMC_RC=0\n", nil
		}
		if _, ok := readStateValidatedRetrying(fetch, `ndmc -c "show ip route"`); ok {
			t.Fatalf("клин-текст принят табличной формой")
		}
		if attempts != 3 {
			t.Fatalf("3 попытки, было %d", attempts)
		}
	})

	// Регистро-вариант клина (микро-раунд-8 W10-sec, «единый registry»):
	// ack-нога (ndmcAckWedgeFailed) лоуэркейсила, валидатор show-чтений
	// матчил ndmcGuardErrRE в сыром регистре — «Unable to connect…» проходил
	// гвард чтений при том же тексте, отклонённом ack-ногой. Теперь одна
	// нога ndmcGuardErrorHit — регистр не важен на readStateValidated-канале.
	// Микс регистра (микро-раунд-9 P2, W11-QA): ОБЕ альтернативы сигнатуры
	// подняты на КАЖДОЙ строке — прежний Replace(...,1) поднимал первую
	// строку из четырёх, 3 lowercase «unable to connect» + lowercase
	// «retries» матчились сырой альтернацией в нижнем регистре, и откат
	// ToLower оставался зелёным (фикстура недискриминативна). Клин-блок =
	// порог (100 строк), пороговая нога пропускает — subtest режет снятие
	// ToLower напрямую.
	t.Run("обёртка: регистр клин-текста не важен (единый registry)", func(t *testing.T) {
		attempts := 0
		mixed := strings.NewReplacer("unable to connect", "Unable to connect", "retries", "Retries").Replace(ndmcWedgeText)
		fetch := func(cmd string) (string, error) {
			attempts++
			return mixed + "NDMC_RC=0\n", nil
		}
		if _, ok := readStateValidatedRetrying(fetch, `ndmc -c "show running-config"`); ok {
			t.Fatalf("клин-текст в смешанном регистре принят за образец")
		}
		if attempts != 3 {
			t.Fatalf("3 попытки, было %d", attempts)
		}
	})
}

// TestDeclarativeStages_WedgeReadFailsLoud — миграция декларативных стадий
// на readStateValidated (микро-раунд-7, аддендум W8-quality P2): в окне
// клина ndm-core голый readState принимал клин-текст → план на пустом парсе
// = ПОЛНЫЙ дельта-apply → вербы ack-ались ndmcVerbFailed (клин не содержит
// error[/system failed) → applied++ зелёная строка → save ack-ился →
// деплой ЗЕЛЁНЫЙ при ничем не применённых декларациях. Теперь клин = провал
// попытки гварда → стадия краснеет громко, ВЕРБОВ НОЛЬ (и save нет).
func TestDeclarativeStages_WedgeReadFailsLoud(t *testing.T) {
	c := &model.Config{}
	c.DNS.Hosts = map[string]string{"host.abyss.lab": "192.168.1.10"}
	c.DNS.Upstreams = []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoUDP}}
	r := New(c, false)
	verbs := 0
	tr := &fakeTransport{respond: func(script string) (string, error) {
		// verb-форма билдеров — одинарные кавычки; save — двойные
		if strings.Contains(script, "ndmc -c '") || strings.Contains(script, "system configuration save") {
			verbs++
		}
		return ndmcWedgeText + "NDMC_RC=0\n", nil
	}}
	r.ssh = tr
	out := captureStdout(t, r.DNSHosts)
	if !strings.Contains(out, "план на нечитаемом состоянии запрещён") {
		t.Fatalf("DNSHosts не отработал громкой строкой по клину:\n%s", out)
	}
	out2 := captureStdout(t, r.DNSUpstreams)
	if !strings.Contains(out2, "план на нечитаемом состоянии запрещён") {
		t.Fatalf("DNSUpstreams не отработал громкой строкой по клину:\n%s", out2)
	}
	if verbs != 0 {
		t.Fatalf("на клине стадия обязана молчать вербами, было %d:\n%s", verbs, strings.Join(tr.scripts, "\n"))
	}
	if r.Failures() != 2 {
		t.Fatalf("обе стадии обязаны красить (failures=%d)", r.Failures())
	}
}

// TestCleanlinessGate_FullRenderShellExec — полный рендер cleanliness-гейта
// (волна-6/7 P2): гейт извлекается из destroy-скриптов и исполняется через
// sh -c. Ноги: (а) wiring-пин heredoc-формы и отсутствия ndmc в рендере;
// (б) leftover → NS35=1 → exit≠0, чистый рендер → exit 0 и счётчики 0/0/0;
// (в) метасимвол-образец evil$(touch …) не исполняется shell'ом (квотированный
// heredoc), счётчики верны; (г) делимитер-таблица fail-loud на рендере.
func TestCleanlinessGate_FullRenderShellExec(t *testing.T) {
	runGate := func(t *testing.T, gate string) (int, string) {
		t.Helper()
		cmd := exec.Command("sh", "-c", gate)
		out, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(out)
		}
		if err != nil {
			t.Fatalf("sh -c гейта упал не кодом выхода: %v\n%s", err, out)
		}
		return 0, string(out)
	}

	// destroy-wiring: осиротевший v4-мост в образце (свип его снимает —
	// но гейт рендерится по ОБРАЗЦУ, а не по факту снятия) → NS35 обязан
	// сосчитать остаток.
	c := &model.Config{}
	c.Host = "router.local"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(script, "proc/net/fib_rules"):
			// H12: чистый роутер — гейт проходит до destroy-фаз теста
			return "KSTALE=0\n", nil
		case strings.Contains(script, "show running-config"):
			return "ip name-server 192.168.1.1:5354\nNDMC_RC=0\n", nil
		case strings.Contains(script, "show ip route"):
			return fieldRouteTableClean + "NDMC_RC=0\n", nil // полевой табличный рендер (микро-раунд-7)
		}
		return "", nil
	}}
	r.ssh = tr
	captureStdout(t, r.Destroy)

	gate := ""
	for _, s := range tr.scripts {
		if strings.Contains(s, "leftover=") {
			gate = s
		}
	}
	if gate == "" {
		t.Fatalf("гейт не отрендерился по валидным образцам:\n%s", strings.Join(tr.scripts, "\n"))
	}
	// (а) wiring-пин: heredoc-форма на месте; «ndmc» в гейте нет — образцы
	// через readStateValidated (канон волны-5, ndmc-внутри-скрипта не вернуть);
	// маркер-эхо команды readState в гейт не въезжает.
	if !strings.Contains(gate, "<<'KGATE_RC_EOF'") || !strings.Contains(gate, "<<'KGATE_RQ_EOF'") {
		t.Fatalf("в гейте нет квотированных heredoc'ов:\n%s", gate)
	}
	if strings.Contains(gate, "ndmc") {
		t.Fatalf("«ndmc» въехал в рендер гейта (откат к inline-форме):\n%s", gate)
	}
	// (б-1) wired-гейт с leftover: NS35=1 → exit≠0, счётчик различает.
	code, out := runGate(t, gate)
	if code == 0 {
		t.Fatalf("гейт с leftover :5354 обязан быть красным:\n%s", out)
	}
	if !strings.Contains(out, "name-server35=1") {
		t.Fatalf("NS35 не сосчитал leftover:\n%s", out)
	}

	// (б-2) чистый рендер: exit 0, счётчики 0/0/0 (образцы честных форм:
	// конфиг-форма RC без следов kgate + пост-sweep таблица RQ без пинов).
	cleanGate, err := cleanlinessGateScript(
		"ip name-server 192.168.1.53\nNDMC_RC=0\n",
		fieldRouteTableClean+"NDMC_RC=0\n")
	if err != nil {
		t.Fatalf("чистый рендер упал: %v", err)
	}
	code, out = runGate(t, cleanGate)
	if code != 0 {
		t.Fatalf("чистый гейт обязан быть зелёным (exit=%d):\n%s", code, out)
	}
	if !strings.Contains(out, "leftover=0 pins=0 name-server35=0") {
		t.Fatalf("счётчики чистого гейта не 0/0/0:\n%s", out)
	}

	// (б-3) PINS-счётчик на ПОЛЕВОЙ табличной форме (микро-раунд-7, пин
	// «живости» грепа против полевого рендера — прежде фикстура RQ была
	// конфиг-формой и счётчик на ней не проверялся): полная таблица несёт
	// 4 строки «/32 … ISP» → pins=4, гейт красный.
	pinsGate, err := cleanlinessGateScript(
		"ip name-server 192.168.1.53\nNDMC_RC=0\n",
		fieldRouteTable+"NDMC_RC=0\n")
	if err != nil {
		t.Fatalf("полевой рендер упал: %v", err)
	}
	code, out = runGate(t, pinsGate)
	if code == 0 {
		t.Fatalf("гейт с /32 ISP-пинами полевой таблицы обязан быть красным:\n%s", out)
	}
	if !strings.Contains(out, "pins=4") {
		t.Fatalf("PINS не досчитал 4 полевых пина:\n%s", out)
	}

	// (б-4) шов PINS/trim (микро-раунд-8, W10-sec; полная формулировка —
	// микро-раунд-9 W11-design+sec): легаси-индентированный рендер (все
	// bare-IP строки с отступом) проходит Go-гвард по TrimSpace
	// (ndmRouteRowRE на обрезанной строке), но PINS-греп column-0-якорен —
	// PINS=0 при живых пинах = fail-open. Гейт обязан краснеть ГРОМКО:
	// любая bare-IP строка с отступом (IPIND>0) → exit≠0 до счётчиков с
	// диагнозом «рендер с отступом — контракт column-0 нарушен»; формулировка
	// sed-free (grep -cE — Entware sed недоказан, прежний trim-счётчик без
	// sed молча давал 0 и выключал шов в поле).
	indented := "    " + strings.ReplaceAll(
		strings.TrimRight(fieldRouteTableClean, "\n"), "\n", "\n    ") + "\n"
	seamGate, err := cleanlinessGateScript(
		"ip name-server 192.168.1.53\nNDMC_RC=0\n",
		indented+"NDMC_RC=0\n")
	if err != nil {
		t.Fatalf("индентированный рендер упал: %v", err)
	}
	code, out = runGate(t, seamGate)
	if code == 0 {
		t.Fatalf("индентированный рендер обязан ронять гейт (PINS-шов fail-open):\n%s", out)
	}
	if !strings.Contains(out, "контракт column-0 нарушен") {
		t.Fatalf("диагноз column-0 не напечатан:\n%s", out)
	}

	// (б-5) гибридный рендер (микро-раунд-9 W11-sec+quality — вторая
	// формулировка того же шва, консенсус legs): column-0 default + только
	// индентированные /32-пины. Прежний шов [IPTRIM>0 && IPCOL0=0] пропускал
	// (column-0 не ноль), а PINS глядел только column-0 → индентированные
	// пины невидимы = fail-open окно частичного отступа. IPIND>0 роняет
	// гейт ДО счётчиков; полностью column-0 рендер остаётся зелёным (б-2).
	hybrid := fieldRouteTableClean +
		"    203.0.113.185/32    198.51.100.1     ISP                              U  1000\n"
	hybridGate, err := cleanlinessGateScript(
		"ip name-server 192.168.1.53\nNDMC_RC=0\n",
		hybrid+"NDMC_RC=0\n")
	if err != nil {
		t.Fatalf("гибридный рендер упал: %v", err)
	}
	code, out = runGate(t, hybridGate)
	if code == 0 {
		t.Fatalf("гибридный рендер (column-0 default + индентированные /32) обязан ронять гейт:\n%s", out)
	}
	if !strings.Contains(out, "контракт column-0 нарушен") || !strings.Contains(out, "с отступом=1") {
		t.Fatalf("диагноз гибрида column-0 не назвал индентированную строку:\n%s", out)
	}

	// (б-6) IPIND EOL-грань (микро-раунд-10 W12-sec P3): индентированная
	// bare-IP строка с IP НА КОНЦЕ строки (без whitespace после) — прежний
	// хвост грепа [[:space:]] требовал whitespace ПОСЛЕ IP и такую строку
	// пропускал (IPIND=0, PINS=0, gate exit 0 = fail-open). Хвост
	// ([[:space:]]|$) обязан досчитать строку и уронить гейт.
	eol := fieldRouteTableClean + "    203.0.113.186\n"
	eolGate, err := cleanlinessGateScript(
		"ip name-server 192.168.1.53\nNDMC_RC=0\n",
		eol+"NDMC_RC=0\n")
	if err != nil {
		t.Fatalf("EOL-рендер упал: %v", err)
	}
	code, out = runGate(t, eolGate)
	if code == 0 {
		t.Fatalf("индентированный bare-IP на EOL обязан ронять гейт (IPIND EOL-грань):\n%s", out)
	}
	if !strings.Contains(out, "контракт column-0 нарушен") || !strings.Contains(out, "с отступом=1") {
		t.Fatalf("диагноз column-0 не назвал EOL-строку:\n%s", out)
	}

	// (в) метасимвол-образец: evil$(touch …) живёт в квотированном heredoc'е —
	// shell его НЕ исполняет; счётчик красит (NS35=1), файла нет.
	evilPath := filepath.Join(t.TempDir(), "x")
	evilGate, err := cleanlinessGateScript(
		"ip name-server evil$(touch "+evilPath+"):5354\nNDMC_RC=0\n",
		fieldRouteTableClean+"NDMC_RC=0\n")
	if err != nil {
		t.Fatalf("evil-рендер упал: %v", err)
	}
	code, out = runGate(t, evilGate)
	if code == 0 {
		t.Fatalf("evil-гейт обязан быть красным:\n%s", out)
	}
	if !strings.Contains(out, "name-server35=1") {
		t.Fatalf("evil-образец не досчитался до NS35:\n%s", out)
	}
	if _, serr := os.Stat(evilPath); !os.IsNotExist(serr) {
		t.Fatalf("метасимвол evil$(touch) ИСПОЛНИЛСЯ shell'ом — квотирование heredoc'а сломано: %s создан", evilPath)
	}

	// (г) делимитер-таблица: коллизия (строка-делимитер в образце) —
	// fail-loud на рендере; подстрока в чужой строке — тоже err
	// (консервативный Contains-пин); чужой делимитер безвреден → ok.
	table := []struct {
		name    string
		rc, rq  string
		wantErr bool
	}{
		{"RC несёт целую строку-делимитер", "line\nKGATE_RC_EOF\nrest\n", "rq\n", true},
		{"RC несёт делимитер подстрокой чужой строки", "line\nxKGATE_RC_EOFy\nrest\n", "rq\n", true},
		{"RQ несёт свой делимитер", "rc\n", "line\nKGATE_RQ_EOF\n", true},
		{"чужой делимитер внутри RC безвреден", "line\nKGATE_RQ_EOF\nrest\n", "rq\n", false},
	}
	for _, tc := range table {
		_, err := cleanlinessGateScript(tc.rc, tc.rq)
		if tc.wantErr && err == nil {
			t.Fatalf("%s: коллизия делимитера не отсечена (err=nil)", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("%s: безвредный образец отвергнут: %v", tc.name, err)
		}
	}
}
