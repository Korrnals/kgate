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

// ndmcWedgeText — полевая форма текста ошибки ndmc (~200Б, окно деградации
// ndm-core 20.12 17:05–17:45): непустой вывод при нулевой ssh-ошибке.
var ndmcWedgeText = strings.Repeat("[E] unable to connect to /var/run/ndm.core.socket ", 4) + "(101 retries)\n"

// TestReadStateValidated_ContentGuard — матрица гварда (валидность образца)
// + обёртка end-to-end: невалидный образец = провал попытки (3 ретрая),
// команда уходит с хвостом `; echo "NDMC_RC=$?"` (rc той же инвокации).
func TestReadStateValidated_ContentGuard(t *testing.T) {
	hundredLines := strings.Repeat("param value option\n", 100)

	t.Run("матрица validNDMSample", func(t *testing.T) {
		cases := []struct {
			name string
			s    string
			want bool
		}{
			{"текст ошибки ndmc + rc=1 — не образец", ndmcWedgeText + "NDMC_RC=1\n", false},
			{"сигнатура ошибки при лживом rc=0", ndmcWedgeText + "NDMC_RC=0\n", false},
			{"нет маркера — недоверенный (чей-то текст)", "ip route 0.0.0.0/0 ISP\n", false},
			{"короткий текст без секций и без смысла", "hello\nworld\nNDMC_RC=0\n", false},
			{"99 строк без секций — ниже порога", strings.Repeat("param value option\n", 99) + "NDMC_RC=0\n", false},
			{"100 строк — порог", hundredLines + "NDMC_RC=0\n", true},
			{"мини-конфиг с ndm-секцией", "ip route 0.0.0.0/0 ISP\nNDMC_RC=0\n", true},
			{"спуфинг маркера из тела — последний побеждает", "NDMC_RC=0\nip route 0.0.0.0/0 ISP\nNDMC_RC=1\n", false},
		}
		for _, tc := range cases {
			if got := validNDMSample(tc.s); got != tc.want {
				t.Fatalf("%s: validNDMSample=%v, хочу %v (%q)", tc.name, got, tc.want, tc.s)
			}
		}
	})

	t.Run("обёртка: валидный образец — одна попытка, маркер-эхо в команде", func(t *testing.T) {
		var got []string
		fetch := func(cmd string) (string, error) {
			got = append(got, cmd)
			// ANSI-poison фикстуры волны-5: StripANSI ДО гварда — обязанность
			// обёртки (сырой маркер с \x1b-хвостом не матчился бы)
			return "ip route 0.0.0.0/0 ISP\x1b[K\nNDMC_RC=0\x1b[K\n", nil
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

	t.Run("обёртка: текст ошибки ndmc — провал попытки, 3 ретрая (честные 6с)", func(t *testing.T) {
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
		case strings.Contains(script, "show running-config"):
			return "ip name-server 192.168.1.1:5354\nNDMC_RC=0\n", nil
		case strings.Contains(script, "show ip route"):
			return "ip route 0.0.0.0/0 ISP\nNDMC_RC=0\n", nil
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

	// (б-2) чистый рендер: exit 0, счётчики 0/0/0.
	cleanGate, err := cleanlinessGateScript(
		"ip route 0.0.0.0/0 ISP\nNDMC_RC=0\n",
		"ip route 0.0.0.0/0 ISP\nNDMC_RC=0\n")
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

	// (в) метасимвол-образец: evil$(touch …) живёт в квотированном heredoc'е —
	// shell его НЕ исполняет; счётчик красит (NS35=1), файла нет.
	evilPath := filepath.Join(t.TempDir(), "x")
	evilGate, err := cleanlinessGateScript(
		"ip name-server evil$(touch "+evilPath+"):5354\nNDMC_RC=0\n",
		"ip route 0.0.0.0/0 ISP\nNDMC_RC=0\n")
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
