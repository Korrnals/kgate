package client

// policy-drift клиент (area-6, кейс сноса 24.12 №1 / протокол Т-1Б
// docs/test-protocols-v119x.md): панельная привязка ndm не фиксируется
// утилитой (ни kgate.yaml, ни baseline) и молча сносится toggle/ndm-
// событиями. Два громких механизма поверх read-only снапшота демона
// /api/v1/policy/drift (internal/daemon/policy_drift.go):
//
//   - WARN в `kgate policy list`: живые-вне-декларации (L≠Ø ∧ D=Ø) — блок в
//     STDERR (данные таблиц остаются машинными в stdout, диагностика —
//     отдельно; rc не меняется — это read-only справка);
//   - `kgate policy drift`: полная таблица дрейфа всех привязок — объект
//     (MAC/имя сегмента), live-политика, декларированная, класс
//     (bindings.Classify — ТОТ ЖЕ чистый классификатор, что у deploy-стадии;
//     переиспользование без мутаций: команда ничего не чинит, rc=0 при любом
//     дрейфе, ошибка — только на неработающем транспорте/демоне).
//
// Декларация D — kgate.yaml НОУТБУКА (load()); роутерный kgate.yaml —
// adopt-зеркало демона и может отставать, поэтому классификация исполняется
// на клиенте, а демон отдаёт только сырые снимки B/L/rejected.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"

	"kgate/internal/bindings"
	"kgate/internal/model"
)

// policyDriftReply — снимок /api/v1/policy/drift (см. policyDriftSnapshot).
type policyDriftReply struct {
	Live          bindings.Snapshot `json:"live"`           // L: живые привязки running-config
	Baseline      bindings.Snapshot `json:"baseline"`       // B: «что kgate сам записал»
	BaselineKnown bool              `json:"baseline_known"` // false = baseline нет/не читается → класс UB
	BaselineError string            `json:"baseline_error"` // причина «B неизвестен» (для WARN)
	Rejected      bindings.Snapshot `json:"rejected"`       // K1: отказы ndm последнего деплоя (ключ → причина)
	ResultError   string            `json:"result_error"`   // deploy.result не читается — K1 пропущен
	// ExitDevicesDrift — v1.19.8 H8 (И3): declared VPN ∩ live NO-VPN по
	// ru_exit.exit_devices (громкие строки демона, пустой список — поля нет).
	ExitDevicesDrift      []string `json:"exit_devices_drift"`
	ExitDevicesDriftError string   `json:"exit_devices_drift_error"`
}

// decodePolicyDrift — чистый разбор ответа (сеам для тестов: транспорт в
// api() не подменяется, код+тело — да). 404 — отдельная подсказка: демон на
// роутере старше клиента.
func decodePolicyDrift(code int, b []byte) (policyDriftReply, error) {
	var rep policyDriftReply
	if code == http.StatusNotFound {
		return rep, fmt.Errorf("демон не знает /api/v1/policy/drift (HTTP 404) — демон на роутере старше клиента; обнови: kgate deploy")
	}
	if code != http.StatusOK {
		return rep, fmt.Errorf("демон ответил HTTP %d на /api/v1/policy/drift:\n%s", code, strings.TrimSpace(string(b)))
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return rep, fmt.Errorf("ответ /api/v1/policy/drift не разобран (не JSON): %w", err)
	}
	return rep, nil
}

// policyDriftRows — чистая склейка: декларация ноутбука + снимки демона →
// детерминированно отсортированные строки классификации. НИКАКИХ мутаций и
// I/O — тот же bindings.Classify, что у deploy-стадии Policies.
func policyDriftRows(p model.Policies, rep policyDriftReply) []bindings.Row {
	snap := bindings.Snapshots{
		D:             bindings.DeclaredSnapshot(p),
		B:             rep.Baseline,
		L:             rep.Live,
		BaselineKnown: rep.BaselineKnown,
	}
	return bindings.Classify(snap, rep.Rejected)
}

// panelOutsideDeclRows — «панельные привязки вне декларации» (Т-1Б): живая
// привязка есть, в декларации ключа нет (L≠Ø ∧ D=Ø). Класс уточняет
// авторство (U3 — ни baseline, ни декларации, панельный set; UB — baseline
// неизвестен; C1 — kgate писал, декларацию сняли; U2 — конфликт), но
// WARN/adopt-подсказка общая: живое вне декларации.
func panelOutsideDeclRows(rows []bindings.Row) []bindings.Row {
	out := make([]bindings.Row, 0, len(rows))
	for _, r := range rows {
		if r.L != "" && r.D == "" {
			out = append(out, r)
		}
	}
	return out
}

// countClass — счётчик строк одного класса (футер U4).
func countClass(rows []bindings.Row, c bindings.Class) int {
	n := 0
	for _, r := range rows {
		if r.Class == c {
			n++
		}
	}
	return n
}

// ruPluralPanelBindings — русская плюрализация заголовка WARN
// (1 панельная привязка / 2 панельные привязки / 5 панельных привязок).
func ruPluralPanelBindings(n int) string {
	var word string
	mod10, mod100 := n%10, n%100
	switch {
	case mod10 == 1 && mod100 != 11:
		word = "панельная привязка"
	case mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14):
		word = "панельные привязки"
	default:
		word = "панельных привязок"
	}
	return fmt.Sprintf("%d %s", n, word)
}

// writePanelDriftWarn — громкий WARN «живое вне декларации» (кейс 24.12 №1).
// Вызывается ПОСЛЕ таблиц policy list; пустых строк не пишет (чистое
// соответствие = ноль вывода — тесты закрепляют обе ветки).
// Каскад-ревью P1-3: блок расщеплён по авторству — ключ, известный в
// baseline, это УТИЛИТНАЯ фиксация (kgate policy set): формулировка «ни
// kgate.yaml, ни baseline» для него ЛЖЁТ, и deploy его не снесёт (per-key
// union merge); ключ вне всего — панель ndm с прежним предупреждением о
// тихом сносе; UB (baseline неизвестен) — авторство неотличимо.
func writePanelDriftWarn(w io.Writer, rows []bindings.Row) {
	hits := panelOutsideDeclRows(rows)
	if len(hits) == 0 {
		return
	}
	var util, panel, ub []bindings.Row
	for _, r := range hits {
		switch {
		case r.B != "":
			util = append(util, r)
		case r.Class == bindings.ClassUB:
			ub = append(ub, r)
		default:
			panel = append(panel, r)
		}
	}
	for _, group := range []struct {
		rows   []bindings.Row
		header string
	}{
		{util, "вне декларации, но в baseline — утилитная фиксация (kgate policy set): deploy её сохраняет (per-key merge роутерной фиксации), тихий снос ей не грозит"},
		{ub, "вне декларации, baseline неизвестен — авторство неотличимо (чинит kgate deploy)"},
		{panel, "вне декларации — панель ndm не фиксируется утилитой (ни kgate.yaml, ни baseline) и молча сносится toggle/ndm-событиями"},
	} {
		if len(group.rows) == 0 {
			continue
		}
		fmt.Fprintf(w, "[WARN] %s %s:\n", ruPluralPanelBindings(len(group.rows)), group.header)
		for _, r := range group.rows {
			fmt.Fprintf(w, "    • %s %s — live %s (класс %s: %s)\n",
				r.Key.Type(), r.Key.Raw(), dash(r.L), r.Class.String(), r.Class.Human())
		}
	}
	fmt.Fprintln(w, "    разбор: kgate policy drift · усыновить в декларацию: kgate deploy --adopt-user (построчно: kgate deploy) · снять утилитную фиксацию: kgate policy set <объект> none")
}

// renderPolicyDrift — таблица дрейфа (та же дисциплина tabwriter, что у
// deploy printDriftTable; колонки по ТЗ среза area-6: объект | live |
// декларация | класс; ПРИМЕЧАНИЕ — причина K1/UB).
func renderPolicyDrift(w io.Writer, rows []bindings.Row) {
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  ОБЪЕКТ\tТИП\tLIVE\tДЕКЛАРАЦИЯ\tКЛАСС\tПРИМЕЧАНИЕ")
	for _, row := range rows {
		note := row.Note
		if note == "" && row.Class == bindings.ClassUB {
			note = "baseline отсутствует/бит"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s %s\t%s\n",
			row.Key.Raw(), row.Key.Type(), dash(row.L), dash(row.D),
			row.Class.String(), row.Class.Human(), note)
	}
	tw.Flush()
}

// driftReport — полный вывод `kgate policy drift`: WARN нечитаемых слоёв в
// stderr (диагностика отдельно от данных), таблица + подсказки разрешения в
// stdout. Чистая (I/O только в переданные writers) — golden-тест закрепляет.
func driftReport(wOut, wErr io.Writer, rows []bindings.Row, rep policyDriftReply) {
	if rep.BaselineError != "" {
		fmt.Fprintf(wErr, "[WARN] baseline не читается — авторство привязок неотличимо (класс UB, решение по умолчанию keep; чинит kgate deploy): %s\n", strings.TrimSpace(rep.BaselineError))
	}
	if rep.ResultError != "" {
		fmt.Fprintf(wErr, "[WARN] deploy.result не читается — класс K1 (отказы ndm последнего деплоя) не учитывается: %s\n", strings.TrimSpace(rep.ResultError))
	}
	if rep.ExitDevicesDriftError != "" {
		fmt.Fprintf(wErr, "[WARN] ru-exit-дрейф не сверен (живая таблица не читается): %s\n", strings.TrimSpace(rep.ExitDevicesDriftError))
	}
	fmt.Fprintln(wOut, "=== policy drift (read-only): живые привязки vs декларация kgate.yaml + baseline ===")
	// ru-exit дрейф — ДАННЫЕ, печатаются и при пустой таблице привязок
	// (в списке может стоять устройство с живой NO-VPN при нулевом
	// policy-дрейфе; И3, инцидент core-51).
	for _, line := range rep.ExitDevicesDrift {
		fmt.Fprintf(wOut, "  ДРЕЙФ ru-exit: %s\n", line)
	}
	if len(rows) == 0 {
		fmt.Fprintln(wOut, "  привязок нет ни в декларации, ни в baseline, ни в живом running-config")
		return
	}
	renderPolicyDrift(wOut, rows)
	if hits := panelOutsideDeclRows(rows); len(hits) > 0 {
		fmt.Fprintf(wOut, "  %s вне декларации (adopt-кандидаты) — усыновить: kgate deploy --adopt-user; построчно: kgate deploy\n", ruPluralPanelBindings(len(hits)))
	}
	if n := countClass(rows, bindings.ClassU4); n > 0 {
		fmt.Fprintf(wOut, "  U4 (снос прежде записанного): %d — следующий deploy реставрирует по умолчанию; согласиться со сносом: kgate policy set <объект> none\n", n)
	}
}

// PolicyDrift — `kgate policy drift`: read-only таблица дрейфа. rc: 0 при
// ЛЮБОМ дрейфе (показ ≠ ошибка, тесты закрепляют), ненулевой — только на
// сломанном транспорте/демоне (ошибка уходит в RunE → main os.Exit(1)).
func PolicyDrift(c *model.Config) error {
	b, code := api(c, "GET", "/api/v1/policy/drift", nil)
	rep, err := decodePolicyDrift(code, b)
	if err != nil {
		return fmt.Errorf("policy drift: %w", err)
	}
	driftReport(os.Stdout, os.Stderr, policyDriftRows(c.Policies, rep), rep)
	return nil
}

// policyWarnDrift — WARN-блок для `kgate policy list`. Fail-soft НАМЕРЕННО:
// list — read-only справка, её нельзя ронять усилением; демон старше клиента
// (404) или битый ответ = одна строка в stderr, rc остаётся 0. Транспортный
// обрыв до этого места уже завершил бы list через fatal() в api() — как и
// первый запрос самого list.
func policyWarnDrift(c *model.Config) {
	b, code := api(c, "GET", "/api/v1/policy/drift", nil)
	rep, err := decodePolicyDrift(code, b)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] дрейф-сверка недоступна (%s) — разбор: kgate policy drift\n", strings.TrimSpace(err.Error()))
		return
	}
	writePanelDriftWarn(os.Stderr, policyDriftRows(c.Policies, rep))
}
