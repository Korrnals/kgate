package deployer

// report.go — отчётные хелперы деплой-семейства (перенос из main.go, волна
// F Phase 2, ADR-0006 п.3): renderRouterState/printPassthroughReport —
// subscribe-путь (apply/status), egressAuthRefused — классификатор
// commit-confirm-пробы, runCerts — guard инцидента x509 (certs верб висит на
// deploy.Runner.ProbeRouterCA, поэтому едет сюда).

import (
	"fmt"
	"sort"
	"strings"

	"kgate/internal/certs"
	"kgate/internal/subscribe"
)

// orDash — пустая строка статуса печатается как «—» (поля state опциональны;
// «нет данных» должно читаться, а не пугать пустотой).
func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// egressAuthRefused — консервативный классификатор «auth-отказ» для
// commit-confirm-пробы (healthgate.GateConfirm): только явные вербы об
// аутентификации/методах SOCKS-рукопожатия. Прочие ошибки — НЕ вердикт
// (ложный откат рабочего поколения хуже молчания; решает boot-tolerant
// egress-окно, board 7219a991).
func egressAuthRefused(err error) bool {
	if err == nil {
		return false
	}
	e := strings.ToLower(err.Error())
	return strings.Contains(e, "auth") || strings.Contains(e, "credentials")
}

// renderRouterState — ПОЛНЫЙ state подписки на роутере в человеко-виде
// (C4b позиция 2, вишлист №6, карточка 68a885ef: прежний вывод нёс только
// feed_fp/last_attempt/last_result — feed_hash/resolved-пины/url/nodes/
// updated_at пришлось доставать cat'ом state по ssh). Pure-функция — тест-поверхность.
// url — маскированная форма MaskedURLField (KGATE/P36: токен фида живёт в
// пути/query, stdout его не печатает; полный URL — в самом state-файле).
func renderRouterState(rst *subscribe.RouterState) string {
	var b strings.Builder
	fmt.Fprintln(&b, "поколение на роутере:")
	fmt.Fprintf(&b, "  url:          %s\n", subscribe.MaskedURLField(rst.URL))
	fmt.Fprintf(&b, "  updated_at:   %s\n", orDash(rst.UpdatedAt))
	nodes := fmt.Sprintf("%d", len(rst.Nodes))
	if len(rst.Nodes) > 0 {
		nodes += " (" + strings.Join(rst.Nodes, ", ") + ")"
	}
	fmt.Fprintf(&b, "  nodes:        %s\n", nodes)
	fmt.Fprintf(&b, "  feed_hash:    %s\n", orDash(rst.FeedHash))
	fmt.Fprintf(&b, "  feed_fp:      %s\n", orDash(rst.FeedFp))
	if len(rst.Resolved) == 0 {
		fmt.Fprintln(&b, "  пины:         нет (все узлы IP-литералы или резолв не требовался)")
	} else {
		hosts := make([]string, 0, len(rst.Resolved))
		for h := range rst.Resolved {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		fmt.Fprintf(&b, "  пины (%d):    hostname→IP последнего резолва (bootstrap):", len(hosts))
		for _, h := range hosts {
			fmt.Fprintf(&b, "\n    %s → %s", h, rst.Resolved[h])
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "  last_attempt: %s\n", orDash(rst.LastAttempt))
	fmt.Fprintf(&b, "  last_result:  %s\n", orDash(rst.LastResult))
	if rst.DivergedPairs > 0 {
		// ГРОМКИЙ статус конвергенции (п.7): feed=divergent(since, attempts)
		// + старое поколение активно — вопрос выдаче, не рефетч вслепую.
		fmt.Fprintf(&b, "  feed=divergent(since=%s, attempts=%d) — выдача не сходится; применённое поколение: feed_fp=%s (старое, активно)\n",
			orDash(rst.DivergedSince), rst.DivergedPairs, orDash(rst.FeedFp))
		fmt.Fprintln(&b, "  подозревай ротацию у провайдера — спроси выдачу: была ли ротация; демон сам продолжит пары с backoff")
	}
	return b.String()
}

// maskedSubStateForPrint — копия ноутбучного state для stdout-печати
// `kgate subscribe status`: поле url маскируется (KGATE/P36 — секрет не
// должен течь в терминал/логи/скриншоты), остальные поля без изменений.
// Вход не мутируется (плоская копия карты).
func maskedSubStateForPrint(st map[string]any) map[string]any {
	out := make(map[string]any, len(st))
	for k, v := range st {
		out[k] = v
	}
	if u, ok := out["url"].(string); ok && u != "" {
		out["url"] = subscribe.MaskedURL(u)
	}
	return out
}

// printPassthroughReport — отчёт passthrough CLI-пути subscribe update (apply-фаза)
// (deployCmd RunE, alias apply): третий прод-потребитель PassthroughResult
// наряду с deploy.Files и daemon refresh-циклом («каждый факт сноса/потери
// громко»), форма микро-раунда-10 — эталоны internal/daemon/subscribe_refresh.go
// и internal/deploy/deploy.go Files. Kept — одной строкой с %q
// (log-spoofing-гигиена, не %s-join); SkippedUnchanged (kgate-owned тег
// с глубоко идентичным телом — штатная замена, правке нечего терять) —
// одна агрегатная строка, per-tag «потеря» только для SkippedChanged
// (кри-волф канала потери, мр-10 W12b-sec); Detours/Members — per-tag %q.
//
// CopyOnlyNotice на этом пути НЕ печатается — и не должна: CLI идёт через
// subscribe.MergeLive, передающий freshTags (теги свежего фида) в
// passthroughLive; merged = скелет (examples/etc/sing-box/config.json —
// outbounds только owned-константы hy2-out/direct) + узлы фида (freshTags)
// + extras из live (seen) — каждый тег mergedByTag ∈ owned ∪ seen ∪ fresh,
// CopyOnly структурно всегда пуст (тот же выбор, что на daemon-refresh,
// где Notice тоже не печатается). Если скелет однажды обзаведётся
// не-owned outbound-тегом — добавить печать notice здесь и пин на
// subscribe-слое.
func printPassthroughReport(res subscribe.PassthroughResult) {
	if len(res.Kept) > 0 {
		fmt.Printf("passthrough: операторские аутбаунды сохранены (%d): %q\n", len(res.Kept), res.Kept)
	}
	for _, tg := range res.Refreshed {
		fmt.Printf("passthrough: аутбаунд %q — kgate-рендер обновился на роутере, тело взято из живого конфига (копия отстала)\n", tg)
	}
	if len(res.SkippedUnchanged) > 0 {
		fmt.Printf("passthrough: kgate-owned аутбаунды заменены штатно, тело живого без изменений (%d): %q\n", len(res.SkippedUnchanged), res.SkippedUnchanged)
	}
	for _, tg := range res.SkippedChanged() {
		fmt.Printf("WARN: аутбаунд %q живого конфига kgate-owned — не перенесён (заменён свежим парсом/скелетом); ручная правка по этому тегу потеряна\n", tg)
	}
	for _, tg := range res.Detours {
		fmt.Printf("WARN: у операторского аутбаунда %q снесён висячий detour (ссылка на убывший тег) — проверьте конфиг\n", tg)
	}
	for _, tg := range res.Members {
		fmt.Printf("WARN: у операторского аутбаунда %q почищен member-список (умершие члены убраны) — проверьте конфиг\n", tg)
	}
}

// runCerts — исполнение kgate certs с guard'ом инцидента x509 (спека OSC §2
// строка certs + TL §8.4): pre-flight ДО любых записей — генерация при пустом
// локальном каталоге отминтила бы корень; если у живого роутера есть СВОЙ
// /opt/etc/kgate/ca.crt — отказ; без роутера и без каталога — только явный
// --offline. Guard-by-refusal: отката не нужно, CA откатом не восстанавливается.
// probe — сеам «роутер доступен и несёт свой корень» (прод — ssh-проба).
func runCerts(dir, routerIP string, offline bool, probe func() (present, reachable bool)) error {
	guard, why := certs.PreFlight(dir, offline, probe)
	if guard != certs.Proceed {
		return fmt.Errorf("certs: %s", why)
	}
	created, err := certs.Ensure(dir, routerIP)
	if err != nil {
		return err
	}
	if created {
		fmt.Printf("certs: корень СОЗДАН: %s/ca.crt (+ ca.key, server/client пары) — доверие демону появится только после deploy\n", dir)
	} else {
		fmt.Printf("certs: корень ПЕРЕИСПОЛЬЗОВАН: %s/ca.crt — генерация не требовалась\n", dir)
	}
	return nil
}
