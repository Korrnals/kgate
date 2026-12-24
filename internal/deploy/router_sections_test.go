package deploy

// D-4 (каскад-ревью, полевой деплой №1): строгий model.Parse валится на
// чужом/полненном роутерном yaml (строгость секции policies: неизвестное
// подполе, ось × NO-VPN) — прежний код терял с водой и ru_exit («не прочитан
// (новая установка?)» при живом файле), и утилитные привязки. lenient-
// извлечение секций: ru_exit и policies доезжают, ядовитые оси санитизируются
// дисциплиной писателя демона, битые ключи пропускаются.

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

// poisonedRouterYaml — yaml, который model.Parse отвергает целиком: в
// device-ноге неизвестное подполе (строгость подполей policies) и ось ru при
// политике-исключении NO-VPN (structural-конфликт decodeSegmentPolicy);
// при этом ru_exit и легальные ключи на месте — merge-критичное.
const poisonedRouterYaml = `host: 192.0.2.1
subscription:
  ru_exit:
    enabled: true
    uri: hysteria2://local:not-a-secret@router.example:443/
    account_ref: sub:router-cred
policies:
  segments:
    Home: VPN
  devices:
    - mac: 54:ae:bc:9c:de:bf
      policy: NO-VPN
      ru: tunnel
      unknown_axis: oops
    - mac: not-a-mac
      policy: VPN
`

func TestLenientRouterSections_PoisonedYamlKeepsMergeSections(t *testing.T) {
	if _, err := model.Parse([]byte(poisonedRouterYaml)); err == nil {
		t.Fatal("фикстура обязана валить строгий model.Parse (иначе lenient-нога не проверена)")
	}
	cfg, err := lenientRouterSections([]byte(poisonedRouterYaml))
	if err != nil {
		t.Fatalf("lenient-извлечение: %v", err)
	}
	rx := cfg.Subscription.RUExit
	if rx.URI == "" || rx.AccountRef != "sub:router-cred" || !rx.Enabled {
		t.Fatalf("ru_exit не доехал (каскад D-4 — merge терял его на непарсируемом yaml): %+v", rx)
	}
	if cfg.Policies.Segments["Home"] != "VPN" {
		t.Fatalf("легальный сегмент потерян: %v", cfg.Policies.Segments)
	}
	if len(cfg.Policies.Devices) != 1 {
		t.Fatalf("хочу ровно одну валидную device-ногу (битый mac пропущен): %v", cfg.Policies.Devices)
	}
	dp := cfg.Policies.Devices[0]
	if dp.MAC != "54:ae:bc:9c:de:bf" || dp.Policy != "NO-VPN" {
		t.Fatalf("device-нога не та: %+v", dp)
	}
	// ядовитая ось санитизирована (писатель демона осей при NO-VPN не
	// оставляет) — «NO-VPN + оси» отвергла бы следующая загрузка
	if dp.RU != "" || dp.Protocols != "" || dp.Split != "" {
		t.Fatalf("оси при NO-VPN обязаны быть сняты (санитизация): %+v", dp)
	}
	if err := cfg.Policies.Validate(); err != nil {
		t.Fatalf("lenient-секция обязана проходить Validate (иначе стадия умрёт на adopted-ключах): %v", err)
	}
}

func TestLenientRouterSections_EmptyAndGarbage(t *testing.T) {
	if _, err := lenientRouterSections([]byte("")); err == nil {
		t.Fatal("пустой yaml обязан отказать (извлекать нечего)")
	}
	if _, err := lenientRouterSections([]byte("- просто\n- последовательность\n")); err == nil {
		t.Fatal("не-отображение обязано отказать честно")
	}
}

// routerConfig на живом раннере: непарсируемый yaml → громкий WARN +
// lenient-секции в кэше (merge'и видят ru_exit/policies).
func TestRouterConfig_ParseFailFallsBackToSections(t *testing.T) {
	tr := &fakeTransport{respond: func(string) (string, error) {
		return poisonedRouterYaml, nil
	}}
	r := ndmTestRunner(t, tr)
	cfg, err := r.routerConfig()
	if err != nil {
		t.Fatalf("lenient-fallback обязан спасти merge-секции: %v", err)
	}
	if cfg.Subscription.RUExit.URI == "" || len(cfg.Policies.Devices) != 1 {
		t.Fatalf("секции не доехали в кэш: %+v / %v", cfg.Subscription.RUExit, cfg.Policies.Devices)
	}
}

// различение причин отказа чтения (D-4: права ≠ новая установка):
// KGATE_YAML_RC= → «не читается (права?)», KGATE_YAML_ABSENT → «отсутствует».
func TestRouterConfig_ReadFailureDistinction(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		return "KGATE_YAML_RC=1\n", nil
	}}
	r := ndmTestRunner(t, tr)
	_, err := r.routerConfig()
	if err == nil || !strings.Contains(err.Error(), "не читается") || !strings.Contains(err.Error(), "права") {
		t.Fatalf("права обязаны быть названы отдельно (не «новая установка»): %v", err)
	}

	tr2 := &fakeTransport{respond: func(script string) (string, error) {
		return "KGATE_YAML_ABSENT\n", nil
	}}
	r2 := ndmTestRunner(t, tr2)
	_, err2 := r2.routerConfig()
	if err2 == nil || !strings.Contains(err2.Error(), "отсутствует") || !strings.Contains(err2.Error(), "новая установка") {
		t.Fatalf("отсутствие обязано называться честно: %v", err2)
	}
}
