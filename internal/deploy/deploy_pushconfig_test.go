package deploy

// deploy_pushconfig_test — P2/P3-фиксы TL-гейта 17.12 (слайс p2-fallback-tails):
// (1) pushSubscriptionConfig — зеркало PushConfig-дисциплины в deploy-пути
// Files(): голый `cat` merged-конфига поверх живого config.json без валидации
// заменён на .new → sing-box check → провал: откат (.new удалён, живой конфиг
// цел) / успех: backup+swap;
// (2) FetchLiveSingBoxConfig — маркерный протокол absent/empty/present/readfail:
// «файл есть, но пуст/нечитаем» = ошибка (НЕ «чистый роутер»), вывод без
// маркера = сбой транспорта = ошибка.
// Паттерн — мок-ssh fakeTransport из deploy_ndm_test.go (transport seam):
// консольная механика Runner (upload/step/stepErr, счётчик failures)
// продовая. Сам Files() в тестах не гоняется: встроенный payload-стаб
// роняет стадию через r.fatal (os.Exit) до подписочной ветки —
// пиннится helper + FetchLive, см. отчёт слайса.

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// ---- pushSubscriptionConfig (P2-1) ----

// Happy path: .new-передача, check на роутере, условный backup+swap;
// голой перезаписи живого config.json быть не должно.
func TestPushSubscriptionConfig_HappyPathValidatesBeforeSwap(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	if err := r.pushSubscriptionConfig([]byte(`{"outbounds":[]}`)); err != nil {
		t.Fatalf("валидный конфиг не должен падать: %v", err)
	}
	if r.Failures() != 0 {
		t.Fatalf("happy path растит failures: %d", r.Failures())
	}
	if !ranScriptContaining(tr, `sing-box check -c /opt/etc/sing-box/config.json.new`) {
		t.Fatalf("check на роутере не исполнялся: %v", tr.scripts)
	}
	if !ranScriptContaining(tr, `mv -f /opt/etc/sing-box/config.json.new /opt/etc/sing-box/config.json`) {
		t.Fatalf("swap не исполнялся: %v", tr.scripts)
	}
	// порядок «subscribe до deploy»: config.json может отсутствовать —
	// backup обязан быть условным (жёсткий cp ронял бы своп на чистом роутере)
	for _, s := range tr.scripts {
		if strings.Contains(s, `cp -f /opt/etc/sing-box/config.json `) && !strings.Contains(s, `if [ -f /opt/etc/sing-box/config.json ]`) {
			t.Fatalf("безусловный backup в свопе — subscribe-до-deploy сломан: %q", s)
		}
	}
	// анти-регресс: в скриптах не должно быть голой записи живого конфига
	// (старый дефект P2-1) — запись только в .new
	for _, s := range tr.scripts {
		if strings.Contains(s, `cat > /opt/etc/sing-box/config.json `) || strings.HasSuffix(strings.TrimSpace(s), `cat > /opt/etc/sing-box/config.json`) {
			t.Fatalf("голая запись живого config.json вернулась: %q", s)
		}
	}
}

// Провал sing-box check на роутере: ошибка наверх, .new подчищен,
// swap НЕ исполнялся — живой конфиг цел (роутер не тронут).
func TestPushSubscriptionConfig_CheckFailRollsBack(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `sing-box check`) {
			return "FATAL invalid configuration", fmt.Errorf("exit status 1")
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	err := r.pushSubscriptionConfig([]byte(`{"outbounds":[]}`))
	if err == nil {
		t.Fatal("провал check не поднял ошибку — невалидный конфиг уехал бы в swap")
	}
	if !strings.Contains(err.Error(), "НЕ заменён") {
		t.Fatalf("ошибка не говорит, что живой конфиг не заменён: %v", err)
	}
	if !ranScriptContaining(tr, `rm -f /opt/etc/sing-box/config.json.new`) {
		t.Fatalf("откат (.new удалён) не исполнялся: %v", tr.scripts)
	}
	if ranScriptContaining(tr, `mv -f /opt/etc/sing-box/config.json.new`) {
		t.Fatalf("swap исполнялся после провала check: %v", tr.scripts)
	}
}

// Обрыв передачи .new: ошибка наверх, полуписанный .new подчищен, check/swap
// не исполнялись.
func TestPushSubscriptionConfig_UploadFailRollsBack(t *testing.T) {
	tr := &fakeTransport{uploadErr: errors.New("ssh broken pipe")}
	r := ndmTestRunner(t, tr)
	if err := r.pushSubscriptionConfig([]byte(`{"outbounds":[]}`)); err == nil {
		t.Fatal("провал передачи не поднял ошибку")
	}
	if !ranScriptContaining(tr, `rm -f /opt/etc/sing-box/config.json.new`) {
		t.Fatalf("полуписанный .new не подчищен: %v", tr.scripts)
	}
	if ranScriptContaining(tr, `sing-box check`) {
		t.Fatalf("check запускался после провала передачи: %v", tr.scripts)
	}
}

// Невалидный JSON отсекается до ssh: ни одного скрипта, ни одного шага.
func TestPushSubscriptionConfig_InvalidJSONBeforeSSH(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	if err := r.pushSubscriptionConfig([]byte(`{не-JSON`)); err == nil {
		t.Fatal("невалидный JSON не поднял ошибку")
	}
	if len(tr.scripts) != 0 {
		t.Fatalf("невалидный JSON дошёл до ssh: %v", tr.scripts)
	}
}

// ---- FetchLiveSingBoxConfig: маркерный протокол (P3-3) ----

func TestFetchLiveSingBoxConfig_MarkerProtocol(t *testing.T) {
	cases := []struct {
		name    string
		out     string
		wantErr string // пусто = успех
		want    string // ожидаемое тело (TrimSpace) при успехе
	}{
		{"absent — чистый роутер, не ошибка", "KGATE_LIVE_CONFIG=absent\n", "", ""},
		{"present — тело отдаётся", "KGATE_LIVE_CONFIG=present\n{\"outbounds\":[]}\n", "", `{"outbounds":[]}`},
		{"empty — файл есть, но пуст: НЕ «чистый роутер»", "KGATE_LIVE_CONFIG=empty\n", "ПУСТ", ""},
		{"readfail — cat сорвался: владение не проверить", "KGATE_LIVE_CONFIG=present\nKGATE_LIVE_CONFIG=readfail\n", "не читается", ""},
		{"present с пустым телом — сбой передачи", "KGATE_LIVE_CONFIG=present\n\n", "тело пустое", ""},
		{"вывод без маркера — сбой транспорта", "cat: cannot open\n", "без маркера", ""},
		{"пустой вывод — сбой транспорта", "", "без маркера", ""},
		{"неизвестный маркер", "KGATE_LIVE_CONFIG=wat\n", "неизвестный маркер", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := &fakeTransport{respond: func(string) (string, error) { return c.out, nil }}
			r := ndmTestRunner(t, tr)
			body, err := r.FetchLiveSingBoxConfig()
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("не ждали ошибки: %v", err)
				}
				if strings.TrimSpace(string(body)) != c.want {
					t.Fatalf("body = %q, хочу %q", string(body), c.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("ожидали ошибку %q, получили nil (body=%q)", c.wantErr, string(body))
			}
			if !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("ошибка %q не содержит %q", err.Error(), c.wantErr)
			}
		})
	}
}

// absent-ветка обязана вернуть именно (nil, nil): вызывающий (Files(),
// apply) трактует это как «passthrough нечего переносить», а не провал.
func TestFetchLiveSingBoxConfig_AbsentIsNilNil(t *testing.T) {
	tr := &fakeTransport{respond: func(string) (string, error) { return "KGATE_LIVE_CONFIG=absent\n", nil }}
	r := ndmTestRunner(t, tr)
	body, err := r.FetchLiveSingBoxConfig()
	if err != nil || body != nil {
		t.Fatalf("absent: (%v, %v), хочу (nil, nil)", body, err)
	}
}
