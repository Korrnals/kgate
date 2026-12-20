package deploy

// deploy_pushconfig_test — P2/P3-фиксы TL-гейта 17.12 (слайс p2-fallback-tails):
// (1) pushSubscriptionConfig — зеркало PushConfig-дисциплины в deploy-пути
// Files(): голый `cat` merged-конфига поверх живого config.json без валидации
// заменён на .new → sing-box check → провал: откат (.new удалён, живой конфиг
// цел) / успех: backup+swap;
// (2) FetchLiveSingBoxConfig — маркерный протокол absent/empty/present/readfail:
// «файл есть, но пуст/нечитаем» = ошибка (НЕ «чистый роутер»), вывод без
// маркера = сбой транспорта = ошибка.
// (3) PushConfig (apply-путь, гейт 19.12, слайс deploy-clean-router): хвост
// чистого роутера — upload .new с mkdir -p (каталога ещё нет), условный
// backup (жёсткий cp ронял бы своп в порядке «subscribe до deploy»), откат
// .new при обрыве передачи; check остаётся жёстким (apply после deploy).
// Паттерн — мок-ssh fakeTransport из deploy_ndm_test.go (transport seam):
// консольная механика Runner (upload/step/stepErr, счётчик failures)
// продовая. Сам Files() в тестах не гоняется: встроенный payload-стаб
// роняет стадию через r.fatal (os.Exit) до подписочной ветки —
// пиннится helper + FetchLive, см. отчёт слайса. Мок не исполняет shell —
// условный backup пинится структурой скрипта (cp только под
// if [ -f config.json ]), как и в пинах pushSubscriptionConfig.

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

// ---- PushConfig (apply-путь): хвост чистого роутера (гейт 19.12) ----

// Чистый роутер (config.json ещё нет — порядок «subscribe до deploy»):
// mkdir -p до записи .new (голый cat падал бы на отсутствии каталога),
// backup-ветка условна (на роутере без config.json cp не исполняется),
// check+swap+рестарт проходят — семантика PushConfig сохранена.
func TestPushConfig_CleanRouter_MkdirConditionalBackup(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	if err := r.PushConfig([]byte(`{"outbounds":[]}`)); err != nil {
		t.Fatalf("ванильный конфиг не должен падать: %v", err)
	}
	if r.Failures() != 0 {
		t.Fatalf("happy path растит failures: %d", r.Failures())
	}
	// (1) mkdir -p до записи .new: каталога /opt/etc/sing-box на чистом
	// роутере нет — без него upload падает первым же шагом
	if !ranScriptContaining(tr, `mkdir -p /opt/etc/sing-box && cat > /opt/etc/sing-box/config.json.new`) {
		t.Fatalf("upload .new без mkdir -p — на чистом роутере падает: %v", tr.scripts)
	}
	// (2) backup-ветка пропускается при отсутствии config.json: cp обязан
	// сидеть под if [ -f config.json ] — жёсткий cp = backup FAILED на
	// чистом роутере (регресс-пин, анти-форму унаследовал от
	// pushSubscriptionConfig)
	for _, s := range tr.scripts {
		if strings.Contains(s, `cp -f /opt/etc/sing-box/config.json `) && !strings.Contains(s, `if [ -f /opt/etc/sing-box/config.json ]`) {
			t.Fatalf("безусловный backup в свопе — subscribe-до-deploy сломан: %q", s)
		}
	}
	// (3) check+swap прошли (check жёсткий — apply идёт после deploy)
	if !ranScriptContaining(tr, `/opt/sbin/sing-box check -c /opt/etc/sing-box/config.json.new`) {
		t.Fatalf("check на роутере не исполнялся: %v", tr.scripts)
	}
	if !ranScriptContaining(tr, `mv -f /opt/etc/sing-box/config.json.new /opt/etc/sing-box/config.json`) {
		t.Fatalf("swap не исполнялся: %v", tr.scripts)
	}
	if !ranScriptContaining(tr, `/opt/etc/init.d/S99kgate stop`) {
		t.Fatalf("рестарт после свопа не исполнялся: %v", tr.scripts)
	}
}

// Существующий config.json: backup создаётся как прежде (регресс-пин) —
// условность не отменила сам backup, failure-семантика (backup FAILED →
// exit 1 → ошибка шага) и атомарный mv на месте.
func TestPushConfig_ExistingConfig_BackupAsBefore(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	if err := r.PushConfig([]byte(`{"outbounds":[]}`)); err != nil {
		t.Fatalf("ванильный конфиг не должен падать: %v", err)
	}
	var swap string
	for _, s := range tr.scripts {
		if strings.Contains(s, `mv -f /opt/etc/sing-box/config.json.new /opt/etc/sing-box/config.json`) {
			swap = s
		}
	}
	if swap == "" {
		t.Fatalf("swap не исполнялся: %v", tr.scripts)
	}
	if !strings.Contains(swap, `cp -f /opt/etc/sing-box/config.json /opt/etc/sing-box/config.json.bak || { echo "backup FAILED"; exit 1; }`) {
		t.Fatalf("backup-команда изменилась — существующий config.json не бэкапится как прежде: %q", swap)
	}
	if !strings.Contains(swap, `&& echo swapped`) {
		t.Fatalf("echo после успешного mv пропал — маскировка провала mv: %q", swap)
	}
	// ничего не падало — отката быть не должно
	if ranScriptContaining(tr, `rm -f /opt/etc/sing-box/config.json.new`) {
		t.Fatalf("откат .new на happy path: %v", tr.scripts)
	}
}

// Обрыв передачи .new (apply-путь): ошибка наверх, полуписанный .new
// подчищен, check/swap/рестарт не исполнялись — до фикса .new оставался
// на роутере мусором.
func TestPushConfig_UploadFailRollsBack(t *testing.T) {
	tr := &fakeTransport{uploadErr: errors.New("ssh broken pipe")}
	r := ndmTestRunner(t, tr)
	err := r.PushConfig([]byte(`{"outbounds":[]}`))
	if err == nil {
		t.Fatal("провал передачи не поднял ошибку")
	}
	if !strings.Contains(err.Error(), "НЕ применён") {
		t.Fatalf("ошибка не говорит, что конфиг не применён: %v", err)
	}
	if !ranScriptContaining(tr, `rm -f /opt/etc/sing-box/config.json.new`) {
		t.Fatalf("полуписанный .new не подчищен: %v", tr.scripts)
	}
	if ranScriptContaining(tr, `sing-box check`) {
		t.Fatalf("check запускался после провала передачи: %v", tr.scripts)
	}
	if ranScriptContaining(tr, `mv -f /opt/etc/sing-box/config.json.new`) {
		t.Fatalf("swap исполнялся после провала передачи: %v", tr.scripts)
	}
	if ranScriptContaining(tr, `S99kgate stop`) {
		t.Fatalf("рестарт запускался после провала передачи: %v", tr.scripts)
	}
}

// ---- FetchLiveSingBoxConfig: маркерный протокол (P3-3) ----
// Чтение идёт через readState = ptyRun; 3 попытки — 2 ретрая (слайс livelfetch-pty
// 19.12: non-pty run() интермиттентно отдаёт ПУСТОЙ вывод с nil-ошибкой —
// Entware sshd 19.12, живой пробник; на run() subscribe add падал
// «ssh-вывод без маркера ("")» 2/2 попыток в поле).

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
			if tr.ptyCalls == 0 {
				t.Fatal("чтение прошло мимо pty (run-путь) — полевой дефект Entware sshd 19.12 возвращён")
			}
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
	if tr.ptyCalls == 0 {
		t.Fatal("чтение прошло мимо pty (run-путь) — полевой дефект Entware sshd 19.12 возвращён")
	}
}

// Полевой кейс 19.12: первая pty-попытка отдаёт ПУСТОЙ вывод с nil-ошибкой
// (Entware sshd), ретрай readState достаёт данные — FetchLive возвращает
// тело без ошибки; попыток ровно 2 (ретрай был, третьей не нужно).
func TestFetchLiveSingBoxConfig_EmptyFirstAttemptRetried(t *testing.T) {
	calls := 0
	tr := &fakeTransport{respond: func(string) (string, error) {
		calls++
		if calls == 1 {
			return "", nil // пустой вывод при живом транспорте — симптом 19.12
		}
		return "KGATE_LIVE_CONFIG=present\n{\"outbounds\":[]}\n", nil
	}}
	r := ndmTestRunner(t, tr)
	body, err := r.FetchLiveSingBoxConfig()
	if err != nil {
		t.Fatalf("ретрай обязан достать данные после пустой первой попытки: %v", err)
	}
	if strings.TrimSpace(string(body)) != `{"outbounds":[]}` {
		t.Fatalf("body = %q, хочу {\"outbounds\":[]}", string(body))
	}
	if tr.ptyCalls != 2 || len(tr.scripts) != 2 {
		t.Fatalf("ожидались ровно 2 pty-попытки: pty=%d scripts=%d", tr.ptyCalls, len(tr.scripts))
	}
}

// pty-рендер мусорит вокруг маркера (ANSI-коды, CRLF): StripANSI до
// маркер-разбора обязан давать распознать маркер и чистое тело.
func TestFetchLiveSingBoxConfig_PtyNoiseAroundMarker(t *testing.T) {
	tr := &fakeTransport{respond: func(string) (string, error) {
		return "\x1b[KKGATE_LIVE_CONFIG=present\r\n{\"outbounds\":[]}\r\n", nil
	}}
	r := ndmTestRunner(t, tr)
	body, err := r.FetchLiveSingBoxConfig()
	if err != nil {
		t.Fatalf("ANSI+CR мусор вокруг маркера не должен ронять разбор: %v", err)
	}
	if strings.TrimSpace(string(body)) != `{"outbounds":[]}` {
		t.Fatalf("body = %q, хочу {\"outbounds\":[]}", string(body))
	}
	// absent под тем же мусором — тоже (nil, nil); мусор прилип к маркерной
	// строке: голый \n ПЕРЕД маркером — это «вывод без маркера» (парсер
	// lines[0]-строгий, логика не ослаблена)
	tr2 := &fakeTransport{respond: func(string) (string, error) {
		return "\x1b[2J\x1b[0m\x1b[KKGATE_LIVE_CONFIG=absent\r\n", nil
	}}
	r2 := ndmTestRunner(t, tr2)
	body2, err2 := r2.FetchLiveSingBoxConfig()
	if err2 != nil || body2 != nil {
		t.Fatalf("absent под pty-мусором: (%v, %v), хочу (nil, nil)", body2, err2)
	}
}
