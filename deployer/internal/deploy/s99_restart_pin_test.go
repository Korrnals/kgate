package deploy

// s99_restart_pin_test.go — BUG-S99 wave-3 (QA P3-2): пин честной rc-формы
// рестарт-шага PushConfig. &&-цепочка stop && { sleep 1; start; } && status
// обязана остаться: «;»-форма глотала честный rc stop (BUG-S99: stop rc!=0 =
// смерть не подтверждена) и рапортовала успех при непересозданном стеке.
// restart-верб сознательно НЕ используется (S99 старых поколений отвечают
// usage с rc=0 — тихий NO-OP, см. Services()).

import (
	"encoding/json"
	"strings"
	"testing"

	"kgate/internal/model"
)

// captureTransport — фейк-репортер: перехватывает скрипты Runner.step,
// не выполняя их (wave-3 QA P3-2). ptyRun/upload регистрируются как шаги —
// PushConfig проходит только через run.
type captureTransport struct{ scripts []string }

func (c *captureTransport) run(script string) (string, error) {
	c.scripts = append(c.scripts, script)
	return "", nil
}

func (c *captureTransport) ptyRun(script string) (string, error) {
	c.scripts = append(c.scripts, script)
	return "", nil
}

func (c *captureTransport) upload(data []byte, remoteCmd string) error {
	c.scripts = append(c.scripts, remoteCmd)
	return nil
}

func TestPushConfig_RestartChain_HonestRC(t *testing.T) {
	tr := &captureTransport{}
	r := &Runner{c: &model.Config{}, ssh: tr}
	merged, err := json.Marshal(map[string]any{"outbounds": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.PushConfig(merged); err != nil {
		t.Fatalf("PushConfig с фейк-транспортом должен пройти все шаги: %v", err)
	}
	var restart string
	for _, s := range tr.scripts {
		if strings.Contains(s, "/opt/etc/init.d/S99kgate stop") && strings.Contains(s, "/opt/etc/init.d/S99kgate start") {
			restart = s
		}
	}
	if restart == "" {
		t.Fatalf("рестарт-шаг не найден среди шагов PushConfig (%d скриптов)", len(tr.scripts))
	}
	if !strings.Contains(restart, `stop && { sleep 1; /opt/etc/init.d/S99kgate start; } && /opt/etc/init.d/S99kgate status`) {
		t.Fatalf("рестарт-цепочка не &&-форма с двумя rc-гейтами: %q", restart)
	}
	// «;» сразу после stop = честный rc проглочен (BUG-S99 wave-3 QA P3-2)
	if strings.Contains(restart, "S99kgate stop;") || strings.Contains(restart, "stop >") {
		t.Fatalf("stop завершается «;» или глушится редиректом — rc потерян: %q", restart)
	}
}
