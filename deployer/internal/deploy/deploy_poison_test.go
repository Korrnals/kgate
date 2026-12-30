package deploy

// deploy_poison_test — регресс-пины DNS-poison инварианта deploy-пути и
// харденинга NDM-стадии (hotfix3, полевой инцидент 20.12: два деплоя умерли
// одинаково — dns.servers[0] 77.88.8.8:853 SNI dns.yandex.ru при серте
// *.dot.dns.yandex.net = x509 hostname-mismatch каждого обмена = CPU-шторм
// load 25.61; ndmc в D-state ~10 мин, CLI 12+ мин 0 байт БЕЗ таймаута).
// Паттерн — мок-ssh fakeTransport (deploy_ndm_test.go), консольная механика
// продовая. Files() в тестах не гоняется (payload-стаб роняет стадию через
// r.fatal/os.Exit) — его проводка пинится source-сканом, как договаривались
// в пинах pushSubscriptionConfig.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// инцидентный merged-конфиг (полевая подпись: poison первый, 1.1.1.1 вторым,
// final на poison).
const poisonMerged = `{
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "77.88.8.8", "server_port": 853, "detour": "sub-proxy",
       "tls": {"enabled": true, "insecure": false, "server_name": "dns.yandex.ru"}},
      {"type": "tls", "tag": "kgate-up-1", "server": "1.1.1.1", "server_port": 853, "detour": "tunnel",
       "tls": {"enabled": true, "insecure": false, "server_name": "cloudflare-dns.com"}}
    ],
    "final": "kgate-up-0"
  }
}`

// PushConfig (CLI apply): poison-merged шипится САНИТИЗОВАННЫМ —
// kgate-up-0 вырезан, final → kgate-up-1, громкая строка в консоли.
func TestPushConfig_PoisonMergedSanitizedBeforePush(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	out := captureStdout(t, func() {
		if err := r.PushConfig([]byte(poisonMerged)); err != nil {
			t.Fatalf("poison с чистым апстримом санитизируется без ошибки: %v", err)
		}
	})
	if len(tr.uploads) != 1 {
		t.Fatalf("upload не исполнялся (uploads=%d)", len(tr.uploads))
	}
	var pushed struct {
		DNS struct {
			Servers []struct {
				Tag string `json:"tag"`
			} `json:"servers"`
			Final string `json:"final"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(tr.uploads[0], &pushed); err != nil {
		t.Fatalf("запушенное тело не парсится: %v", err)
	}
	if len(pushed.DNS.Servers) != 1 || pushed.DNS.Servers[0].Tag != "kgate-up-1" || pushed.DNS.Final != "kgate-up-1" {
		t.Fatalf("на роутер уехал несанитизованный конфиг: servers=%+v final=%q", pushed.DNS.Servers, pushed.DNS.Final)
	}
	if !strings.Contains(out, `dns-инвариант: poison upstream "kgate-up-0" вырезан из dns-секции, dns.final → "kgate-up-1" (шторм-профиль x509-mismatch)`) {
		t.Fatalf("громкая строка санитизации не напечатана:\n%s", out)
	}
}

// PushConfig: вся dns-секция ядо — apply отменён ДО пуша (роутер не тронут).
func TestPushConfig_AllPoisonRefusedBeforePush(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	allPoison := `{"dns": {"servers": [{"type": "tls", "tag": "kgate-up-0", "server": "77.88.8.8", "server_port": 853, "tls": {"server_name": "dns.yandex.ru"}}], "final": "kgate-up-0"}}`
	err := r.PushConfig([]byte(allPoison))
	if err == nil {
		t.Fatalf("все-ядо dns-секция обязана отменить apply громко")
	}
	for _, want := range []string{"DNS-секция целиком poisoned", "требуется ручная чистка yaml"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("ошибка %q не содержит %q", err.Error(), want)
		}
	}
	if len(tr.uploads) != 0 {
		t.Fatalf("при все-ядо отказе пуша быть не должно (uploads=%d) — роутер не тронут", len(tr.uploads))
	}
}

// PushConfig: чистый merged едет БЕЗ перекодирования и без громких строк.
func TestPushConfig_CleanMergedByteIdentical(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	clean := []byte(`{"dns": {"servers": [{"type": "tls", "tag": "kgate-up-0", "server": "1.1.1.1", "server_port": 853, "tls": {"server_name": "cloudflare-dns.com"}}], "final": "kgate-up-0"}}`)
	out := captureStdout(t, func() {
		if err := r.PushConfig(clean); err != nil {
			t.Fatalf("чистый merged не должен падать: %v", err)
		}
	})
	if len(tr.uploads) != 1 || string(tr.uploads[0]) != string(clean) {
		t.Fatalf("чистый merged должен ехать байт-в-байт: got %q", string(tr.uploads[0]))
	}
	if strings.Contains(out, "dns-инвариант") {
		t.Fatalf("громкая строка инварианта на чистом конфиге:\n%s", out)
	}
}

// Source-пин проводки Files(): гвард SanitizeDNSPoison стоит В Files()
// ДО вызова pushSubscriptionConfig (второй рубеж — poison из подписки
// после рендера); fatal-строка все-ядо присутствует.
func TestFiles_WiresSanitizeGuardBeforePush(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "deployer", "internal", "deploy", "deploy.go"))
	if err != nil {
		t.Fatalf("deploy.go не читается: %v", err)
	}
	s := string(src)
	iFiles := strings.Index(s, "func (r *Runner) Files()")
	iGuard := strings.Index(s, "policy.SanitizeDNSPoison(b)")
	iPush := strings.Index(s, "if err := r.pushSubscriptionConfig(b); err != nil")
	if iFiles < 0 || iGuard < 0 || iPush < 0 {
		t.Fatalf("якоря не найдены: Files=%d guard=%d push=%d", iFiles, iGuard, iPush)
	}
	if !(iFiles < iGuard && iGuard < iPush) {
		t.Fatalf("гвард инварианта обязан стоять в Files() ДО pushSubscriptionConfig: Files=%d guard=%d push=%d", iFiles, iGuard, iPush)
	}
	if !strings.Contains(s, "r.fatal(fmt.Sprintf(\"конфиг из подписки: %v\", gerr))") {
		t.Fatalf("fatal-ветка все-ядо dns-секции в Files() не найдена (fail-loud контракт)")
	}
	// NDM-стадия: каждый шаг через ndmStep (watchdog), финальный fail-loud
	// с вербатим-строкой на ветке ошибки.
	if !strings.Contains(s, ndmStageFailMsg) {
		t.Fatalf("финальная fail-loud строка NDM-стадии не найдена: %q", ndmStageFailMsg)
	}
	if strings.Count(s, "ndmStageFailMsg") < 5 {
		t.Fatalf("не все ndmc-шаги NDM-стадии проводят fail-loud (%d упоминаний)", strings.Count(s, "ndmStageFailMsg"))
	}
	if !strings.Contains(s, "r.ndmStep(\"ndm-commands.sh идемпотентным прогоном\"") {
		t.Fatalf("ndm-commands.sh должен исполняться через ndmStep (watchdog hotfix3 P2)")
	}
}

// ---- NDM watchdog (P2) ----

// Зависший ndmc (D-state класс поля): watchdog срабатывает, ретрай k/3
// громко, после исчерпания — финальная ошибка (fail-loud), failures растут.
func TestNDMStep_HangFiresWatchdogRetriesThenFailsLoud(t *testing.T) {
	tr := &fakeTransport{blockRun: make(chan struct{})}
	defer close(tr.blockRun) // прибрать зависшие горутины транспорта
	r := ndmTestRunner(t, tr)
	var out string
	var err error
	out = captureStdout(t, func() {
		_, err = r.ndmStep("test ndmc step", `ndmc -c "show interface Proxy0"`, 20*time.Millisecond)
	})
	if err == nil {
		t.Fatalf("зависание дольше бюджета обязано вернуть ошибку (НЕ вечное молчание)")
	}
	for _, want := range []string{
		"ndmc не ответил за 20ms — ретрай 1/3",
		"ndmc не ответил за 20ms — ретрай 2/3",
		"ndmc не ответил за 20ms ×3 попыток",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("консоль не содержит %q:\n%s", want, out)
		}
	}
	if !strings.Contains(err.Error(), "ndmc не ответил за 20ms ×3 попыток") {
		t.Fatalf("ошибка без вербатим-подписи: %v", err)
	}
	if r.Failures() != 1 {
		t.Fatalf("failures = %d, want 1 (финальный провал watchdog)", r.Failures())
	}
}

// Живой ndmc: мгновенный ответ проходит без ретраев и без failures.
func TestNDMStep_ResponsivePasses(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		return "Interface: Proxy0\n State: up\n", nil
	}}
	r := ndmTestRunner(t, tr)
	var out string
	var err error
	out = captureStdout(t, func() {
		_, err = r.ndmStep("test ndmc step", `ndmc -c "show interface Proxy0"`, time.Second)
	})
	if err != nil {
		t.Fatalf("живой ndmc не должен падать: %v", err)
	}
	if r.Failures() != 0 {
		t.Fatalf("живой ndmc растит failures: %d", r.Failures())
	}
	if strings.Contains(out, "ретрай") {
		t.Fatalf("ретрай на живом ndmc:\n%s", out)
	}
	if !strings.Contains(out, "State: up") {
		t.Fatalf("вывод шага не показан:\n%s", out)
	}
}

// Финальная fail-loud строка NDM-стадии — вербатим-пин (аддендум брифа).
func TestNDMStageFailMsg_Verbatim(t *testing.T) {
	want := "ndm-стадия не пройдена — деплой прерван, движок не тронут"
	if ndmStageFailMsg != want {
		t.Fatalf("ndmStageFailMsg = %q, want %q", ndmStageFailMsg, want)
	}
}

// Watchdog не ретраит ЧЕСТНУЮ ошибку транспорта/rc (продовая семантика
// step: failures++ и вывод — ретрай только класс зависания).
func TestNDMStep_TransportErrorNoRetry(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		return "", errTestSSH{}
	}}
	r := ndmTestRunner(t, tr)
	var out string
	var err error
	out = captureStdout(t, func() {
		_, err = r.ndmStep("test ndmc step", `ndmc -c "show interface Proxy0"`, time.Second)
	})
	if err != nil {
		t.Fatalf("честная rc-ошибка не должна превращаться в ошибку watchdog: %v", err)
	}
	if r.Failures() != 1 {
		t.Fatalf("failures = %d, want 1 (rc-ошибка шага)", r.Failures())
	}
	if strings.Contains(out, "ретрай") {
		t.Fatalf("ретрай на честной rc-ошибке:\n%s", out)
	}
}
