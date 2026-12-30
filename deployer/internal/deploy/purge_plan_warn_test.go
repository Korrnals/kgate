package deploy

// purge_plan_warn_test.go — E4-F6 (KN-1810 28.12): purge снимает канал
// управления учётки :2222 (S45sshd-kgate, sshd_config_kgate,
// kgate_authorized_keys) — оператор, полагающийся на канал, лишался его
// «внезапно»: план/доки об этом молчали. Хост-ключи /opt/etc/ssh/ssh_host_*
// purge НЕ удаляет (do-not-touch пин «пакет iptables и /opt/etc/ssh/*») —
// формулировка предупреждения честная по коду: сносится КАНАЛ (конфиг,
// ключи учётки, init-скрипт), отпечаток survives, но доступ по :2222
// исчезает. Пути возврата: kgate setup (bootstrap :222/:22) либо restore
// из персистентного тара.

import (
	"os"
	"strings"
	"testing"
)

func TestPurgePlan_ChannelTeardownWarning(t *testing.T) {
	plan := PurgePlan(seedClientConfig())
	for _, want := range []string{
		"S45sshd-kgate",
		":2222",
		"сохрани",
		"ssh_host", // честность: хост-ключи — НЕ удаляются, это сказано явно
		"kgate setup",
		"restore",
	} {
		if !strings.Contains(plan, want) {
			t.Fatalf("в плане purge нет предупреждения про канал :2222 (токен %q):\n…%s…", want, plan[len(plan)-1400:])
		}
	}
	// доки: тот же контент живёт в uninstall.md (гейт владельца «что
	// удалит purge» читает док, а не --help)
	doc, err := os.ReadFile("../../../docs/admin/uninstall.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"S45sshd-kgate", ":2222"} {
		if !strings.Contains(string(doc), want) {
			t.Fatalf("docs/admin/uninstall.md потерял предупреждение про канал (%s)", want)
		}
	}
}

// scp-чанки: полевая находка KN — 27MB ipk через dropbear рвётся; заметка
// чанковой загрузки обязана жить в field-доке (без кода).
func TestFieldDocs_ScpChunks(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/deploy-kn1810.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(doc)
	if !strings.Contains(s, "dropbear") || !(strings.Contains(s, "split") || strings.Contains(s, "чанк")) {
		t.Fatalf("deploy-kn1810.md: нет заметки про чанковую загрузку ipk через dropbear")
	}
}
