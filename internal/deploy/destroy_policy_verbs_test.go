package deploy

// destroy_policy_verbs_test.go — E4-F2 (близнец E2, канон «близнецов чиним
// ОБА»): destroy слагал пять доктринальных «no ip policy …» без сверки с
// живым running-config. Поле 28.12 (E2): no-форма на отсутствующем имени =
// ndm «argument parse error»[7405602] (rc у ndmc при этом 0 — тихий шум в
// верbatim-поверхности); purge-сторона уже переведена на data-driven вербы
// (existingKgatePolicyNames/purgeNdmObjectsScript, bad1b0a). Destroy —
// тот же помощник, та же доктрина: нечитаемый rc → полный набор (fail-loud
// шумом лучше недоудаления), читаемый → вербы только по фактическим
// объектам. Идемпотность второго destroy усиливается: после save политик
// нет → вербов нет.

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

// destroyFakeRouter — fakeTransport, где show running-config отвечает
// rcSample (валидно — NDMC_RC=0 + табличная форма маршрутов).
func destroyFakeRouter(t *testing.T, rcSample string, routeSample string) (*Runner, *fakeTransport) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(script, "show running-config"):
			return rcSample, nil
		case strings.Contains(script, "show ip route"):
			return routeSample, nil
		}
		return "", nil
	}}
	r.ssh = tr
	return r, tr
}

// validRCSample — rc-образец под контент-гвард readStateValidated: маркер
// NDMC_RC=0, без сигнатуры ошибки, форма секций. Поляки — политики из
// wantPolicies (блочная голова «ip policy <NAME>»).
func validRCSample(policies ...string) string {
	var b strings.Builder
	b.WriteString("! $$0 8.0 config\n")
	for _, p := range policies {
		b.WriteString("ip policy " + p + " description \"kgate\"\n")
	}
	b.WriteString("interface eth0\n ip address dhcp\n!\n")
	b.WriteString("NDMC_RC=0\n")
	return b.String()
}

// живой rc с двумя политиками: вербы — ТОЛЬКО по факту; legacy-имена,
// уже мигрированные с волны v2, не штормят parse error[7405602].
func TestDestroy_PolicyVerbs_DataDriven(t *testing.T) {
	r, tr := destroyFakeRouter(t, validRCSample("VPN", "NO-VPN"), "0.0.0.0/0 via 192.0.2.1 ISP\n")
	captureStdout(t, func() { r.Destroy() })
	var obj string
	for _, s := range tr.scripts {
		if strings.Contains(s, "no interface Proxy0") {
			obj = s
		}
	}
	if obj == "" {
		t.Fatal("destroy не выпустил шаг удаления объектов")
	}
	for _, present := range []string{"VPN", "NO-VPN"} {
		if !strings.Contains(obj, `no ip policy `+present) {
			t.Fatalf("живая политика %s без верба снятия:\n%s", present, obj)
		}
	}
	for _, absent := range []string{"VPN-TV", "VPN-Laptops-Phones", "DIRECT-NOVPN"} {
		if strings.Contains(obj, `no ip policy `+absent) {
			t.Fatalf("верб на отсутствующую политику %s (parse error[7405602], поле 28.12):\n%s", absent, obj)
		}
	}
	// доктрина не изменена: Proxy0 + echo на месте
	if !strings.Contains(obj, "ndm objects removed") {
		t.Fatal("destroy-объекты потеряли echo-верификатор")
	}
}

// нечитаемый rc — полный доктринальный набор (тот же открытый выбор архкома,
// что у purge: лучше шум, чем недоудаление).
func TestDestroy_PolicyVerbs_UnreadableRcFullSet(t *testing.T) {
	r, tr := destroyFakeRouter(t, "", "")
	captureStdout(t, func() { r.Destroy() })
	var obj string
	for _, s := range tr.scripts {
		if strings.Contains(s, "no interface Proxy0") {
			obj = s
		}
	}
	for _, n := range kgatePolicyNameOrder {
		if !strings.Contains(obj, `no ip policy `+n) {
			t.Fatalf("при нечитаемом rc нет верба доктринальной политики %s:\n%s", n, obj)
		}
	}
}

// паритет близнецов: одинаковое existing → одинаковые policy-вербы у purge
// и destroy (общий помощник, канон «близнецов чиним ОБА»).
func TestDestroy_PolicyVerbs_ParityWithPurge(t *testing.T) {
	existing := existingKgatePolicyNames(validRCSample("VPN", "VPN-TV"))
	if !existing["VPN"] || !existing["VPN-TV"] || existing["NO-VPN"] {
		t.Fatalf("existingKgatePolicyNames не harvestит блочную/однострочную голову: %v", existing)
	}
	purge := purgeNdmObjectsScript(existing)
	destroy := kgatePolicyRevertVerbs(existing)
	for _, n := range []string{"VPN", "VPN-TV"} {
		if !strings.Contains(purge, "no ip policy "+n) || !strings.Contains(destroy, "no ip policy "+n) {
			t.Fatalf("паритет сломан: %s отсутствует в одном из двух (purge=%v destroy=%v)", n,
				strings.Contains(purge, "no ip policy "+n), strings.Contains(destroy, "no ip policy "+n))
		}
	}
	for _, n := range []string{"NO-VPN", "VPN-Laptops-Phones", "DIRECT-NOVPN"} {
		if strings.Contains(destroy, "no ip policy "+n) {
			t.Fatalf("destroy эмитит верб отсутствующей политики %s", n)
		}
	}
}

// второй прогон идемпотен: чистый rc → ни одного policy-верба (после save
// объектов нет; шум нулевой — та же арифметика, что TestPurge_Idempotent-
// SecondRun на purge-стороне).
func TestDestroy_PolicyVerbs_IdempotentSecondRun(t *testing.T) {
	r, tr := destroyFakeRouter(t, validRCSample(), "")
	captureStdout(t, func() { r.Destroy() })
	for _, s := range tr.scripts {
		if strings.Contains(s, "no ip policy ") {
			t.Fatalf("на чистом роутере destroy слажит policy-вербы:\n%s", s)
		}
	}
}
