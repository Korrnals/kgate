package client

// doctor_u9_origin_v1196_test.go — E4-F5b (KN-1810, ipk-поле 28.12): на
// ipk-происхождении стека (opkg-установка, kgate setup НИКОГДА не запускался)
// doctor FAIL-овал «учётка kgate (У9)» с подсказкой «повторите kgate setup»
// — учётка/канал :2222 вне контракта ipk, а красный вердикт толкает
// оператора заводить эпохальные артефакты на пакетной установке. Фикс:
// различение происхождения ПО ФАКТИЧЕСКИМ признакам (артефакты канала:
// kgate_authorized_keys / S45sshd-kgate / sshd_config_kgate), не угадыванию:
// ни одного артефакта → N/A (WARN, exit не валит) с примечанием; любой
// артефакт жив, а учётки нет → прешний честный FAIL (дефект эпохи).

import (
	"strings"
	"testing"

	"kgate/internal/deploy"
)

func TestDoctor_U9_IpkOriginIsNA(t *testing.T) {
	// ipk-происхождение: passwd-миры читаются, строки kgate нет, ни одного
	// артефакта эпохального канала нет
	files := map[string]string{
		"/opt/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nsshd:x:100:100:sshd:/opt/etc/ssh:/bin/false\n",
		"/etc/passwd":     "root:x:0:0:root:/root:/bin/sh\nadmin:x:0:0:admin:/mnt/...:/bin/sh\n",
	}
	deps := okDeps()
	deps.fileRead = func(path string) (string, error) {
		if c, ok := files[path]; ok {
			return c, nil
		}
		return "", notExistErr(path)
	}
	out, code := doctorRun(t, deps)
	if strings.Contains(out, "FAIL учётка kgate (У9)") {
		t.Fatalf("ipk-происхождение: У9 обязан быть N/A (WARN), а не FAIL:\n%s", out)
	}
	if !strings.Contains(out, "WARN учётка kgate (У9)") {
		t.Fatalf("нет soft-N/A строки У9:\n%s", out)
	}
	if !strings.Contains(out, "ipk") {
		t.Fatalf("примечание не называет ipk-происхождение:\n%s", out)
	}
	if code != 0 {
		t.Fatalf("N/A не должен валить exit-код: %d\n%s", code, out)
	}
	// подсказка «повтори setup» на ipk-ветке — вне примечания; точечная
	// рекомендация setup допустима текстом, но без recovery-драйва
	if strings.Contains(out, "FAIL") && strings.Contains(out, "учётка kgate") {
		t.Fatalf("У9 всё ещё даёт FAIL-ветку:\n%s", out)
	}
}

// эпохальное происхождение потеряло учётку (ключ канала жив) — прежний FAIL,
// N/A не имеет права глотать реальный дефект.
func TestDoctor_U9_EpochOriginAccountLostStaysFail(t *testing.T) {
	f := kgateRevisionFiles()
	delete(f, "/opt/etc/passwd") // ключи канала — на месте (f из healthy-мира)
	f["/opt/etc/passwd"] = "root:x:0:0:root:/root:/bin/sh\n"
	deps := okDeps()
	deps.fileRead = func(path string) (string, error) {
		if c, ok := f[path]; ok {
			return c, nil
		}
		return "", notExistErr(path)
	}
	out, code := doctorRun(t, deps)
	if code != 1 || !strings.Contains(out, "FAIL учётка kgate (У9)") {
		t.Fatalf("эпоха без учётки = FAIL (артефакты канала живы):\n%s", out)
	}
	// артефакт — только init-скрипт канала (ключей нет): тоже эпоха, тоже FAIL
	f2 := map[string]string{
		"/opt/etc/passwd": "root:x:0:0:root:/root:/bin/sh\n",
		"/etc/passwd":     "root:x:0:0:root:/root:/bin/sh\n",
	}
	deps2 := okDeps()
	deps2.fileRead = func(path string) (string, error) {
		if c, ok := f2[path]; ok {
			return c, nil
		}
		for _, art := range deploy.KgateChannelArtifacts() {
			if path == art {
				return "#!/bin/sh\n", nil
			}
		}
		return "", notExistErr(path)
	}
	out, code = doctorRun(t, deps2)
	if code != 1 || !strings.Contains(out, "FAIL учётка kgate (У9)") {
		t.Fatalf("живой артефакт канала при отсутствии учётки = FAIL, не N/A:\n%s", out)
	}
}
