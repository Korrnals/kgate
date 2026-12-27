package daemon

// d1fix_v1196_test — пины волны D1-фиксов 1.19.6 (аудит интеграционных
// контрактов, карточка a9903148). serveAPI строит mux инлайн и требует
// WebRoot-сертов — handler-формы пинятся source-scan'ом (прецедент
// micro_w13_test.go / TestAPIReboot_NdmcBypassPin).

import (
	"strings"
	"testing"
)

// TestAPIReboot_NdmcFail500Pin — ndmc-отказ «system reboot» обязан вернуть
// HTTP 500 ДО sleep/exit (аудит P2): при отклонённом reboot роутер НЕ
// ребутается, os.Exit уронил бы демон без перезагрузки; клиент же раньше
// получал 200 с телом ERR и ложно докладывал «команда принята».
func TestAPIReboot_NdmcFail500Pin(t *testing.T) {
	s := w13DaemonSource(t)
	iReboot := strings.Index(s, `d.ndmc("system reboot")`)
	if iReboot < 0 {
		t.Fatal("reboot-handler не найден: d.ndmc(\"system reboot\")")
	}
	tail := s[iReboot:]
	iFail := strings.Index(tail, `ndmcFailed(out)`)
	i500 := strings.Index(tail, `http.Error(w, "ndmc отклонил reboot: `)
	iStatus := strings.Index(tail, `http.StatusInternalServerError`)
	iExit := strings.Index(tail, `os.Exit(0)`)
	if iFail < 0 || i500 < 0 || iStatus < 0 || iExit < 0 {
		t.Fatalf("якоря reboot-handler не найдены: fail=%d 500=%d status=%d exit=%d", iFail, i500, iStatus, iExit)
	}
	if iFail > iExit || i500 > iExit {
		t.Fatalf("500 при ndmcFailed обязан стоять ДО sleep/exit (ответ обязан успеть уйти): fail=%d 500=%d exit=%d", iFail, i500, iExit)
	}
}
