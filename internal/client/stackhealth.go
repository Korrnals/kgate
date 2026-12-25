// stackhealth.go — проба ПОЛНОГО стека по mTLS status (К7-A, лег A-1, P1):
// deploy-откат обязан верифицировать ЖИЗНЬ стека, а не только оси vs PRE —
// эпизоды rollback-без-демона (24.12, 7 минут) и fallback-вступления
// (25.12 09:44-12:00): откат отчитался ROLLED BACK, поле тем временем
// деградировало. Ноги лега: (а) демон жив (pid+API mTLS), (б) proxy0 up,
// (в) stack ≠ fallback (kgate status stack: fallback = деградация),
// (г) dns отвечает.

package client

import (
	"encoding/json"
	"fmt"
	"strings"

	"kgate/internal/deploy"
	"kgate/internal/model"
)

// StackHealth — вердикт пробы полного стека после отката деплоя. Ошибка
// транспорта/HTTP ≥400 = демон не жив (fail-closed: «не доказано» ≠ жив).
// Словарь dns_state (daemon.go): healthy | degraded(<…>) | dead(<…>) |
// failover-ON(<…>) | unmanaged | starting. «Отвечает» = healthy (штатно),
// unmanaged (dns не заведён — оси честно легальна), failover-ON (резолв идёт
// через failover-ногу — LAN-DNS жив). degraded/dead/starting/пустота = не
// доказано.
func StackHealth(c *model.Config) deploy.StackHealth {
	b, code, err := apiRaw(c, "GET", "/api/v1/status", nil, 0)
	if err != nil {
		return deploy.StackHealth{Detail: fmt.Sprintf("API демона не ответил (%v)", err)}
	}
	if code >= 400 {
		return deploy.StackHealth{Detail: fmt.Sprintf("API демона: HTTP %d: %s", code, truncateBody(b))}
	}
	var st struct {
		Proxy0   string `json:"proxy0"`
		Stack    string `json:"stack"`
		DNSState string `json:"dns_state"`
	}
	if json.Unmarshal(b, &st) != nil {
		return deploy.StackHealth{Detail: "status не разбирается: " + truncateBody(b)}
	}
	h := deploy.StackHealth{
		DaemonAlive: true,
		Proxy0Up:    strings.HasPrefix(st.Proxy0, "state: up"),
		StackMode:   st.Stack,
		DNSState:    st.DNSState,
	}
	switch {
	case strings.HasPrefix(st.DNSState, "healthy"),
		strings.HasPrefix(st.DNSState, "unmanaged"),
		strings.HasPrefix(st.DNSState, "failover-ON"):
		h.DNSOK = true
	}
	return h
}

// truncateBody — голова тела для сообщения об ошибке (полный рендер не нужен).
func truncateBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
