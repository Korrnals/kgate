package decl

// stackhealth.go — вердикт пробы полного стека (шов F1, ADR-0006 Phase 1):
// тип перенесён из internal/deploy/osc_deploy.go:119-172 без изменения
// полей/семантики. Причина переезда: прод-замыкание main.go (на момент
// переезда; после F2 носитель — internal/deployer)
// (SetStackHealthProbe(func() deploy.StackHealth { return client.StackHealth(c) }))
// требовало client→deploy импорта, который транзитивно замыкал роутер-граф
// на x/crypto/ssh. Здесь — единый авторитет контракта; deploy держит
// алиас StackHealth = decl.StackHealth (то же имя, тот же набор методов),
// main.go не менялся до Phase 2 (Phase 2 влита мержем 494b4ca).

import "strings"

// StackHealth — вердикт пробы ПОЛНОГО стека после отката (К7-A, P1: класс
// подтверждён 2/2 эпизодами поля). Самоверификация осей vs PRE (D-5) не
// видела смерть демона и деградацию стека: rollback-без-демона 24.12
// (7 минут) и fallback-вступление 25.12 09:44-12:00 — откат отчитался
// ROLLED BACK, поле тем временем деградировало. Ноги лега:
// (а) демон жив (pid+API mTLS отвечает), (б) proxy0 up, (в) stack ≠ fallback
// (kgate status stack: fallback = деградация), (г) dns отвечает.
type StackHealth struct {
	DaemonAlive bool   // (а) API демона отвечает (mTLS, любой HTTP-код)
	Proxy0Up    bool   // (б) proxy0 state: up
	StackMode   string // (в) поле stack статуса: proxy0 | fallback | "" (не доказано)
	DNSOK       bool   // (г) dns отвечает (dns_state healthy/unmanaged)
	DNSState    string // сырое поле dns_state (для человеческой причины)
	Detail      string // человеческая причина деградации ("" при OK)
}

// OK — полный стек жив: ВСЕ четыре ноги лега. «Не доказано» (пустой
// stack-поле старого демона) ≠ зелёное — fail-closed: вердикт DEGRADED громче
// ложного ROLLED BACK (эпизоды поля — ровно про молчаливую деградацию).
func (h StackHealth) OK() bool {
	return h.DaemonAlive && h.Proxy0Up && h.StackMode == "proxy0" && h.DNSOK
}

// Why — человеческий перечень деградаций (Detail замещает, если проба несёт
// свой текст).
func (h StackHealth) Why() string {
	if strings.TrimSpace(h.Detail) != "" {
		return h.Detail
	}
	var legs []string
	if !h.DaemonAlive {
		legs = append(legs, "демон не ожил (API mTLS недоступен)")
	}
	if !h.Proxy0Up {
		legs = append(legs, "proxy0 не поднялся")
	}
	switch {
	case h.StackMode == "fallback":
		legs = append(legs, "stack=fallback (деградация: туннель не несёт трафик)")
	case h.StackMode == "":
		legs = append(legs, "stack-поле статуса пусто (не доказано)")
	}
	if !h.DNSOK {
		dns := h.DNSState
		if strings.TrimSpace(dns) == "" {
			dns = "нет данных"
		}
		legs = append(legs, "dns не отвечает (dns_state="+dns+")")
	}
	if len(legs) == 0 {
		return "неизвестная деградация"
	}
	return strings.Join(legs, "; ")
}
