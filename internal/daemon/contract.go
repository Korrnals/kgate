package daemon

// contract.go — контрактная поверхность для кросс-модульных пинов (волна F
// Phase 3, ADR-0006): после переезда deploy в модуль kgate/deployer root не
// может импортировать deploy (цикл), а deploy-модуль может импортировать
// root. Поэтому armed-breaker-харнес, нужной парити-тесту
// TestDeployAxesPreflight_Breaker_SentinelAxesKeepLoud (переехал в
// deployer/internal/deploy/osc_armed_f3_test.go), экспортируется тонкой
// обёрткой без изменения прод-семантики. Новым прод-потребителям не использовать.

import (
	"time"

	"kgate/internal/model"
	"kgate/internal/osc"
)

// NewArmedBreakerContract — демон с ОТКРЫТЫМ окном breaker'а ( armed=true;
// окно на час вперёд): все d.ndm-вызовы короткозамкнуты sentinel'ом gate()
// без спавна; счётчик спавнов — в *spawns. Точная копия тестового харнеса
// armedBreakerDaemon (вооружённый breaker, ноль мутаций).
func NewArmedBreakerContract(spawns *int) *Daemon {
	d := New(&model.Config{})
	d.ndmcFn = func(string) string {
		if spawns != nil {
			*spawns++
		}
		return "ok"
	}
	d.ndmBr = ndmBreaker{armed: true, left: ndmBudgetPerTick, openUntil: time.Now().Add(time.Hour)}
	return d
}

// ContractSnapshotHealth — экспортный вход к snapshotHealth для
// кросс-модульного парити-пина (деплой-нога читает HS-поверхность демона).
func (d *Daemon) ContractSnapshotHealth(cmd string, now time.Time) osc.Snapshot {
	return d.snapshotHealth(cmd, now)
}
