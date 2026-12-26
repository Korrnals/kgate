package daemon

// relay_api.go — ручной цикл релея и guard-наблюдаемость (волна C C4b,
// вишлист №9, карточка 68a885ef): rebirth-автоматика (relayHealthTick,
// relay.go) лечит смерть слушателя на тике, но полевой диагностике нужна
// ЯВНАЯ ручка «рестарт релея без рестарта всего демона» — закрыть accept-ногу,
// дождаться смерти акцептора, переподнять. Сессии (relayHandle-горутины) не
// рвутся: закрывается только листенер, живые pipe продолжают качать.
//
//   POST /api/v1/relay/restart — мутация поверхности релея: mutation-circle
//                              guard (§4, как toggle/policy set/dns pin) +
//                              сериализация tickMu → relayMu (тот же порядок,
//                              что supervisorTick → relayHealthTick —
//                              перестановка = взаимоблокировка).
//
// Status.RelayGuard — сводка guard-таблиц под их мьютексами (ин-мемори
// состояние, b83f0d40-совместимо: ноль живых проб в наблюдении).

import (
	"errors"
	"fmt"
	"net"
	"time"
)

// relayRestartDeadWait — потолок ожидания смерти accept-горутины после
// закрытия листенера. Accept на закрытом листенере возвращается мгновенно
// (net.ErrClosed → close(dead)); таймаут = аномалия (wedged accept на
// in-flight Accept-споре) — рестарт отменяется: переподнятие при живом
// акцепторе дало бы «address already in use» и хуже прежнего состояния.
const relayRestartDeadWait = 3 * time.Second

// relayRestart — ручной цикл слушателя релея. Возвращает reply-мапу (тот же
// стиль ответа, что policy set) или ошибку (HTTP 500 у handler'а).
func (d *Daemon) relayRestart(logger func(string)) (map[string]any, error) {
	// guard §4: рестарт релея при открытом deploy/toggle/policy-круге —
	// мутация поверхности, на которую смотрят PV-оси круга; отказ громкий
	// до мутаций.
	if !d.beginMutationCircle() {
		logger("relay restart: ОТКАЗАН — открыт другой круг мутации (deploy-окно или предыдущий круг не завершён)")
		return nil, fmt.Errorf("relay restart отложен: открыт другой круг мутации (deploy на роутере или предыдущий toggle/policy set ещё идёт); повтори после завершения")
	}
	defer d.endMutationCircle()

	// Порядок tickMu → relayMu — байт-в-байт порядок supervisorTick →
	// relayHealthTick; реверс = детская взаимоблокировка с тиком.
	d.tickMu.Lock()
	defer d.tickMu.Unlock()
	d.relayMu.Lock()
	defer d.relayMu.Unlock()

	if d.relayDead == nil {
		return nil, fmt.Errorf("релея нет в этом поколении (старт-бинд отклонён или секция daemon без релея) — конфиг-дефект переподнятием не лечится (см. ОШИБКА старта и relayAssertTick)")
	}
	select {
	case <-d.relayDead:
		return nil, fmt.Errorf("слушатель уже мёртв — ручной рестарт ни к чему: relayHealthTick переподнял его на ближайшем тике; проверь kgate relay status")
	default:
	}
	addr, upstream := d.cfg.Daemon.RelayListen, d.cfg.Daemon.RelayUpstream
	if err := d.relayLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return nil, fmt.Errorf("закрытие слушателя %s: %w", addr, err)
	}
	select {
	case <-d.relayDead: // accept-горутина вышла (Accept вернул ErrClosed → close(dead))
	case <-time.After(relayRestartDeadWait):
		return nil, fmt.Errorf("accept-горутина не вышла за %s — рестарт отменён (переподнятие при живом акцепторе дало бы отказ bind); слушатель остался прежним", relayRestartDeadWait)
	}
	if err := d.relayStart(addr, upstream); err != nil {
		logger(fmt.Sprintf("relay restart: переподнятие %s не удалось: %v — ручка relayHealthTick на ближайшем тике", addr, err))
		return nil, fmt.Errorf("переподнятие %s не удалось: %w (relayHealthTick повторит на ближайшем тике)", addr, err)
	}
	alive := true
	select {
	case <-d.relayDead:
		alive = false
	default:
	}
	logger(fmt.Sprintf("relay restart: слушатель %s переподнят (alive=%v, сессии сохранены)", addr, alive))
	return map[string]any{
		"ndmc":     "(релей in-process — ndmc не задействован)",
		"listen":   addr,
		"upstream": upstream,
		"relay":    boolStr(alive),
		"sessions": d.relaySessions.Load(),
		"note":     "живые сессии не рвались: закрыт только accept-листенер",
	}, nil
}

// relayGuardSummary — Status.RelayGuard: таблицы rebirth/quiet под их
// мьютексами. Чтение НЕ материализует guard (lazy-init обходим — тестовые
// демоны без конструктора не получают пустые таблицы в память).
func (d *Daemon) relayGuardSummary() string {
	tracked, inBackoff := 0, 0
	d.rebirthMu.Lock()
	g := d.rebirth
	d.rebirthMu.Unlock()
	if g != nil {
		g.mu.Lock()
		now := g.nowCall()
		for _, e := range g.entries {
			tracked++
			if now.Before(e.nextDial) {
				inBackoff++
			}
		}
		g.mu.Unlock()
	}
	quietKeys := 0
	d.quietMu.Lock()
	a := d.quiet
	d.quietMu.Unlock()
	if a != nil {
		a.mu.Lock()
		for _, e := range a.entries {
			if e.events > 0 {
				quietKeys++
			}
		}
		a.mu.Unlock()
	}
	if tracked == 0 && quietKeys == 0 {
		return "quiet (нет активных эпизодов)"
	}
	return fmt.Sprintf("rebirth: %d tracked / %d в backoff; quiet: %d ключей с событиями в окне", tracked, inBackoff, quietKeys)
}
