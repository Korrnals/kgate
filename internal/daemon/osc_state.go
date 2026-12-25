// osc_state.go — артефакт osc-state (OSC фаза-1, срез К1; спека
// docs/spec-osc-v1.md §1.1 + TL-решение §8.7): /opt/etc/kgate/osc-state-<cmd>.json
// рядом с intent-файлом — «было» мутации, источник отката для команд
// (toggle/deploy/policy set — срезы К2/К3).
//
// Дисциплина артефакта:
//   - ротация на ПОСЛЕДНИЙ снапшот: один файл на команду, tmp+rename —
//     краш посреди записи не оставляет битого «было»;
//   - ГИГИЕНА (К5-hardening п.6, security F1/F2): файл и tmp 0600
//     (health-снапшот не мирово-читаем), tmp через os.CreateTemp в том же
//     каталоге (O_EXCL-создание уникального имени — предпосаженный симлинк
//     на фиксированном .tmp-имени больше не пишется насквозь, класс CWE-59);
//   - TTL = deployInFlightWindow (270s, daemon.go — то же окно мутации):
//     просроченный снапшот откат-источником быть не может (SnapshotFresh
//     fail-closed по taken_at);
//   - GC vs ЖИВОЙ КРУГ (К5-hardening п.6, security F3/QA P2-5): ВЫБРАН
//     вариант «in-flight skip» (не арифметика TTL ≥ worst-case): круг
//     мутации уже штампует deploy.epoch (GUARD К5-core — begin/endMutationCircle
//     у демона, деплой-CLI тот же штамп), gcOscStateTick просто НЕ РАБОТАЕТ,
//     пока штамп свеж. Эффективный TTL считается от КОНЦА круга (штамп снят
//     → возраст taken_at > TTL → снос), а худший круг (toggle до ~12 мин,
//     deploy-гейт с settling 90s + самоверификация) покрыт пропуском, а не
//     пином констант: изменение таймингов круга не требует пересчёта TTL;
//   - GC — тиком демона (gcOscStateTick); РУЧНОГО `osc gc` НЕ ЗАВОДИМ
//     (TL §8.7): краш CLI закрывается тиком после рестарта.
package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kgate/internal/osc"
)

// oscStatePrefix / oscStateSuffix — маска GC (osc-state-<cmd>.json).
const (
	oscStatePrefix = "osc-state-"
	oscStateSuffix = ".json"
)

// oscStatePath — путь артефакта команды (рядом с intent, паттерн
// rideThroughPath: intentPath-сеам тестов переносит и его).
func (d *Daemon) oscStatePath(cmd string) (string, error) {
	name, err := osc.OscStateFileName(cmd)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(d.intentFile()), name), nil
}

// writeOscState — ротация на последний снапшот: tmp+rename поверх
// osc-state-<cmd>.json (атомарно: читатель видит всегда валидный JSON).
// Файл ПЕРЕД мутацией (crash-safety, паттерн rideThroughOpen: краш после
// записи и посреди вербов оставляет восстановимое «было»).
// ГИГИЕНА (К5-hardening п.6): tmp — os.CreateTemp в том же каталоге
// (уникальное имя, O_EXCL 0600 — предпосаженный симлинк на старом
// фиксированном имени path+".tmp" больше не пишется насквозь, CWE-59-класс),
// итоговый файл 0600 (security F1).
func (d *Daemon) writeOscState(s osc.Snapshot, logger func(string)) error {
	path, err := d.oscStatePath(s.Cmd)
	if err != nil {
		return err
	}
	b, err := osc.MarshalSnapshot(s)
	if err != nil {
		return fmt.Errorf("osc: снапшот не сериализуется: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("osc: tmp в %s не создан: %w", filepath.Dir(path), err)
	}
	tmp := f.Name()
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("osc: %s не записан: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("osc: %s не закрыт: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("osc: ротация %s не удалась: %w", path, err)
	}
	logger(fmt.Sprintf("osc: health-снапшот записан (%s, cmd=%s, taken_at=%s)", path, s.Cmd, s.TakenAt))
	return nil
}

// gcOscStateTick — GC тиком демона: osc-state-*.json старше TTL удаляются.
// TTL = deployInFlightWindow (TL §8.7: окно мутации и TTL артефакта — одна
// константа). КРУГ В ПОЛЁТЕ (К5-hardening п.6): штамп deploy.epoch свеж
// (GUARD К5-core: круг демона / CLI-деплой) — GC НЕ РАБОТАЕТ вовсе:
// артефакт живого круга сносу не подлежит, эффективный TTL считается от
// конца круга (штамп снят → обычный возраст taken_at > TTL). Битый/чужой
// JSON удалить ЛОКАЛЬНО громко (он никогда не станет свежим — молча
// копиться не должен; rollback-источник такого файла быть не может:
// ParseSnapshot отказал бы до использования).
func (d *Daemon) gcOscStateTick(logger func(string)) {
	if d.deployInFlight() {
		return // круг мутации идёт — артефакт живого круга не сносится
	}
	dir := filepath.Dir(d.intentFile())
	entries, err := os.ReadDir(dir)
	if err != nil {
		return // каталога ещё нет — артефактов нет
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, oscStatePrefix) || !strings.HasSuffix(name, oscStateSuffix) {
			continue
		}
		path := filepath.Join(dir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			continue // прочитается на следующем тике
		}
		s, err := osc.ParseSnapshot(raw)
		if err != nil {
			logger("osc: артефакт " + path + " не разбирается (" + err.Error() + ") — снят GC (rollback-источником быть не мог)")
			os.Remove(path)
			continue
		}
		if !osc.SnapshotFresh(s, time.Now(), deployInFlightWindow) {
			os.Remove(path)
			logger(fmt.Sprintf("osc: артефакт %s просрочен (TTL %s, cmd=%s, taken_at=%s) — снят GC", path, deployInFlightWindow, s.Cmd, s.TakenAt))
		}
	}
}

// fileSHA256 — sha256 файла (ось «sha256 живого config.json» §1.1). Ошибка
// чтения = ошибка: снапшот оставит поле пустым ("" = «не посчитан», не
// «совпадает» — честность пустоты).
func fileSHA256(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("osc: %s не читается: %w", path, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
