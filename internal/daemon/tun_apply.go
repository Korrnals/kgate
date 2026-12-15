package daemon

// tun_apply — тик-вайринг tun data-path (kgate-009, ADR-0002 п.5/6/14):
// пересборка конфига sing-box (route-матрица, per-узловые оверрайды — каждый
// тик: дрейф DHCP-аренды приходит и уходит), перезакладка цепочек
// KILLSWITCH4/6 и рестарт движка на фактически изменившийся конфиг.
// Легаси (tun-секции нет) — no-op: поведение байт-в-байт как сегодня.
//
// Fail-closed: любая ошибка резолва/генерации/check — громкий лог, живой
// конфиг и существующие цепочки не тронуты (частичное применение хуже
// честного отказа).

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// tunTick — один проход reconciler'а tun-режима. Вызывается на старте демона
// (до ensure — конфиг готов ДО спавна движка) и каждый супервизорный тик.
func (d *Daemon) tunTick(logger func(string)) {
	if len(d.cfg.Tun.Segments) == 0 {
		return // легаси: tun data-path выключен декларацией
	}
	tbl, err := d.hotspotTable()
	if err != nil {
		logger("tun: host-таблица недоступна: " + err.Error() + " — конфиг и цепочки не трогаю")
		return
	}
	segs, warns, err := d.resolveTunSegments(tbl)
	for _, w := range warns {
		logger(w)
	}
	if err != nil {
		logger("tun: " + err.Error())
		return
	}
	cur, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig)
	if err != nil {
		logger("tun: не читаю текущий sing-box конфиг " + d.cfg.Daemon.SingBoxConfig + ": " + err.Error())
		return
	}
	gen, err := buildTunSingBoxConfig(cur, segs)
	if err != nil {
		logger("tun: генерация конфига не удалась: " + err.Error() + " — файл не пишу")
		return
	}
	if !bytes.Equal(gen, cur) {
		d.applyGeneratedConfig(gen, logger) // write .new → sing-box check → swap → restart
	}
	// цепочки перезакладываются каждый тик (гейт G2: позиция-1 восстановлена
	// каждый тик; -D+-I дисциплина делает apply детерминированным). kill-вход
	// слоя (b) — discovery каждый тик: ndm-марки per-device привязок и
	// WAN-интерфейс — живое состояние, меняется в ndm без рестарта демона.
	kill := d.killInput(logger, sh)
	if out := sh(killswitchScript4(segs, kill)); strings.HasPrefix(out, "ERR(") {
		logger("tun: " + ksChain4 + " не применилась: " + out)
	}
	if out := sh(killswitchScript6(segs, kill)); strings.HasPrefix(out, "ERR(") {
		logger("tun: " + ksChain6 + " не применилась: " + out)
	}
}

// killInput — discovery kill-слоя (b) на тик (kgate-014, ADR-0002 п.6b):
// WAN-интерфейс из main default route + ndm-fwmark из ip rule prio 100–105
// (оба семейства; routes.go discover*). Контракт fail-closed: пустой/неопознанный
// результат НЕ компенсируется догадкой — исключение остаётся пустым (REJECT
// без mark-матча накроет и per-device NO-VPN), REJECT при неопознанном WAN
// не ставится вовсе; каждый вырожденный случай громко логируется один раз
// на состояние (log-once, паттерн pinWarned), восстановление молчит.
// run — seam: прод — sh, тесты — фейк.
func (d *Daemon) killInput(logger func(string), run func(string) string) ksKill {
	k := ksKill{
		Wan:   discoverWanIface(run, ipBinFor()),
		Marks: discoverNdmMarks(run, ipBinFor()),
	}
	if k.wanOK() {
		d.ksClearWarn("wan")
	} else {
		reason := "не опознан (main default route пуст или не читается)"
		if k.Wan == tunIfaceName {
			reason = "discovery вернул " + tunIfaceName + " — REJECT на tun недопустим"
		}
		d.ksWarnOnce(logger, "wan", "tun: kill-слой(b): WAN-интерфейс "+reason+" — REJECT-вербы слоя (b) не ставлю, повтор на следующем тике")
	}
	if len(k.Marks) == 0 {
		d.ksWarnOnce(logger, "marks", "tun: kill-слой(b): ndm-fwmark не обнаружены (ip rule prio 100–105) — исключение пустое: сегментный REJECT накроет и per-device NO-VPN (fail-closed до вердикта пробы M1)")
	} else {
		d.ksClearWarn("marks")
	}
	return k
}

// ksWarnOnce / ksClearWarn — log-once per состояние (паттерн pinWarned /
// routeEngine.warnOnce): аномалия discovery kill-слоя шумит один раз,
// восстановление молчит.
func (d *Daemon) ksWarnOnce(logger func(string), key, msg string) {
	if d.ksKillWarned == nil {
		d.ksKillWarned = map[string]bool{}
	}
	if d.ksKillWarned[key] {
		return
	}
	d.ksKillWarned[key] = true
	logger(msg)
}

func (d *Daemon) ksClearWarn(key string) {
	delete(d.ksKillWarned, key)
}

// applyGeneratedConfig — валидация и атомарная подмена конфига + рестарт
// движка (паттерн deploy.PushConfig, адаптированный под демон: check по
// .new до подмены, живой конфиг не обрезается in place).
func (d *Daemon) applyGeneratedConfig(gen []byte, logger func(string)) {
	tmp := d.cfg.Daemon.SingBoxConfig + ".new"
	if err := os.WriteFile(tmp, gen, 0644); err != nil {
		logger("tun: запись " + tmp + " не удалась: " + err.Error())
		return
	}
	check := sh(strconv.Quote(d.cfg.Daemon.SingBoxBin) + " check -c " + strconv.Quote(tmp))
	if strings.HasPrefix(check, "ERR(") {
		os.Remove(tmp)
		logger("tun: sing-box check отверг пересобранный конфиг: " + check + " — живой конфиг не тронут")
		return
	}
	if err := os.Rename(tmp, d.cfg.Daemon.SingBoxConfig); err != nil {
		os.Remove(tmp)
		logger("tun: подмена конфига не удалась: " + err.Error())
		return
	}
	d.mgr.restart(d.mgr.procs[0])
	logger("tun: конфиг sing-box пересобран (инбаунды/route-матрица) — движок перезапущен")
}

// restart перезапускает процесс по pidfile: SIGKILL (семантика killAll —
// у sing-box нет graceful-требований, deploy использует killall -9), чистка
// pidfile и спавн заново. Ошибка старта возвращается в report ensure() на
// следующем тике.
func (m *procManager) restart(p *proc) {
	if m.alive(p) {
		if b, err := os.ReadFile(p.pidfile); err == nil {
			if pid, e := strconv.Atoi(strings.TrimSpace(string(b))); e == nil && pid > 0 && pid != os.Getpid() {
				syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		time.Sleep(time.Second) // движок должен успеть закрыть листенеры
	}
	os.Remove(p.pidfile)
	_ = m.start(p)
}
