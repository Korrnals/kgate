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
	// каждый тик; -D+-I дисциплина делает apply детерминированным)
	if out := sh(killswitchScript4(segs)); strings.HasPrefix(out, "ERR(") {
		logger("tun: " + ksChain4 + " не применилась: " + out)
	}
	if out := sh(killswitchScript6(segs)); strings.HasPrefix(out, "ERR(") {
		logger("tun: " + ksChain6 + " не применилась: " + out)
	}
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
