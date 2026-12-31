package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"kgate/internal/model"
	"kgate/internal/policy"
	"kgate/internal/ruexit"

	"golang.org/x/sys/unix"
)

const (
	// ruDirectTag — direct-исход RU, привязанный к живому не-VPN интерфейсу.
	ruDirectTag = "direct-ru"
	// ruDirectReject — нет живого интерфейса: гео-ветка reject, не дефолтный WAN.
	ruDirectReject = "ru-direct-reject"
)

// ruDialFn — прод-проба монитора: набор целей, не один TCP. Тестовый шов
// ruProbeDialFn сохраняется.
func (d *Daemon) ruDialFn() func(string, time.Duration) error {
	if d.ruProbeDialFn != nil {
		return d.ruProbeDialFn
	}
	return func(addr string, timeout time.Duration) error {
		return d.prodDirectHealth(timeout)
	}
}

// ruFlipForced — включённый российский выход. stop=true значит legacy-резолв
// (interim sub-proxy) вызывать нельзя. При заданной учётке цель всегда ru-exit,
// даже если тега ещё нет в файле: рендер его добавит. Пустая учётка — не NL.
func (d *Daemon) ruFlipForced(logger func(string)) (string, bool) {
	if d.cfg == nil || !d.cfg.Subscription.RUExit.Enabled {
		return "", false
	}
	if d.cfg.Subscription.RUExit.URI == "" {
		logger("RU-EXIT: FAIL-LOUD: учётка российского выхода не задана — не ухожу на sub-proxy/NL")
		return "", true
	}
	logger("RU-EXIT: режим включён — цель ru-exit, не sub-proxy")
	return ruExitTag, true
}

func (d *Daemon) ruDirectArm() {
	d.ruDirectArmed = true
	if d.ruIfaceList == nil {
		d.ruIfaceList = listUpIfaces
	}
	if d.ruIfaceProbe == nil {
		d.ruIfaceProbe = d.probeIfacePath
	}
}

func (d *Daemon) prodDirectHealth(timeout time.Duration) error {
	d.refreshRUDirect(d.ruLog)
	if !d.ruPathOK() {
		return errors.New("прямой путь не подтверждён набором проб")
	}
	return nil
}

func (d *Daemon) ruPathOK() bool {
	d.ruPathMu.Lock()
	defer d.ruPathMu.Unlock()
	return d.ruPathHealthy && d.ruIface != ""
}

func (d *Daemon) currentRUIface() string {
	d.ruPathMu.Lock()
	defer d.ruPathMu.Unlock()
	return d.ruIface
}

// refreshRUDirect обновляет кэш живого интерфейса. Вызывается вне tickMu.
// Возвращает факт смены интерфейса.
func (d *Daemon) refreshRUDirect(logger func(string)) bool {
	if !d.ruDirectArmed {
		return false
	}
	d.ruPathMu.Lock()
	if !d.ruPathAt.IsZero() && time.Since(d.ruPathAt) < 3*time.Second {
		d.ruPathMu.Unlock()
		return false
	}
	current := d.ruIface
	d.ruPathMu.Unlock()

	list := d.ruIfaceList
	if list == nil {
		list = listUpIfaces
	}
	probe := d.ruIfaceProbe
	if probe == nil {
		probe = d.probeIfacePath
	}
	names := list()
	iface, err := ruexit.SelectInterface(names, func(n string) bool {
		ok, _ := probe(n)
		return ok
	}, current)

	d.ruPathMu.Lock()
	prev := d.ruIface
	if err != nil {
		d.ruIface = ""
		d.ruPathHealthy = false
	} else {
		d.ruIface = iface
		d.ruPathHealthy = true
	}
	now := d.ruIface
	d.ruPathAt = time.Now()
	changed := prev != now
	d.ruPathMu.Unlock()
	if changed && logger != nil {
		switch {
		case now == "":
			logger("RU-DIRECT: FAIL-LOUD: живого не-VPN интерфейса нет — один TCP к 77.88.55.242:443 не считаю здоровьем, RU-direct не уходит в дефолтный WAN")
		case prev == "":
			logger("RU-DIRECT: прямой исход RU привязан к " + now + " (набор проб, не один TCP)")
		default:
			logger("RU-DIRECT: живой интерфейс сменился " + prev + " → " + now + ", перепривязка")
		}
	}
	return changed
}

func (d *Daemon) applyRUDirect(logger func(string), cur *[]byte, segs []tunSegmentInput) {
	if !d.ruDirectArmed {
		return
	}
	iface := d.currentRUIface()
	if iface == "" {
		for i := range segs {
			segs[i].RUDirectTag = ruDirectReject
		}
		return
	}
	*cur = augmentRUDirectBind(*cur, iface)
	for i := range segs {
		segs[i].RUDirectTag = ruDirectTag
	}
}

// probeIfacePath — интерфейс жив, только если набор целей целиком зелёный
// и проба привязана к нему (минуя туннель). Обе цели — ПОЛНЫЙ TLS-handshake
// с SNI сайта: SYN-ACK без живого сайта — тот же класс лжи, что и голый TCP
// (поле 21.12: 10 успехов TCP-проб при мёртвых ya.ru и lenta.ru).
func (d *Daemon) probeIfacePath(iface string) (bool, string) {
	timeout := 2 * time.Second
	tlsProbe := d.ruProbeTLS
	if tlsProbe == nil {
		tlsProbe = tlsBind
	}
	resolve := d.ruProbeResolve
	if resolve == nil {
		resolve = resolveBound
	}
	results := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		err := tlsProbe(iface, ruexit.ProbeYaRU, "ya.ru", timeout)
		mu.Lock()
		results["ya.ru"] = err == nil
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		ip, err := resolve(iface, ruexit.ProbeLentaName, timeout)
		ok := false
		if err == nil {
			ok = tlsProbe(iface, net.JoinHostPort(ip, "443"), "lenta.ru", timeout) == nil
		}
		mu.Lock()
		results["lenta.ru"] = ok
		mu.Unlock()
	}()
	wg.Wait()
	if ruexit.PathHealthy(results) {
		return true, ""
	}
	if results["ya.ru"] && !results["lenta.ru"] {
		return false, "TLS до ya.ru прошёл, живого сайта lenta.ru нет — открытый порт не значит живой сайт (интерфейс " + iface + " не выбран)"
	}
	return false, ""
}

// ruTransitionOff — переход продуктового режима ru on → off: сброс эпизода
// фейловера (устаревшая цель ru-exit/sub-proxy не должна держать правила
// после выключения) + громкая строка возврата на прямой исход. no-op вне
// перехода. Вызывается из off-ветки тика (tun_apply.go) под tickMu.
func (d *Daemon) ruTransitionOff(logger func(string)) {
	if !d.ruPrevEnabled {
		return
	}
	d.ruPrevEnabled = false
	if d.ruFO != nil {
		d.ruFO.reset()
	}
	if logger == nil {
		return
	}
	iface := d.currentRUIface()
	if iface != "" {
		logger("RU-EXIT: выключен — RU-сегмент вернулся на прямой исход через " + iface + " (набор проб, не один TCP)")
	} else {
		logger("RU-EXIT: выключен — живого интерфейса нет, прямой исход в reject до появления (не дефолтный WAN)")
	}
}

func listUpIfaces() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		out = append(out, ifi.Name)
	}
	return out
}

func bindControl(iface string) func(string, string, syscallRaw) error {
	return func(network, address string, c syscallRaw) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		return serr
	}
}

// syscallRaw — узкий интерфейс RawConn, чтобы тесты не тащили сеть.
type syscallRaw interface {
	Control(func(uintptr)) error
}

func dialBind(iface, addr string, timeout time.Duration) error {
	d := net.Dialer{Timeout: timeout, Control: func(network, address string, c syscall.RawConn) error {
		return bindControl(iface)(network, address, c)
	}}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

func tlsBind(iface, addr, sni string, timeout time.Duration) error {
	d := &net.Dialer{Timeout: timeout, Control: func(network, address string, c syscall.RawConn) error {
		return bindControl(iface)(network, address, c)
	}}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		return err
	}
	return conn.Close()
}

func resolveBound(iface, name string, timeout time.Duration) (string, error) {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout, Control: func(network, address string, c syscall.RawConn) error {
				return bindControl(iface)(network, address, c)
			}}
			return d.DialContext(ctx, "udp", "77.88.8.8:53")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ips, err := r.LookupIP(ctx, "ip4", name)
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = errors.New("нет A-записи")
		}
		return "", err
	}
	return ips[0].String(), nil
}

func (d *Daemon) ruFronts() []ruexit.Front {
	if d.cfg == nil || len(d.cfg.Subscription.RUExit.Fronts) == 0 {
		return ruexit.DefaultFronts()
	}
	out := make([]ruexit.Front, 0, len(d.cfg.Subscription.RUExit.Fronts))
	for _, f := range d.cfg.Subscription.RUExit.Fronts {
		out = append(out, ruexit.Front{
			Name: f.Name, Address: f.Address, Port: f.Port, CDNHY2: f.CDNHY2, Note: f.Note,
		})
	}
	return out
}

func (d *Daemon) frontProbe(f ruexit.Front) bool {
	if d.ruFrontProbe != nil {
		return d.ruFrontProbe(f)
	}
	port := f.Port
	if port == 0 {
		port = 443
	}
	addr := net.JoinHostPort(f.Address, fmt.Sprintf("%d", port))
	iface := d.currentRUIface()
	if iface != "" {
		return dialBind(iface, addr, 2*time.Second) == nil
	}
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// pinRUExitFront переписывает server ru-exit на выбранный фронт.
// Ошибка — не NL и не мёртвый узел.
func (d *Daemon) pinRUExitFront(cur []byte, logger func(string)) ([]byte, error) {
	fronts := d.ruFronts()
	want := d.cfg.Subscription.RUExit.Node
	selected, err := ruexit.SelectNode(fronts, want, d.ruNodeSticky, d.frontProbe)
	if err != nil {
		return cur, err
	}
	changed := d.ruNodeSticky != selected.Name
	out, err := pinRUExitServer(cur, selected)
	if err != nil {
		return cur, err
	}
	d.ruNodeSticky = selected.Name
	if changed && logger != nil {
		if selected.Note != "" {
			logger("RU-EXIT: узел " + selected.Name + " — " + selected.Note)
		}
		logger("RU-EXIT: выход с IP фронта " + selected.Name + " (" + selected.Address + ")")
	}
	return out, nil
}

func pinRUExitServer(cur []byte, front ruexit.Front) ([]byte, error) {
	var cfg map[string]any
	if err := json.Unmarshal(cur, &cfg); err != nil {
		return cur, errors.New("живой конфиг не разбирается — ru-exit не пиную")
	}
	obs, _ := cfg["outbounds"].([]any)
	found := false
	for _, o := range obs {
		m, _ := o.(map[string]any)
		if tag, _ := m["tag"].(string); tag != ruExitTag {
			continue
		}
		// пин трогает ТОЛЬКО host: server_port и hop-список server_ports
		// (защита от DPI — ADR-0030/0033, решение владельца) едут из учётки
		// как есть; sticky = один сервер, не отказ от хоп-списка
		m["server"] = front.Address
		found = true
		break
	}
	if !found {
		return cur, errors.New("outbound ru-exit нет в скелете — цель не подставлена")
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return cur, errors.New("маршал ru-exit не удался")
	}
	return append(b, '\n'), nil
}

func augmentRUDirectBind(cur []byte, iface string) []byte {
	if iface == "" {
		return cur
	}
	var cfg map[string]any
	if json.Unmarshal(cur, &cfg) != nil {
		return cur
	}
	ob := map[string]any{
		"type":           "direct",
		"tag":            ruDirectTag,
		"bind_interface": iface,
	}
	obs, _ := cfg["outbounds"].([]any)
	for i, o := range obs {
		m, _ := o.(map[string]any)
		if tag, _ := m["tag"].(string); tag == ruDirectTag {
			if m["bind_interface"] == iface {
				return cur
			}
			obs[i] = ob
			cfg["outbounds"] = obs
			return remarshalOr(cfg, cur)
		}
	}
	cfg["outbounds"] = append(obs, ob)
	return remarshalOr(cfg, cur)
}

func remarshalOr(cfg map[string]any, orig []byte) []byte {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return orig
	}
	return append(b, '\n')
}

func (d *Daemon) ruState() ruexit.State {
	st := ruexit.State{AccountRef: ruexit.AccountRef}
	if d.cfg == nil {
		st.Fronts = ruexit.DefaultFronts()
		return st
	}
	rx := d.cfg.Subscription.RUExit
	st.URI = rx.URI
	st.Enabled = rx.Enabled
	st.Node = rx.Node
	st.Sticky = d.ruNodeSticky
	if rx.AccountRef != "" {
		st.AccountRef = rx.AccountRef
	}
	st.Fronts = d.ruFronts()
	return st
}

func (d *Daemon) storeRUState(st ruexit.State) {
	if d.cfg == nil {
		d.cfg = &model.Config{}
	}
	d.cfg.Subscription.RUExit.URI = st.URI
	d.cfg.Subscription.RUExit.Enabled = st.Enabled
	d.cfg.Subscription.RUExit.Node = st.Node
	d.cfg.Subscription.RUExit.AccountRef = st.AccountRef
	d.ruNodeSticky = st.Sticky
	fronts := make([]model.RUExitFront, 0, len(st.Fronts))
	for _, f := range st.Fronts {
		fronts = append(fronts, model.RUExitFront{
			Name: f.Name, Address: f.Address, Port: f.Port, CDNHY2: f.CDNHY2, Note: f.Note,
		})
	}
	d.cfg.Subscription.RUExit.Fronts = fronts
}

func (d *Daemon) persistRU(st ruexit.State) error {
	if d.cfg == nil || d.cfg.SourcePath == "" {
		return nil
	}
	return ruexit.WriteFile(d.cfg.SourcePath, st)
}

func (d *Daemon) ruPublic(res ruexit.Result) map[string]any {
	fronts := make([]map[string]any, 0, len(res.Fronts))
	for _, f := range res.Fronts {
		fronts = append(fronts, map[string]any{
			"name":    f.Name,
			"address": f.Address,
			"port":    f.Port,
			"auto":    f.AutoEligible(),
			"note":    f.Note,
		})
	}
	return map[string]any{
		"mode":    res.Mode,
		"node":    res.Node,
		"address": res.Address,
		"account": res.Account,
		"note":    res.Note,
		"iface":   d.currentRUIface(),
		// exit_devices — per-device RU-EXIT v1.18.8: opt-in список поверхностью
		// статуса (P3-1 ревью слайса). Пустой список ЛЕГАЛЕН (по умолчанию все
		// устройства RU напрямую) — без аларма, но виден оператору без чтения
		// yaml; nil отдаётся как [] (JSON null не рендерится клиентом как список).
		"exit_devices": func() []string {
			if d.cfg == nil {
				return []string{}
			}
			devs := d.cfg.Subscription.RUExit.ExitDevices
			if len(devs) == 0 {
				return []string{}
			}
			return devs
		}(),
		"account_ref": resAccountRef(d),
		"fronts":      fronts,
		// reject=true: off-режим, живого интерфейса нет — RU-правила в reject
		// (громкий fail по набору проб, не дефолтный WAN и не молча ru-exit).
		"reject": d.cfg != nil && !d.cfg.Subscription.RUExit.Enabled && d.currentRUIface() == "",
	}
}

// ruStatus — статус ru через Apply(status); seam-метод поверх ruStatusFn
// (nil = прод). err раньше глотался (_ discard) — при err публичный статус
// собирался из zero-value Result и молча врал «всё выключено»; теперь
// вызывающий обязан ответить 500 (аудит контрактов 1.19.6 P2).
func (d *Daemon) ruStatus() (ruexit.Result, error) {
	if d.ruStatusFn != nil {
		return d.ruStatusFn()
	}
	_, res, err := ruexit.Apply(d.ruState(), "status", "", "", nil)
	return res, err
}

func (d *Daemon) handleRU(w http.ResponseWriter, r *http.Request, logger func(string)) {
	if logger == nil {
		logger = func(string) {}
	}
	if r.Method == http.MethodGet {
		res, err := d.ruStatus()
		if err != nil {
			// err Apply обязан дойти до клиента как 500 (аудит контрактов
			// 1.19.6 P2): раньше глотался — статус молча деградировал в
			// zero-value. sanitizeRUErr не выпускает креду учётки в тело.
			http.Error(w, "статус ru не собран: "+sanitizeRUErr(err), http.StatusInternalServerError)
			return
		}
		pub := d.ruPublic(res)
		d.attachExitDrift(pub)
		json.NewEncoder(w).Encode(pub)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "метод "+r.Method+" запрещён", http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		Op     string `json:"op"`
		Node   string `json:"node"`
		URI    string `json:"uri"`
		Device string `json:"device"`
	}
	decErr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in)
	if decErr != nil && decErr.Error() != "EOF" {
		http.Error(w, "тело запроса не разбирается", http.StatusBadRequest)
		return
	}
	// devices-add/remove (v1.18.9, тик 1c5b33c5): переключатель владельца
	// «устройство через RU-узел ↔ RU напрямую» — операции списка, не режима;
	// обрабатываются ДО Apply (тот не знает список). list едет GET'ом
	// (exit_devices в ruPublic).
	switch in.Op {
	case "devices-add", "devices-remove":
		d.handleRUDevices(w, in.Op, strings.TrimSpace(in.Device), logger)
		return
	}
	st, res, err := ruexit.Apply(d.ruState(), in.Op, in.Node, in.URI, d.frontProbe)
	if err != nil {
		http.Error(w, sanitizeRUErr(err), http.StatusBadRequest)
		return
	}
	if res.Mode == ruexit.ModeOn && len(d.cfg.Tun.Segments) == 0 {
		http.Error(w, "RU-поверхности рендера нет (tun-секция пуста) — включение не подтверждено", http.StatusBadRequest)
		return
	}
	// Персистентность ДО памяти (ru-cred-sync, поле 23.12): при отказе записи
	// yaml память не должна расходиться с диском — иначе следующий тик
	// отрендерит в живой конфиг поколение, которого нет ни в одном
	// персистентном хранилище (рестарт потеряет кред). Отказ записи = честный
	// 500 без изменения состояния демона.
	if err := d.persistRU(st); err != nil {
		http.Error(w, "не записал локальный yaml", http.StatusInternalServerError)
		return
	}
	d.storeRUState(st)
	logger("RU-EXIT: режим " + res.Mode + " узел " + res.Node + " учётка " + res.Account)
	if len(d.cfg.Tun.Segments) > 0 {
		d.ruRerender(logger)
	}
	// P2b: «включен» отдаётся только по применённому рендеру — верю живому
	// конфигу, не памяти. Нет outbound ru-exit в применённом конфиге —
	// честный отказ, а не успех.
	if res.Mode == ruexit.ModeOn && !liveOutboundTags(d.cfg.Daemon.SingBoxConfig)[ruExitTag] {
		http.Error(w, "RU-EXIT: FAIL-LOUD: в применённом конфиге нет outbound ru-exit — режим не подтверждаю", http.StatusInternalServerError)
		return
	}
	pub := d.ruPublic(res)
	d.attachExitDrift(pub)
	json.NewEncoder(w).Encode(pub)
}

func sanitizeRUErr(err error) string {
	msg := err.Error()
	if strings.Contains(msg, "://") || strings.Contains(msg, "password") {
		return "учётка российского выхода не разбирается"
	}
	return msg
}

// handleRUDevices — devices-add/devices-remove (v1.18.9, тик 1c5b33c5):
// переключатель владельца opt-in списка exit_devices. Запись идёт в
// SourcePath демона (ruexit.SetExitDevices — единый барьер
// model.ValidExitDeviceNames ДО записи, roundtrip-гарантия model.Load),
// память демона обновляется синхронно (тики читают cfg), затем немедленный
// ререндер гранул (ruRerender под tickMu) и неблокирующий Nudge route-engine
// (kernel exit-правила без ожидания тика). Идемпотентность: повторный add
// присутствующего / remove отсутствующего — честный no-op без перезаписи
// yaml (side-effecting POST обязан переживать ретрай).
func (d *Daemon) handleRUDevices(w http.ResponseWriter, op, name string, logger func(string)) {
	if logger == nil {
		logger = func(string) {}
	}
	if name == "" {
		http.Error(w, "device не задан — ожидается имя устройства (hostname-токен)", http.StatusBadRequest)
		return
	}
	if d.cfg == nil || d.cfg.SourcePath == "" {
		http.Error(w, "локальный yaml не задан (SourcePath пуст) — список не пишу", http.StatusInternalServerError)
		return
	}
	cur := append([]string(nil), d.cfg.Subscription.RUExit.ExitDevices...)
	found := false
	for _, n := range cur {
		if n == name {
			found = true
			break
		}
	}
	var names []string
	var note string
	switch op {
	case "devices-add":
		if found {
			d.respondRUDevices(w, "устройство "+name+" уже в списке — список не изменился")
			return
		}
		// Guard на входе (v1.19.8 H8, вариант «а», инцидент core-51 31.12):
		// устройство с ЖИВОЙ политикой NO-VPN в список не пускаем — add
		// молча породил бы запись, которую живой гард resolve всё равно
		// глушит (deployed-дрейф И3). Нечитаемая живая таблица НЕ банит
		// (транзит не цель guard'а) — предупреждаем и пишем, детект
		// доедет через exit_devices_drift статуса/резолва.
		tbl, terr := d.hotspotTable()
		if terr == nil {
			if h := hostByName(tbl, name); h != nil && exitLivePolicy(tbl, h.MAC, h.Segment) == policy.PolicyNoVPN {
				line := "ru-exit: устройство " + strconv.Quote(name) + " не добавлено — живая политика " + policy.PolicyNoVPN +
					", ru-exit её не перебивает (инцидент 31.12: правило 97 замкнуло бы туннель устройства на себя). " +
					"Сначала kgate policy set device " + name + " VPN (или сними NO-VPN), потом повтори add"
				logger(line)
				http.Error(w, line, http.StatusBadRequest)
				return
			}
		} else {
			logger("RU-EXIT: devices-add " + name + ": живая таблица не читается (" + terr.Error() + ") — guard входа пропущен, список записан")
		}
		names = append(cur, name)
		note = "устройство " + name + " в списке ru-exit"
		if terr != nil {
			note += "; живая политика не прочитана — guard входа пропущен, сверка: kgate policy drift"
		}
		if !d.cfg.Subscription.RUExit.Enabled {
			note += "; режим ru off — ru-exit-правил нет, включите kgate ru on"
		}
	case "devices-remove":
		if !found {
			d.respondRUDevices(w, "устройства "+name+" в списке нет — список не изменился")
			return
		}
		for _, n := range cur {
			if n != name {
				names = append(names, n)
			}
		}
		note = "устройство " + name + " убрано из списка — RU напрямую (правила сняты на ближайшей пересборке)"
	default:
		http.Error(w, "op "+op+" не поддержан (devices-add|devices-remove)", http.StatusBadRequest)
		return
	}
	if err := ruexit.SetExitDevices(d.cfg.SourcePath, names); err != nil {
		http.Error(w, "список не записан: "+err.Error(), http.StatusBadRequest)
		return
	}
	d.cfg.Subscription.RUExit.ExitDevices = names
	logger("RU-EXIT: список exit_devices (" + strings.TrimPrefix(op, "devices-") + " " + name + "): " + strconv.Itoa(len(names)) + " устройств")
	// немедленный доезд: гранулы (рендер) + kernel exit-правила (маршрут).
	// Порядок не важен — обе стороны от одного резолва (resolveExitDeviceHosts).
	if len(d.cfg.Tun.Segments) > 0 {
		d.ruRerender(logger)
	}
	d.routeEng.Nudge()
	d.respondRUDevices(w, note)
}

// respondRUDevices — ответ operations списка: публичное состояние ru (режим,
// узел, сам список) + честная пометка операции. URI/пароли не возвращаются
// (ruPublic их не кладёт, formatRU дополнительно стирает).
func (d *Daemon) respondRUDevices(w http.ResponseWriter, note string) {
	res, err := d.ruStatus()
	if err != nil {
		// тот же контракт, что GET-ветка (аудит 1.19.6 P2): err Apply — 500,
		// не zero-value статус с пометкой операции
		http.Error(w, "статус ru не собран: "+sanitizeRUErr(err), http.StatusInternalServerError)
		return
	}
	resp := d.ruPublic(res)
	d.attachExitDrift(resp)
	if note != "" {
		resp["note"] = note
	}
	json.NewEncoder(w).Encode(resp)
}

// attachExitDrift — детект дрейфа ru-exit-списка (v1.19.8 H8, И3):
// exit_devices ∩ живая политика NO-VPN — записи, которые живой гард
// resolve глушит; оператор обязан видеть это в status/`ru devices list`,
// а не в логе демона. Нечитаемая живая таблица — честное поле ошибки
// (fail-soft: статус от отдаём, дрейф помечен неизвестным). Пустой список
// — ноль ndmc-вызовов (типичный ландшафт, та же дисциплина что у seама
// hosts: exitDeviceHosts).
func (d *Daemon) attachExitDrift(pub map[string]any) {
	if d.cfg == nil || len(d.cfg.Subscription.RUExit.ExitDevices) == 0 {
		return
	}
	tbl, err := d.hotspotTable()
	if err != nil {
		pub["exit_devices_drift_error"] = err.Error()
		return
	}
	if lines := exitDevicesDrift(d.cfg, tbl); len(lines) > 0 {
		pub["exit_devices_drift"] = lines
	}
}

func resAccountRef(d *Daemon) string {
	if d.cfg != nil && d.cfg.Subscription.RUExit.AccountRef != "" {
		return d.cfg.Subscription.RUExit.AccountRef
	}
	return ruexit.AccountRef
}
