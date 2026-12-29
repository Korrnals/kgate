package model

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"kgate/internal/policy"
)

// Config is the single kgate configuration file (kgate.yaml).
// The same file lives on the router and on the operator workstation:
// the client/deployer read the host/api sections, the daemon on the
// router reads the api/daemon sections.
type Config struct {
	// SourcePath is the file the config was loaded from (set by Load;
	// "" for programmatically built configs). Not serialized — runtime
	// metadata only: the file surface for loud guard lines
	// ("источник: <файл>", hotfix4 daemon state-load poison-guard).
	SourcePath string `yaml:"-"`

	Host     string `yaml:"host"`      // router address (client/deployer)
	ServerIP string `yaml:"server_ip"` // hy2 exit server IP (used for the ndm route pin)
	SSHPort  int    `yaml:"ssh_port"`  // ssh used by the deployer
	SSHUser  string `yaml:"ssh_user"`
	SSHKey   string `yaml:"ssh_key"`

	Subscription struct {
		URL string `yaml:"url"` // провайдер подписки (см. kgate subscribe)
		// DropProtocols — протоколы, вырезаемые из подписки до применения.
		// mipsle-сборки ship sing-box без QUIC: нода hysteria2/tuic валит
		// движок на старте (field 2026-12-05: hysteria2-only фид на KN-1810).
		DropProtocols []string `yaml:"drop_protocols"`
		// AutoRefresh — самообновление подписки ДЕМОНОМ на роутере (v1.17.0):
		// плановый фетч (direct по main-таблице, правила туннеля
		// source-constrained — локальный OUTPUT демона в туннель не попадает)
		// + merge/passthrough тем же кодом, что CLI apply, + sing-box check,
		// атомарный своп и health-gate с авто-откатом. Секция отсутствует /
		// enabled=false = легаси: ни одной горутины, ни одного файла.
		// Рендерится деплоем на роутер вместе с секцией (ConfigAndCerts).
		AutoRefresh struct {
			Enabled  bool   `yaml:"enabled"`
			Interval string `yaml:"interval"` // парсится Dur, дефолт 30m
			Jitter   string `yaml:"jitter"`   // добавка 0..jitter, Dur, дефолт 5m
		} `yaml:"auto_refresh"`
		// BootstrapDNS — резервные DNS-резолверы ТОЛЬКО для hostname-пинов
		// подписки (subscribe-bootstrap 19.12, HYST-058): демон пинует IP
		// hostname-узлов из state.Resolved (записал CLI apply с ноутбука),
		// bootstrap_dns отвечает, когда пина нет И штатный DNS роутера мёртв
		// (провайдер душит внешний DNS + домен под фильтром). Каждый элемент —
		// голый IP-литерал (Validate); пусто/нет секции = легаси: state-пин
		// единственный путь, незапиненный hostname остаётся как есть под
		// health-gate/rollback. Клиент не использует (резолв — ноутбучный).
		BootstrapDNS []string `yaml:"bootstrap_dns"`
		// RUExit — выделенный RU-EXIT outbound (RU-FAILOVER v1.18.4,
		// коррекция MAIN 21.12): URI hysteria-узла с _ru-кредой (ADR-0026
		// §10: суффикс _ru → server-side direct-out = трафик выходит С
		// РУ-АДРЕСА сервера — чинит даже Яндекса). URI парсится тем же
		// кодом, что подписка (subscribe.Parse); outbound рендерится демоном
		// под тегом ru-exit на каждом рендере (идемпотентно, render-level).
		// Пусто = машинерия спит: interim-цель флипа — селектор подписки
		// (sub-proxy, NL-выход). Декларировать только после выдачи креды
		// hysteria-проектом (репоинт по health отсечёт красный ru-exit, но
		// декларация мёртвого URI — шум в логе на каждый эпизод).
		RUExit struct {
			URI string `yaml:"uri"`
			// Enabled — продуктовый режим v1.18.5: true = RU через ru-exit
			// (IP российского узла), false = direct через найденный интерфейс.
			// Пусто = выключено (совместимость с yaml v1.18.4, где было только uri).
			Enabled bool `yaml:"enabled,omitempty"`
			// Node — cloud.ru | beget | auto. Пусто = auto.
			Node string `yaml:"node,omitempty"`
			// AccountRef — ссылка на учётку, не секрет.
			AccountRef string `yaml:"account_ref,omitempty"`
			// Fronts — адреса фронтов без секретов. Секрет только в URI.
			Fronts []RUExitFront `yaml:"fronts,omitempty"`
			// ExitDevices — per-device RU-EXIT v1.18.8 (решение владельца,
			// инцидент 2e7193f4): opt-in список ИМЁН устройств (hostname из
			// ndm host-таблицы), чей RU-класс идёт через ru-exit. Пусто/нет
			// поля = ru-exit-правила НЕ рендерятся вовсе: ВСЕ устройства —
			// RU напрямую (провайдер), зарубежное VPN-политики — туннель как
			// прежде. Устройство из списка обязано резолвиться в VPN-политику
			// и IP (per-device матрица, resolveTunSegments) — нерезолвленное
			// имя = громкая строка, не молчаливый пропуск. off перекрывает
			// список: правил нет независимо от него.
			ExitDevices []string `yaml:"exit_devices,omitempty"`
		} `yaml:"ru_exit"`
	} `yaml:"subscription"`

	// Policies — декларативные hotspot-привязки (1.8.0): применяются стадией
	// deploy policies (после ndm, идемпотентно), снимаются destroy'ом.
	// Логические политики VPN|NO-VPN маппятся 1:1 на ndm-объекты, создаваемые
	// ndm-commands.sh (VPN несёт описание «Туннель - весь трафик идет через VPN»).
	Policies Policies `yaml:"policies"`

	// DNS — декларативные статические host-записи (1.10.0): применяются стадией
	// deploy DNSHosts (после policies, идемпотентно), снимаются destroy'ом.
	// AAAA (1.11.0): "deny" — фильтр AAAA-ответов для LAN (REDIRECT 53 на
	// локальный листенер демона); ""/"allow" — легаси DNAT на upstream;
	// "auto" (ADR-0002 п. 4) — спящая семантика, включается в kgate-009/011.
	DNS DNS `yaml:"dns"`

	// Tun — секция tun (ADR-0002 п. 5–6): спящая семантика — поля парсятся
	// и валидируются, tun data-path включается слайсом kgate-008/009.
	Tun TunConfig `yaml:"tun"`

	API struct {
		Port int    `yaml:"port"` // daemon mTLS API port on the router
		CA   string `yaml:"ca"`   // local client cert paths
		Cert string `yaml:"cert"`
		Key  string `yaml:"key"`
	} `yaml:"api"`

	Panel struct {
		// Панель включена ТОЛЬКО если задан password (пусто/нет секции = off,
		// одна строка в логе старта — fail-safe).
		Password  string `yaml:"password"`
		Port      int    `yaml:"port"`
		ReturnURL string `yaml:"return_url"` // href кнопки «← Приложения»
	} `yaml:"panel"`

	Daemon struct {
		SingBoxBin      string `yaml:"singbox_bin"`
		SingBoxConfig   string `yaml:"singbox_config"`
		SingBoxLog      string `yaml:"singbox_log"`
		XrayBin         string `yaml:"xray_bin"`
		XrayConfig      string `yaml:"xray_config"`
		XrayLog         string `yaml:"xray_log"`
		RelayListen     string `yaml:"relay_listen"`
		RelayUpstream   string `yaml:"relay_upstream"`
		DNSFilterListen string `yaml:"dns_filter_listen"` // dns.aaaa: deny (1.11.0): адрес фильтра AAAA, по умолчанию ":5399"
		RlimitNofile    uint64 `yaml:"rlimit_nofile"`
		Interval        string `yaml:"supervisor_interval"` // supervisor tick
		// *bool (v1.18.10 autoup-гэп): недекларированный ключ = fillDefaults
		// true; явный false = легитимный opt-out. Plain-bool zero-value молча
		// глушил стартовый подъём Proxy0 (поле 2026-11-11, 23.12 ×2).
		BootAutoup  *bool  `yaml:"boot_autoup"`
		AutoupDelay string `yaml:"autoup_delay"`
		APIListen   string `yaml:"api_listen"` // ":9443"
		WebRoot     string `yaml:"web_root"`   // server CA/certs on the router
		Log         string `yaml:"log"`
		LogMaxMB    int    `yaml:"log_max_mb,omitempty"` // порог ротации собственных логов (kgate.log + singbox.log), MB: 0 = дефолт 50, <0 = выключена; цепь .1/.2 — daemon.go rotateLogTick
		LogTZ       string `yaml:"log_tz"`               // таймзона логов демона (пусто = системная/UTC)
	} `yaml:"daemon"`

	// Limits — ресурсы стека (кнопка памяти v1.18.8): семантика и точки
	// приложения лимита — шапка internal/model/limits.go; 0 = off (обратимость).
	Limits Limits `yaml:"limits"`
}

// Оси routing-матрицы и сопутствующие enum-значения (ADR-0002 п. 1–2, 14).
// Значения совпадают с yaml-формами; строки — стиль всего конфига
// (policy.PolicyVPN и другие — тоже строки).
const (
	IPv6Inherit = "inherit" // сегмент: следовать наследованию (сегмент → глобальный mode)
	IPv6Tunnel  = "tunnel"  // v6 сегмента идёт в tun data-path (= глобальный mode tunnel)
	IPv6Block   = "block"   // fail-fast REJECT v6 (= глобальный mode block — дефолт)

	ProtocolsAll = "all" // дефолт: сегмент в tun целиком (TCP+UDP+ICMP)
	ProtocolsTCP = "tcp" // sing-box route заворачивает только TCP
	ProtocolsUDP = "udp" // sing-box route заворачивает только UDP

	SplitGeo = "geo" // дефолт: RU-класс целей маршрутизируется по оси ru
	SplitOff = "off" // весь трафик сегмента в tun; ось ru не применяется

	RUDirect = "direct" // дефолт: RU-цели — с домашнего IP провайдера
	RUTunnel = "tunnel" // RU-цели — через туннель (адрес выхода = RU-фронт)

	KillSwitchStrict = "strict" // дефолт: ратифицированный fail-closed (ADR-0002 п. 6a)
	KillSwitchBackup = "backup" // правило 8000 → ndm-таблица 16387 ISP (цена — утечка домашнего IP, п. 6b)
)

// RUExitFront — адрес российского фронта без секрета.
// CDNHY2 "down" исключает узел из auto (HYST-050), явный выбор владельца не запрещает.
type RUExitFront struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	Port    int    `yaml:"port,omitempty"`
	CDNHY2  string `yaml:"cdn_hy2,omitempty"`
	Note    string `yaml:"note,omitempty"`
}

// RUExitDeclared — блок ru_exit задекларирован в конфиге. Deploy merge
// (v1.18.5, контракт roundtrip-рендера — класс «deploy теряет поля»,
// вишлист №3): отсутствующий на ноутбуке блок не гасит роутерное
// включение; задекларированный побеждает осознанно.
func (c *Config) RUExitDeclared() bool {
	rx := &c.Subscription.RUExit
	return rx.URI != "" || rx.Enabled || rx.Node != "" || rx.AccountRef != "" || len(rx.Fronts) > 0
}

// MergeRUExitFrom — deploy merge ru_exit: блок живёт на роутере. Локальный
// конфиг БЕЗ блока принимает роутерный целиком (enabled+uri+node+fronts) —
// включение переживает deploy; локальный блок побеждает осознанно ДЛЯ РЕЖИМА
// (enabled/node/fronts/exit_devices), но НЕ затирает роутерную учётку:
// uri/account_ref пишет только демон (ru on --from → SourcePath роутера),
// ноутбучный yaml учёта по дизайну не несёт. Полевые классы (23.12, 27fe5bdd):
//   - локальный блок с enabled+exit_devices БЕЗ uri считался полной
//     декларацией и перетирал роутерный uri пустым → augmentRUExitOutbound
//     no-op → RU-выход умирал после каждого deploy («то работает то нет»);
//   - локальный exit_devices без прочих полей не считается декларацией
//     (RUExitDeclared) — wholesale-принятие роутерного блока теряло opt-in
//     список владельца; список спасается, когда роутерный блок его не несёт.
//
// Локальный uri — осознанная замена учёта, побеждает целиком (вместе с
// локальным account_ref).
func (c *Config) MergeRUExitFrom(router *Config) {
	if router == nil || !router.RUExitDeclared() {
		return
	}
	if c.RUExitDeclared() {
		if c.Subscription.RUExit.URI == "" {
			c.Subscription.RUExit.URI = router.Subscription.RUExit.URI
			if c.Subscription.RUExit.AccountRef == "" {
				c.Subscription.RUExit.AccountRef = router.Subscription.RUExit.AccountRef
			}
		}
		return
	}
	devices := c.Subscription.RUExit.ExitDevices
	c.Subscription.RUExit = router.Subscription.RUExit
	if len(c.Subscription.RUExit.ExitDevices) == 0 {
		c.Subscription.RUExit.ExitDevices = devices
	}
}

// Parse декодирует конфиг из байт (deploy: чтение текущего роутерного yaml
// для merge ru_exit без промежуточного файла). Ноутбучные подстановки
// applyEnv/expandHomes не применяются — роутерный yaml их не несёт.
func Parse(b []byte) (*Config, error) {
	c := &Config{}
	if err := yamlUnmarshal(b, c); err != nil {
		return nil, err
	}
	return c, nil
}

// DevicePolicy — MAC-привязка устройства к логической политике
// (VPN|NO-VPN|none) с оверрайдами осей routing-матрицы (ADR-0002 п. 14):
// устройство переопределяет СООТВЕТСТВУЮЩУЮ ось сегмента, пустое поле =
// inherit. Оси ipv6 на устройстве НЕТ — минимальная единица v6-семантики
// сегмент (anti-scope ADR-0002 п. 11; ключ ipv6 в объекте устройства —
// ошибка разбора с отдельным сообщением).
type DevicePolicy struct {
	MAC       string `yaml:"mac"`
	Policy    string `yaml:"policy"`              // VPN | NO-VPN | none
	Protocols string `yaml:"protocols,omitempty"` // "" = inherit; all|tcp|udp
	Split     string `yaml:"split,omitempty"`     // "" = inherit; geo|off
	RU        string `yaml:"ru,omitempty"`        // "" = inherit; direct|tunnel
}

// SegmentPolicy — значение union-типа сегмента (ADR-0002 п. 1, 14).
// Строковая форма («Home: VPN») = {Policy: строка, остальные оси пусты
// (дефолты)}. Объектная форма задаёт оси явно; routing-оси (ipv6, protocols,
// split, ru) с политиками-исключениями NO-VPN/none запрещены — проверяется
// при разборе (decodeSegmentPolicy): только там видны именно ЯВНО заданные
// поля, fillDefaults оси protocols/split/ru не нормализует.
//
// Механика заворачивания (ADR-0002 п. 14, для реализаций ниже): ядро заводит
// подсеть сегмента в tun ЦЕЛИКОМ (ip-rule протокол не матчит), протокольная
// и гео-дифференциация — правилами sing-box route (source_ip_cidr: relay-путь
// идёт ВЫДЕЛЕННОЙ гранулой 127.0.0.0/8 в голове матрицы с политикой первого
// сегмента ПОРЯДКА ДЕКЛАРАЦИИ tun.segments — loopback не размазан по
// сегментным правилам, фикс-волна DevWave-20.12; сегментная гранула — только
// подсеть сегмента; у /32-оверрайда устройства — только точный IP,
// relay-трафик устройству не атрибуцируется, + network + geoip/geosite →
// выбор outbound); ICMP следует за осью all — sing-box не маршрутизирует
// ICMP per-outbound, при protocols tcp/udp ICMP остаётся напрямую.
type SegmentPolicy struct {
	Policy    string `yaml:"policy"`              // VPN | NO-VPN | none
	IPv6      string `yaml:"ipv6,omitempty"`      // "" / inherit | tunnel | block
	Protocols string `yaml:"protocols,omitempty"` // "" = all
	Split     string `yaml:"split,omitempty"`     // "" = geo
	RU        string `yaml:"ru,omitempty"`        // "" = direct (применяется при split: geo)
}

// IPv6Policy — глобальная ось v6 (ADR-0002 п. 1): block (дефолт = сегодняшнее
// поведение байт-в-байт) | tunnel.
type IPv6Policy struct {
	Mode string `yaml:"mode,omitempty"` // block|tunnel, "" = block (fillDefaults)
}

// Границы MTU tun-интерфейса (TunConfig.MTU).
const (
	// TunDefaultMTU — MTU по умолчанию (= сегодняшнее поведение байт-в-байт).
	// daemon/configgen.tunMTU обязан совпадать (регресс-пин в configgen-тесте).
	TunDefaultMTU = 1500
	// tunMinMTU — минимальный IP-MTU: любой хост обязан принимать IP-пакет
	// до 68 байт целиком (RFC 791 §3.2).
	tunMinMTU = 68
	// tunMaxMTU — максимум поля IP total length (16 бит).
	tunMaxMTU = 65535
)

// TunConfig — секция tun (ADR-0002 п. 5–6): спящая семантика — поля парсятся
// и валидируются, поведение включается слайсом tun data-path (kgate-008/009).
type TunConfig struct {
	// Segments — сегменты, включаемые в tun data-path (ip-rule per-сегмент,
	// таблицы 5401–5404 — собственность kgate).
	Segments []string `yaml:"segments,omitempty"`
	// KillSwitch — поведение при смерти туннеля: strict (fail-closed) | backup
	// (правило 8000 → ISP-таблица ndm; утечка домашнего IP документируется).
	KillSwitch string `yaml:"kill_switch,omitempty"`
	// MTU — MTU tun-интерфейса utkg, байт. 0/не задано = TunDefaultMTU 1500
	// (fillDefaults — поведение байт-в-байт). Поле 16.12 (Ultra arm64,
	// подготовка 1G-тарифа): MTU 9000 — меньше пакетов → меньше per-packet
	// overhead на ARM; едит через configgen (ручная правка живого config.json
	// откатывается демоном-регенератором за секунды). Диапазон — Validate.
	MTU int `yaml:"mtu,omitempty"`
	// EntryFailover — приоритетный список hy2-входов для авто-фейловера демона
	// (поле 15.12/16.12: вход cdn.srwx.app=203.0.113.20 флапал по UDP два дня
	// подряд, ручное переключение на 198.51.100.10 работало; IP — плейсхолдеры
	// RFC5737). Порядок =
	// приоритет; демон пробует ТЕКУЩИЙ вход (clash API hy2-out delay) и при
	// 3 неудачах подряд переписывает server в живом конфиге на следующий по
	// кругу. Пусто/нет поля = фича выключена (байт-в-байт совместимость —
	// fillDefaults сюда не пишет). Авто-возврата на первый вход НЕТ
	// (осознано): вход с хвостом отказов не подхватывается молча.
	EntryFailover []string `yaml:"entry_failover,omitempty"`
	// PrivateThrows — приватные пулы, которые ЗАПРЕЩЕНО ре-инжектить в
	// direct по catch-all скелета ip_is_private→direct (нога route-loop
	// v1.19.x, петля 866b7a56/81a8ce16: на поле с поднятым ndm-мостом
	// Proxy0 direct резолвится через main default = dev t2s0 → relay :1090
	// → sing-box = цикл ~20с; mesh-пулы провайдера типа 192.168.4.0/24 /
	// 10.1.10.0/24 — среда владельца, продукт их не угадывает). Рендер
	// вставляет явный throw (action:reject) СТРОГО перед catch-all +
	// собственные utkg-ноги движка; коллизия с подсетью сегмента из
	// tun.segments = fail-closed отказ генерации (матрица владеет
	// подсетью). Формы — CIDR private-пространства (RFC1918/ULA), без
	// дублей; пусто = пуловая нога guard'а спит (легаси golden
	// байт-в-байт; uplink-pin — отдельная auto-нога рендера).
	PrivateThrows []string `yaml:"private_throws,omitempty"`
}

// Policies — секция policies в kgate.yaml. Ключ сегмента — ndm-имя интерфейса
// РОВНО КАК ЕГО ОТДАЁТ running-config (`policy Home VPN`), НЕ description:
// резолвер описаний kgate не используется (bug 3de63d9e — show отдаёт
// description, ndm-имя резолвится в пустоту; применяется напрямую).
//
// Union-тип осей (ADR-0002 п. 1, 14) разбирает кастомный UnmarshalYAML:
// SegmentBindings несёт полную routing-матрицу, Segments — легаси-вьюха
// «имя → имя политики», через которую deploy-стадия (internal/deploy)
// работает без изменений. Вьюхи всегда согласованы: заполняются одним
// разбором, Segments[k] == SegmentBindings[k].Policy.
type Policies struct {
	Segments        map[string]string        `yaml:"segments"` // ndm-имя интерфейса → VPN|NO-VPN|none
	SegmentBindings map[string]SegmentPolicy `yaml:"-"`        // полная routing-матрица (union)
	Devices         []DevicePolicy           `yaml:"devices"`
	IPv6            IPv6Policy               `yaml:"ipv6"` // глобальная ось v6
}

// UnmarshalYAML разбирает секцию policies: union-формы сегментов и устройств
// (строка | объект), строгие подполя объектов (неизвестное поле = ошибка
// разбора) и структурные конфликты, видимые только по явно заданным полям
// (routing-ось × NO-VPN/none, ru × split: off, ipv6 на устройстве).
// Перечисления ЗНАЧЕНИЙ проверяет Validate() — как у остального конфига
// (dns.aaaa и др.); подполя самой секции policies остаются мягкими
// (дисциплина yaml всего файла не меняется).
func (p *Policies) UnmarshalYAML(value *yaml.Node) error {
	if value.Tag == "!!null" { // `policies:` без содержимого — пустая декларация
		return nil
	}
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("policies: ожидалась секция-отображение, получен %s", value.Tag)
	}
	for i := 0; i+1 < len(value.Content); i += 2 {
		key, val := value.Content[i], value.Content[i+1]
		switch key.Value {
		case "segments":
			bindings, err := decodeSegments(val)
			if err != nil {
				return err
			}
			p.SegmentBindings = bindings
			p.Segments = make(map[string]string, len(bindings))
			for name, sp := range bindings {
				p.Segments[name] = sp.Policy
			}
		case "devices":
			devices, err := decodeDevices(val)
			if err != nil {
				return err
			}
			p.Devices = devices
		case "ipv6":
			if err := val.Decode(&p.IPv6); err != nil {
				return fmt.Errorf("policies.ipv6: %v", err)
			}
		default:
			// мягкое поле секции — см. комментарий метода
		}
	}
	return nil
}

// decodeSegments разбирает map сегментов: ключ — ndm-имя интерфейса,
// значение — union (строка-политика | объект-матрица).
func decodeSegments(node *yaml.Node) (map[string]SegmentPolicy, error) {
	if node.Tag == "!!null" {
		return nil, nil
	}
	if node.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("policies.segments: ожидалось отображение имя→политика/объект, получен %s", node.Tag)
	}
	bindings := make(map[string]SegmentPolicy, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		name, val := node.Content[i], node.Content[i+1]
		sp, err := decodeSegmentPolicy(name.Value, val)
		if err != nil {
			return nil, err
		}
		bindings[name.Value] = sp
	}
	return bindings, nil
}

// decodeSegmentPolicy — union-значение сегмента. Ошибки называют элемент
// конфига: имя сегмента доступно только здесь (в yaml.v3-анмаршаллере
// значения контекста ключа нет).
func decodeSegmentPolicy(name string, node *yaml.Node) (SegmentPolicy, error) {
	sp := SegmentPolicy{}
	switch {
	case node.Tag == "!!null": // `Home:` — пустая политика, отвергнет Validate
	case node.Kind == yaml.ScalarNode: // строковая форма = {policy: строка}
		if err := node.Decode(&sp.Policy); err != nil {
			return sp, fmt.Errorf("policies.segments[%q]: %v", name, err)
		}
	case node.Kind == yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, val := node.Content[i], node.Content[i+1]
			var dst *string
			switch key.Value {
			case "policy":
				dst = &sp.Policy
			case "ipv6":
				dst = &sp.IPv6
			case "protocols":
				dst = &sp.Protocols
			case "split":
				dst = &sp.Split
			case "ru":
				dst = &sp.RU
			default:
				return sp, fmt.Errorf("policies.segments[%q]: неизвестное поле %q — разрешены policy|ipv6|protocols|split|ru", name, key.Value)
			}
			if err := val.Decode(dst); err != nil {
				return sp, fmt.Errorf("policies.segments[%q]: поле %q: %v", name, key.Value, err)
			}
		}
	default:
		return sp, fmt.Errorf("policies.segments[%q]: ожидалась строка или объект, получен %s", name, node.Tag)
	}
	// Структурные конфликты — только здесь (ADR-0002 п. 14: «исключение не
	// смешивается с матрицей»): после fillDefaults оси получают дефолты и
	// явность исчезает.
	if sp.Policy == policy.PolicyNoVPN || sp.Policy == policy.PolicyNone {
		for _, axis := range []struct {
			name string
			v    string
		}{{"ipv6", sp.IPv6}, {"protocols", sp.Protocols}, {"split", sp.Split}, {"ru", sp.RU}} {
			if axis.v != "" {
				return sp, fmt.Errorf("policies.segments[%q]: политика %q исключает сегмент из туннеля целиком — ось %q задавать нельзя", name, sp.Policy, axis.name)
			}
		}
	}
	if sp.RU != "" && sp.Split == SplitOff {
		return sp, fmt.Errorf("policies.segments[%q]: ru: %q при split: off не имеет смысла — при split: off весь трафик сегмента идёт в туннель", name, sp.RU)
	}
	return sp, nil
}

// decodeDevices разбирает список устройств: элементы — union (строка-политика
// без mac | объект {mac, policy, ...оверрайды осей}).
func decodeDevices(node *yaml.Node) ([]DevicePolicy, error) {
	if node.Tag == "!!null" {
		return nil, nil
	}
	if node.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("policies.devices: ожидался список, получен %s", node.Tag)
	}
	devices := make([]DevicePolicy, 0, len(node.Content))
	for i, item := range node.Content {
		d, err := decodeDevice(i, item)
		if err != nil {
			return nil, err
		}
		devices = append(devices, d)
	}
	return devices, nil
}

// decodeDevice — union-элемент списка устройств (индекс — для сообщений об
// ошибках; в списке нет ключа с именем элемента).
func decodeDevice(i int, node *yaml.Node) (DevicePolicy, error) {
	d := DevicePolicy{}
	switch {
	case node.Tag == "!!null":
		return d, fmt.Errorf("policies.devices[%d]: пустой элемент списка", i)
	case node.Kind == yaml.ScalarNode: // строковая форма: только политика, mac нет
		if err := node.Decode(&d.Policy); err != nil {
			return d, fmt.Errorf("policies.devices[%d]: %v", i, err)
		}
	case node.Kind == yaml.MappingNode:
		for j := 0; j+1 < len(node.Content); j += 2 {
			key, val := node.Content[j], node.Content[j+1]
			var dst *string
			switch key.Value {
			case "mac":
				dst = &d.MAC
			case "policy":
				dst = &d.Policy
			case "protocols":
				dst = &d.Protocols
			case "split":
				dst = &d.Split
			case "ru":
				dst = &d.RU
			case "ipv6":
				return d, fmt.Errorf("policies.devices[%d]: поле ipv6 на устройстве запрещено — минимальная единица v6-семантики сегмент (ADR-0002 п. 11)", i)
			default:
				return d, fmt.Errorf("policies.devices[%d]: неизвестное поле %q — разрешены mac|policy|protocols|split|ru", i, key.Value)
			}
			if err := val.Decode(dst); err != nil {
				return d, fmt.Errorf("policies.devices[%d]: поле %q: %v", i, key.Value, err)
			}
		}
	default:
		return d, fmt.Errorf("policies.devices[%d]: ожидалась строка или объект, получен %s", i, node.Tag)
	}
	if d.Policy == policy.PolicyNoVPN || d.Policy == policy.PolicyNone {
		for _, axis := range []struct {
			name string
			v    string
		}{{"protocols", d.Protocols}, {"split", d.Split}, {"ru", d.RU}} {
			if axis.v != "" {
				return d, fmt.Errorf("policies.devices[%d]: политика %q исключает устройство из туннеля целиком — ось %q задавать нельзя", i, d.Policy, axis.name)
			}
		}
	}
	if d.RU != "" && d.Split == SplitOff {
		return d, fmt.Errorf("policies.devices[%d]: ru: %q при split: off не имеет смысла — при split: off весь трафик устройства идёт в туннель", i, d.RU)
	}
	return d, nil
}

// ndmUnsafeName — true для пустых имён и токенов с символами, недопустимыми
// в ndm-вербах (черный список). Осталась для dns-токенов (server/sni/spki/on —
// там fqdn/URL/пины со своими формами выше по валидации). Имена СЕГМЕНТОВ с
// ревью P3-R1 проверяются строже — policy.ValidPolicyName (единый токен-барьер
// с baseline и ndm-вербами; мягкий blacklist допускал бы имена вроде
// «Home.wifi», которые пост-чтение записало бы в baseline и создало вечный
// «baseline неизвестен»). Тело — делегация: канон чарсета живёт в листовом
// package policy (ValidVerbToken, каскад волна-4 — model импортирует policy,
// независимая копия здесь была бы третьим барьером семейства).
func ndmUnsafeName(s string) bool {
	return !policy.ValidVerbToken(s)
}

// NdmVerbTokenOK — канонический ndm/sh-барьер токена ЧУЖИХ sh-вербов
// (unbind-скрипты destroy-стадии, rollback-сегменты демона): пустое или
// любой sh-живой символ — отказ. Делегация канона policy.ValidVerbToken
// (каскад волна-4: единый источник на нижнем слое зависимостей); до волны-3
// пакеты держали свои байт-близнецы (deploy.ndmVerbTokenOK,
// daemon.ndmSegTokenOK) с дисциплиной «чинить ОБА» — twin-тест пинит
// вердикты.
func NdmVerbTokenOK(s string) bool { return policy.ValidVerbToken(s) }

// checkAxes проверяет перечисления осей routing-матрицы (ADR-0002 п. 1, 14).
// Пустая ось = дефолт (protocols=all, split=geo, ru=direct) или inherit
// (ipv6) — валидна; ipv6Axis передаётся "" для устройств (оси нет).
func checkAxes(what, ipv6Axis, protocols, split, ru string) error {
	switch ipv6Axis {
	case "", IPv6Inherit, IPv6Tunnel, IPv6Block:
	default:
		return fmt.Errorf("%s: ipv6 %q — разрешены inherit|tunnel|block", what, ipv6Axis)
	}
	switch protocols {
	case "", ProtocolsAll, ProtocolsTCP, ProtocolsUDP:
	default:
		return fmt.Errorf("%s: protocols %q — разрешены all|tcp|udp", what, protocols)
	}
	switch split {
	case "", SplitGeo, SplitOff:
	default:
		return fmt.Errorf("%s: split %q — разрешены geo|off", what, split)
	}
	switch ru {
	case "", RUDirect, RUTunnel:
	default:
		return fmt.Errorf("%s: ru %q — разрешены direct|tunnel", what, ru)
	}
	return nil
}

// Validate проверяет декларацию: enum политик VPN|NO-VPN|none (перечень не
// расширяется, ADR-0002 п. 1/14), форму MAC, ndm-токен сегмента, перечисления
// осей routing-матрицы и глобальный mode. Каждое сообщение называет
// оскорбивший элемент конфига. Структурные конфликты (routing-ось
// с NO-VPN/none, ru с split: off, ipv6 на устройстве) проверяются при
// РАЗБОРЕ (см. UnmarshalYAML) — только там видны именно явно заданные поля.
//
// Имя сегмента проверяется ТОЖЕ барьером policy.ValidPolicyName, что и
// baseline (bindings.ParseBaseline) и ndm-вербы (policy.BindSegmentCmd) —
// ревью P3-R1. Прежний мягкий blacklist (ndmUnsafeName) допускал имена вне
// токен-чарсета («Home.wifi», кириллица): стадия применила бы их, свип
// пост-чтения записал бы в baseline, а ParseBaseline такое имя отверг бы —
// вечный «baseline неизвестен» на каждом деплое. Строгий барьер на декларации
// валит конфиг громко и сразу (fail-loud), а не откладывает взрыв на рантайм.
func (p *Policies) Validate() error {
	validPol := func(v string) bool { return v == policy.PolicyVPN || v == policy.PolicyNoVPN || v == policy.PolicyNone }
	for seg, pol := range p.Segments {
		if !validPol(pol) {
			return fmt.Errorf("policies.segments[%q]: политика %q — разрешены VPN|NO-VPN|none", seg, pol)
		}
		if !policy.ValidPolicyName(seg) {
			return fmt.Errorf("policies.segments[%q]: имя сегмента — не ndm-токен (буквы/цифры/_/-, 1..64)", seg)
		}
	}
	for name, sp := range p.SegmentBindings {
		if !validPol(sp.Policy) {
			return fmt.Errorf("policies.segments[%q]: политика %q — разрешены VPN|NO-VPN|none", name, sp.Policy)
		}
		if !policy.ValidPolicyName(name) {
			return fmt.Errorf("policies.segments[%q]: имя сегмента — не ndm-токен (буквы/цифры/_/-, 1..64)", name)
		}
		if err := checkAxes(fmt.Sprintf("policies.segments[%q]", name), sp.IPv6, sp.Protocols, sp.Split, sp.RU); err != nil {
			return err
		}
	}
	switch p.IPv6.Mode {
	case "", IPv6Block, IPv6Tunnel:
	default:
		return fmt.Errorf("policies.ipv6.mode: %q — разрешены block|tunnel", p.IPv6.Mode)
	}
	seenMAC := map[string]bool{} // каскад P3: дубликат MAC = ошибка (обе записи несут одну привязку и один /32-оверрайд — недекларированная форма)
	for i, d := range p.Devices {
		if !validPol(d.Policy) {
			return fmt.Errorf("policies.devices[%d] (mac %q): политика %q — разрешены VPN|NO-VPN|none", i, d.MAC, d.Policy)
		}
		if d.MAC == "" {
			// строковая форма union задаёт только политику — mac негде взять
			return fmt.Errorf("policies.devices[%d]: нет mac — строковая форма задаёт только политику, устройство требует объект {mac, policy}", i)
		}
		if !policy.ValidMAC(d.MAC) {
			return fmt.Errorf("policies.devices[%d]: mac %q не похож на MAC (aa:bb:cc:dd:ee:ff)", i, d.MAC)
		}
		mac := strings.ToLower(strings.TrimSpace(d.MAC))
		if seenMAC[mac] {
			return fmt.Errorf("policies.devices[%d]: mac %q указан дважды — устройству нужна одна запись", i, d.MAC)
		}
		seenMAC[mac] = true
		if err := checkAxes(fmt.Sprintf("policies.devices[%d] (mac %q)", i, d.MAC), "", d.Protocols, d.Split, d.RU); err != nil {
			return err
		}
	}
	return nil
}

// entryFailoverTokenRE — charset-барьер токена входа failover'а: IPv4-литерал
// или hostname — метки [A-Za-z0-9] без краевых дефисов, разделённые одиночными
// точками; одиночная метка (голый hostname) допустима. Пустой/краевые дефисы/
// двойные точки отсечены формой; КАЖДЫЙ шелл-метасимвол (кавычки, $, ;, |,
// backslash, двоеточие host:port-форм) отсечён самим charset'ом — токен
// встраивается в точечную правку живого JSON-конфига sing-box
// (daemon/entry_failover.go), никакого шелла и экранирования в пути.
var entryFailoverTokenRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// ValidEntryToken — единый барьер токена входа failover'а: и валидация
// декларации (TunConfig.Validate), и повторная defense-in-depth проверка
// демона перед правкой живого конфига (список мог приойти мимо Load→Validate).
// 253 — RFC-потолок имени хоста.
func ValidEntryToken(s string) bool {
	return s != "" && len(s) <= 253 && entryFailoverTokenRE.MatchString(s)
}

// Validate проверяет секцию tun: enum kill_switch, диапазон mtu (68..65535;
// 0 = «не задано» — дефолт расставит fillDefaults, поэтому допустим и здесь:
// метод зовут и на рукопостроенных структурах) и имена сегментов — тем же
// ndm-токен-барьером, что и policies.segments (единый барьер, ревью P3-R1) —
// без дубликатов; entry_failover — charset-барьером ValidEntryToken (поле
// 15.12/16.12), тоже без дубликатов (два одинаковых входа = недекларированная
// неоднозначность кругового порядка).
func (t *TunConfig) Validate() error {
	switch t.KillSwitch {
	case "", KillSwitchStrict, KillSwitchBackup:
	default:
		return fmt.Errorf("tun.kill_switch: %q — разрешены strict|backup", t.KillSwitch)
	}
	if t.MTU != 0 && (t.MTU < tunMinMTU || t.MTU > tunMaxMTU) {
		return fmt.Errorf("tun.mtu: %d — вне %d..%d (68 — минимальный IP-MTU по RFC 791; 0/не задано = дефолт %d)", t.MTU, tunMinMTU, tunMaxMTU, TunDefaultMTU)
	}
	seen := map[string]bool{}
	for i, seg := range t.Segments {
		if !policy.ValidPolicyName(seg) {
			return fmt.Errorf("tun.segments[%d]: имя сегмента — не ndm-токен (буквы/цифры/_/-, 1..64)", i)
		}
		if seen[seg] {
			return fmt.Errorf("tun.segments[%d]: сегмент %q указан дважды", i, seg)
		}
		seen[seg] = true
	}
	seenEntry := map[string]bool{}
	for i, e := range t.EntryFailover {
		if !ValidEntryToken(e) {
			return fmt.Errorf("tun.entry_failover[%d]: %q — не IP/hostname-токен (буквы/цифры/./-, без шелл-символов и host:port)", i, e)
		}
		if seenEntry[e] {
			return fmt.Errorf("tun.entry_failover[%d]: вход %q указан дважды — порядок списка и есть приоритет", i, e)
		}
		seenEntry[e] = true
	}
	// private_throws (route-loop leg): CIDR private-пространства без дублей.
	// Пустой список = нога спит. Коллизия с сегментами — РАНТАЙМ-нога
	// рендера (подсети сегментов резолвятся на роутере): fail-closed в
	// configgen, здесь — только форма и пространство.
	seenThrow := map[string]bool{}
	for i, p := range t.PrivateThrows {
		_, netp, err := net.ParseCIDR(strings.TrimSpace(p))
		if err != nil {
			return fmt.Errorf("tun.private_throws[%d]: %q — не CIDR (адрес/маска, как 192.168.4.0/24)", i, p)
		}
		if !netp.IP.IsPrivate() {
			return fmt.Errorf("tun.private_throws[%d]: %q — вне private-пространства (RFC1918/ULA): throw публичного пула — другой механизм (dns/geosite), сюда не входит", i, p)
		}
		key := netp.String() // канон: хост-форма (10.54.1.1/30) и сетевая — один дубль-ключ
		if seenThrow[key] {
			return fmt.Errorf("tun.private_throws[%d]: пул %q указан дважды (в т.ч. другой формой той же сети)", i, key)
		}
		seenThrow[key] = true
	}
	return nil
}

// Validate — полный гейт валидации конфига (policies + dns + tun). Deploy-стадии
// вызывают частные Validate как и раньше; метод — для команд и тестов.
func (c *Config) Validate() error {
	if err := c.Policies.Validate(); err != nil {
		return err
	}
	if err := c.DNS.Validate(); err != nil {
		return err
	}
	// DNS-TUN мост: валидированный адрес роутера обязателен РАНЬШЕ запуска
	// (демон стартует через Config.Validate — serve-вход, носитель —
	// internal/cli после волны F Phase 2; до F2 — main.go) — иначе ndm-верб моста
	// и bind dns-in не имеют адреса (fail-loud вместо тихой деградации LAN DNS)
	if c.DNS.DetourMode() {
		if _, err := c.DNSBridgeHost(); err != nil {
			return err
		}
	}
	if err := c.Tun.Validate(); err != nil {
		return err
	}
	// автообновление подписки (v1.17.0): включено без URL = осознанная ошибка
	// декларации, а не тихий no-op (каскад P2 Code-F5: валидация на СТАРТЕ,
	// громкий отказ вместо поведения-по-умолчанию непонятно чего)
	if c.Subscription.AutoRefresh.Enabled && strings.TrimSpace(c.Subscription.URL) == "" {
		return fmt.Errorf("subscription.auto_refresh.enabled=true требует subscription.url — фетчить неоткуда")
	}
	// bootstrap_dns (subscribe-bootstrap): каждый элемент — голый IP-литерал.
	// Hostname в списке резолверов не нужен по определению (резолвить хост
	// резолвера — рекурсия в мёртвый DNS), форма с портом — тоже: это
	// bootstrap-пины, а не общий резолвер роутера (семантика Dial — resolve.go).
	for i, r := range c.Subscription.BootstrapDNS {
		if net.ParseIP(strings.TrimSpace(r)) == nil {
			return fmt.Errorf("subscription.bootstrap_dns[%d]: %q — не IP-адрес (ожидался голый IP, напр. 9.9.9.9)", i, r)
		}
	}
	// limits.memory_mb (кнопка памяти v1.18.8): границы 128–512 MiB на классе
	// 1ГБ-коробок; 0 = off. Валидация на старте — громкий отказ вместо тихого
	// no-op (internal/model/limits.go).
	if err := c.Limits.Validate(); err != nil {
		return err
	}
	// ru_exit.exit_devices (per-device RU-EXIT v1.18.8): структурные барьеры
	// opt-in списка (единая нормализация с писателем ruexit.SetExitDevices).
	// Резолв имени в VPN-политику и IP — РАНТАЙМ-нога (host-таблица ndm живёт
	// только на роутере): нерезолвленное имя = громкая строка тика с именем,
	// не молчаливый пропуск (resolveTunSegments).
	names, err := ValidExitDeviceNames(c.Subscription.RUExit.ExitDevices)
	if err != nil {
		return err
	}
	// поверхность рендера: ru-exit-правила существуют только в tun-режиме —
	// список без tun.segments был бы мёртвой декларацией с МОЛЧАЛИВЫМ
	// неприменением (тип не доезжает до resolveTunSegments), а тот класс
	// запрещён (громкая ошибка загрузки вместо тишины)
	if len(names) > 0 && len(c.Tun.Segments) == 0 {
		return fmt.Errorf("subscription.ru_exit.exit_devices: список задан, но tun.segments пуст — ru-exit-правила рендерятся только в tun-режиме, поверхности нет")
	}
	return nil
}

// ValidExitDeviceNames — структурная нормализация opt-in списка
// exit_devices (trim, hostname-токен — единый барьер ValidEntryToken с
// tun.entry_failover: charset без шелл-метасимволов; в шелл имя не
// встраивается, но мусор/пробелы ловим на границе, а не на тике — без
// пустых записей и дублей). Вызывают Config.Validate и писатель
// ruexit.SetExitDevices: писатель не кладёт в yaml то, что завалит
// загрузку/валидацию демона (класс урока ef28ffc7 — файл писателя обязан
// перевариваться целиком).
func ValidExitDeviceNames(devices []string) ([]string, error) {
	out := make([]string, 0, len(devices))
	seen := map[string]bool{}
	for i, d := range devices {
		name := strings.TrimSpace(d)
		if !ValidEntryToken(name) {
			return nil, fmt.Errorf("subscription.ru_exit.exit_devices[%d]: %q — не имя устройства (hostname-токен: буквы/цифры/./-, 1..253, без пустых записей)", i, d)
		}
		if seen[name] {
			return nil, fmt.Errorf("subscription.ru_exit.exit_devices[%d]: устройство %q указано дважды — списку нужна одна запись", i, name)
		}
		seen[name] = true
		out = append(out, name)
	}
	return out, nil
}

// Дефолты автообновления подписки (ратифицированы TL, дизайн-спека 19.12):
// интервал 30m — окно ротации кредов (HYST-058) до 30 минут на плановом пути,
// fast-path по деградации туннеля закрывает его до минут; jitter 5m — размазывание
// попыток (провайдерские панели чувствительны к штампованным ритмам).
const (
	SubRefreshDefaultInterval = 30 * time.Minute
	SubRefreshDefaultJitter   = 5 * time.Minute
)

// AutoRefreshInterval — плановый интервал фетча подписки (auto_refresh.interval);
// пусто/мусор/неположительное значение = дефолт 30m (семантика Dur).
func (c *Config) AutoRefreshInterval() time.Duration {
	return Dur(c.Subscription.AutoRefresh.Interval, SubRefreshDefaultInterval)
}

// AutoRefreshJitter — добавка к интервалу (0..jitter равномерно); пусто/мусор = 5m.
func (c *Config) AutoRefreshJitter() time.Duration {
	return Dur(c.Subscription.AutoRefresh.Jitter, SubRefreshDefaultJitter)
}

// deviceByMAC — поиск устройства по MAC (регистр/пробелы нормализуются, как
// в deploy-стадии: strings.ToLower(strings.TrimSpace)).
func (p *Policies) deviceByMAC(mac string) *DevicePolicy {
	mac = strings.ToLower(strings.TrimSpace(mac))
	for i := range p.Devices {
		if strings.ToLower(strings.TrimSpace(p.Devices[i].MAC)) == mac {
			return &p.Devices[i]
		}
	}
	return nil
}

// EffectiveIPv6 — разрешённая v6-ось сегмента (ADR-0002 п. 1): явный
// tunnel|block сегмента сильнее наследования, inherit/пусто = глобальный mode
// (пустой mode у программно собранной структуры = дефолт block). Устройства
// в v6-оси не участвуют — минимальная единица v6 сегмент (anti-scope п. 11).
func (p *Policies) EffectiveIPv6(segment string) string {
	if sp, ok := p.SegmentBindings[segment]; ok && (sp.IPv6 == IPv6Tunnel || sp.IPv6 == IPv6Block) {
		return sp.IPv6
	}
	if p.IPv6.Mode == IPv6Tunnel {
		return IPv6Tunnel
	}
	return IPv6Block
}

// EffectiveProtocols — оверрайд-цепочка устройство → сегмент → дефолт оси
// (ADR-0002 п. 14): устройство переопределяет ось ТОЛЬКО если поле задано,
// пустое поле = inherit. Дефолты осей (all / geo / direct) применяются здесь,
// а не в fillDefaults — иначе валидация конфликтов не отличит явную ось от
// дефолтной.
func (p *Policies) EffectiveProtocols(mac, segment string) string {
	if d := p.deviceByMAC(mac); d != nil && d.Protocols != "" {
		return d.Protocols
	}
	if sp, ok := p.SegmentBindings[segment]; ok && sp.Protocols != "" {
		return sp.Protocols
	}
	return ProtocolsAll
}

// EffectiveSplit — см. EffectiveProtocols; дефолт geo (RU-сплит дефолтно
// сохраняется, ADR-0002 п. 2).
func (p *Policies) EffectiveSplit(mac, segment string) string {
	if d := p.deviceByMAC(mac); d != nil && d.Split != "" {
		return d.Split
	}
	if sp, ok := p.SegmentBindings[segment]; ok && sp.Split != "" {
		return sp.Split
	}
	return SplitGeo
}

// EffectiveRU — см. EffectiveProtocols; дефолт direct (RU-цели — с домашнего
// IP, ADR-0002 п. 14). Ось применяется при split: geo (semantic guard — на
// потребителе).
func (p *Policies) EffectiveRU(mac, segment string) string {
	if d := p.deviceByMAC(mac); d != nil && d.RU != "" {
		return d.RU
	}
	if sp, ok := p.SegmentBindings[segment]; ok && sp.RU != "" {
		return sp.RU
	}
	return RUDirect
}

// DNS — секция dns в kgate.yaml: декларативные статические host-записи
// (fqdn → IPv4). Truth table 12.11 (живой роутер): bind — `ip host <fqdn> <ip>`
// (появляется в running-config top-level строкой), unbind — `no ip host <fqdn>`.
// AAAA (1.11.0) — политика фильтра AAAA-ответов для LAN-DNS:
//
//	"" / "allow" — фильтра нет, SBREDIRECT DNAT'ит 53 на upstream (легаси);
//	"deny"       — SBREDIRECT REDIRECT'ит 53 на локальный листенер демона
//	               (dns_filter_listen), AAAA-запросы получают пустой NOERROR;
//	"auto"       — ADR-0002 п. 4: allow только при зелёном v6-пробнике сквозь
//	               туннель (v6-резолв + TCP-connect раз в N минут) ≥3 тика
//	               супервизора И активном fail-fast-гарде, откат в deny
//	               fail-closed. Спящая семантика (kgate-009): валидация
//	               принимает; демон держит DENY-форму цепочек (daemon.go
//	               aaaaDenyForm), авто-allow включится пробником в
//	               kgate-011/M1 — до того fail-closed deny.
//
// Upstreams (kgate-015) — декларативный список DNS-апстримов, которыми kgate
// УПРАВЛЯЕТ: health-монитор (internal/daemon/dnshealth.go) пробует каждый,
// ведёт state-машину и идемпотентно сводит running-config к здоровому
// подмножеству (два семейства вербов: `ip name-server` для udp и
// `dns-proxy tls/https upstream` для dot/doh — CLI 5.0 Ultra, разд.
// 3.23.9–3.23.13). Секция отсутствует/пуста = kgate DNS-вербы не пишет вовсе
// (легаси, поведение байт-в-байт). НЕПУСТАЯ секция = kgate владеет ВСЕЙ
// поверхностью DNS-апстримов ndnproxy: недекларированные записи снимаются.
//
// Модель ndnproxy — ПАРАЛЛЕЛЬНАЯ ГОНКА (dns-proxy proceed 500ms между
// серверами, timeout 5000ms, ранжирование по скорости), поэтому здоровье
// каждого апстрима пробуется НЕЗАВИСИМО, а не как sequential-fallback.
// Удаление udp-записи допустимо только пока суммарно ≥1 healthy-апстрим
// ЛЮБОГО протокола остаётся (инвариант last-healthy через все протоколы);
// все нездоровы → ничего не удаляется (fail-current > fail-empty).
//
// Мотивация и полевой кейс — docs/admin/dns.md (роутер без глобального
// IPv6-маршрута: клиенты, выбирающие AAAA первыми, виснут до таймаута).
type DNS struct {
	Hosts     map[string]string `yaml:"hosts"`     // fqdn → IPv4
	AAAA      string            `yaml:"aaaa"`      // ""|allow|deny|auto (1.11.0 + ADR-0002 п. 4)
	Upstreams []DNSUpstream     `yaml:"upstreams"` // kgate-015: управляемые апстримы ndnproxy
	Health    DNSHealth         `yaml:"health"`    // kgate-015: параметры пробника
	// Blocklist — опциональный блок-лист рекламных/трекер-доменов (v1.18.7,
	// фича a9efe4be): резолв домена → NXDOMAIN (dns-правило predefined
	// rcode 3 движка sing-box 1.14). Глобально (per-device — следующая
	// итерация). См. DNSBlocklist.
	Blocklist DNSBlocklist `yaml:"blocklist,omitempty"`
	// Fallback — декларативные ноги отказоустойчивости DNS (v1.18.9, P1
	// 266d48e7): синтетические апстримы, добавляемые к декларации
	// (DNS.EffectiveUpstreams). См. DNSFallback.
	Fallback DNSFallback `yaml:"fallback,omitempty"`
}

// DNSFallback — ноги отказоустойчивости DNS (P1 266d48e7: LAN-DNS был
// одноточечным — единственный апстрим DoT через туннель, смерть/рестарт
// туннеля = «can't resolve» на всей LAN). Полевой профиль провайдера
// (проба 23.12, тикет 0a756639): прямой UDP:53 деградирован
// (рандом-дропы: nslookup с роутера FAIL, ответ с dev-бокса через 502мс),
// прямой DoT 1.1.1.1:853 ЖИВ (round-trip с полем 148–195мс; ndnproxy-стат
// ndm-бриджа 40500 — 19/19 @172мс median). Отсюда две ноги:
//
//	dot_direct — DoT 1.1.1.1:853 НАПРЯМУЮ (мимо туннеля): переживает смерть
//	            туннеля;
//	doh_tunnel — DoH https://1.1.1.1/dns-query ЧЕРЕЗ туннель: alternate
//	            resolver-path при деградации DoT-endpoint на живом туннеле.
//
// Ноги НЕ меняют режим рендера (детур-режим определяется декларацией —
// Validate) и не попадают в ndm-плоскость вербами: синтетические ноги без
// SPKI-пина — probe-only (гейт remediation), serve-stale живёт в dns-блоке
// движка (optimistic-кэш).
//
// ДЕКЛАРАЦИЯ ПЕРВИЧНА (v1.18.10, класс полевого дефекта 23.12): нога —
// ДОПОЛНИТЕЛЬНЫЙ апстрим со своей семантикой пути. В dns-блоке движка ноги
// рендерятся ПОСЛЕ декларации (маркер IsFallbackLeg, порядок
// daemon.rebuildDNSBlock): dns.final и старшие теги kgate-up-N остаются на
// апстримах владельца, detour декларированных ног не изменяется. Гонки между
// серверами у sing-box 1.14 без race-правила нет: в штатном режиме запросы
// движка обслуживает final декларации, рабочий момент ноги — флип
// DNS-FAILOVER (смерть туннеля: dns-блок пересобирается на direct-множестве,
// daemon/dns_failover.go). Дедуп по ID+пути: задекларированный эквивалент
// глушит флаг.
type DNSFallback struct {
	DotDirect bool `yaml:"dot_direct,omitempty"` // DoT 1.1.1.1:853 direct (secondary, переживает смерть туннеля)
	DohTunnel bool `yaml:"doh_tunnel,omitempty"` // DoH через туннель (alternate resolver-path)
}

// DNSBlocklist — декларация блок-листа: Domains +/или File (include: по
// одному домену на строку, `#` — комментарий, читается демоном на каждый
// рендер — правка файла доезжает без рестарта). Enabled=false или пустой
// блок — чистый рендер без списка.
type DNSBlocklist struct {
	Enabled bool     `yaml:"enabled,omitempty"`
	Domains []string `yaml:"domains,omitempty"`
	File    string   `yaml:"file,omitempty"`
}

// Declared — блок-лист задекларирован (есть хоть что-то, кроме выключенного
// флага): используется валидацией и громкими строками.
func (b DNSBlocklist) Declared() bool {
	return b.Enabled || len(b.Domains) > 0 || strings.TrimSpace(b.File) != ""
}

// Оси proto DNS-апстримов (kgate-015). Отдельного tcp НЕТ: ndm не
// документирует TCP:53 как upstream (`ip name-server … tcp-port` = argument
// parse error[7405602], полевая проба 15.12) — TCP-транспорт живёт в DoT.
const (
	DNSProtoUDP = "udp"
	DNSProtoDOT = "dot"
	DNSProtoDOH = "doh"
)

// dnsDotDefaultPort — порт DoT по умолчанию (RFC 7858). Явно рендерится в
// вербах add/remove: форма отката `no dns-proxy tls upstream <addr> <port>`
// порт требует.
const dnsDotDefaultPort = 853

// DNS-TUN (детур-режим, тикет 0a756639): sing-box DNS inbound становится
// LAN-апстримом ndnproxy, а апстримы резолвятся через туннель (detour).
// Порты-исключения, занятые стеком: 53 (ndnproxy), 1080/1081/1090 (mixed/
// redirect/relay), 5399 (dns.aaaa-фильтр), 40500/40501 (ndm-side stubby-
// бридж — вне kgate-кода; ПОЛЕ 23.12: экземпляров stubby на Ultra не «×2»
// по паре портов, а 6 суммарным RSS ≈36.4MB — memory-бюджет вычитает шесть,
// docs/admin/requirements.md), 9443/8443 (kgate API/panel), 9090 (clash_api).
// Выбран 5354: мнемоника семейства 53, bind на LAN-адрес роутера (host:),
// свободен на Keenetic (5353 занята mDNS — соседство не путать); dport ≠ 53 —
// OUTPUT SBREDIRECT-правило пробу не матчит (анти-петля dnsprobe сохраняется).
const (
	// DNSDetourTunnel — значение поля DNSUpstream.Detour: запросы к апстриму
	// идут через туннельный outbound sing-box (Dial Fields detour).
	DNSDetourTunnel = "tunnel"
	// DNSInboundPort — порт direct-inbound dns-in генерённого конфига.
	DNSInboundPort = 5354
)

// DNSBridgeHost — валидированный адрес моста ndnproxy→dns-in из декларации
// (Config.Host). ИСТОРИЯ ФОРМЫ (P0 DevWave-20.12, поле 20.12): прежняя эмиссия
// `ip name-server 127.0.0.1:5354` падала с ERR(exit 122) Dns::Manager
// error[22544486] «invalid IP address» — ndm отвергает ЛЮБОЙ loopback-адрес
// (127.0.0.0/8) в `ip name-server`, порт-форма тут ни при чём (поле-пробы:
// 1.2.3.4:1253 и 192.168.1.1:5354 принимаются, 127.0.0.1/127.0.0.2 — нет).
// Принятая форма: `ip name-server <LAN-IP>:<port>` (документирована
// help.keenetic.com «Setting a non-standard port for a DNS server», в
// running-config рендерится байт-в-байт). Мост живёт на адресе роутера
// (host:): sing-box dns-in слушает на нём же — один источник истины, ни
// iptables, ни Discovery. Внешний вид риска: порт открыт на LAN-интерфейсе
// (равнозначно ndnproxy-пути; WAN не биндится при декларированном LAN-адресе;
// локальность не валидируется — декларированный собственный WAN-литерал
// роутера забиндится, см. docs/admin/configuration.md). IPv4-mapped IPv6
// (::ffff:192.0.2.1, полноформенный 0:0:0:0:0:ffff:c000:201) канонизируется
// в dotted-quad (каскад волны-1 P2): ndm формы с двоеточиями не принимает —
// тот же класс «invalid IP address». Локальность адреса НЕ валидируется
// (принимается любой routable-литерал, напр. 203.0.113.9): ЧУЖОЙ
// routable-литерал ловится bind'ом движка — громкий отказ на старте dns-in;
// декларированный СОБСТВЕННЫЙ WAN-литерал роутера забиндится молча —
// см. выше и docs/admin/configuration.md (каскад волна-4: прежний хвост
// «класс адреса ловит bind» был не верен для собственного WAN-литерала).
func (c *Config) DNSBridgeHost() (string, error) {
	h := strings.TrimSpace(c.Host)
	ip := net.ParseIP(h)
	switch {
	case h == "":
		return "", fmt.Errorf("dns.detour: пуст host — мост ndnproxy→dns-in ставится вербом `ip name-server <host>:%d`; укажи IPv4-литерал роутера в host:", DNSInboundPort)
	case ip == nil || ip.To4() == nil:
		return "", fmt.Errorf("dns.detour: host %q — не IPv4-литерал: ndm-верб моста требует литерал (напр. 192.168.1.1)", h)
	case ip.IsLoopback():
		return "", fmt.Errorf("dns.detour: host %q — loopback: ndm Dns::Manager отвергает 127.0.0.0/8 в ip name-server (error[22544486], поле 20.12); укажи LAN-адрес роутера", h)
	case ip.IsUnspecified():
		return "", fmt.Errorf("dns.detour: host %q — 0.0.0.0 не годится для верба моста: ndm требует конкретный адрес роутера", h)
	}
	// Канонизация IPv4-mapped IPv6 (::ffff:192.0.2.1 → 192.0.2.1, полно-
	// форменный 0:0:0:0:0:ffff:c000:201 → тот же dotted-quad): гейт выше её
	// пропускает (To4()!=nil; loopback/unspecified Go проверяет по To4-виду —
	// ::ffff:127.0.0.1 уже отвергнут выше), но сырая строка с двоеточиями в
	// вербе = ndm-класс «invalid IP address». Отказы оставляют исходную
	// строку в диагностике нетронутой.
	return ip.To4().String(), nil
}

// DNSInboundAddr — форма addr:port моста для валидированного host
// (DNSBridgeHost): ndm-верб, канонический ID, прод-пробы цепи dns-in.
func DNSInboundAddr(host string) string { return host + ":" + strconv.Itoa(DNSInboundPort) }

// DNSInboundID — канонический ID моста ndnproxy→sing-box в running-config
// (форма parseDNSUpstreamIDs/parseUpstreamIds: `ip name-server 192.168.1.1:5354`
// читается как "udp:192.168.1.1:5354"). Легаси udp-апстрим коллизии иметь не
// может: его server — голый IPv4 без порта.
func DNSInboundID(host string) string { return DNSProtoUDP + ":" + DNSInboundAddr(host) }

// DNSInboundAddVerb / DNSInboundRemoveVerb — вербы моста: ndnproxy pointing
// на dns-in. Порт-форма `ip name-server <addr>:<port>` — задокументированная
// и поле-принятая ndm форма (host ≠ loopback, см. DNSBridgeHost).
func DNSInboundAddVerb(host string) string    { return "ip name-server " + DNSInboundAddr(host) }
func DNSInboundRemoveVerb(host string) string { return "no " + DNSInboundAddVerb(host) }

// DNSUpstream — один декларативный DNS-апстрим (kgate-015):
//
//	udp: server = IPv4-литерал — верб `ip name-server <ip>`;
//	dot: server = адрес (IPv4 или fqdn), port (дефолт 853), опционально
//	     sni/spki — верб `dns-proxy tls upstream <addr> <port> [sni <fqdn>]
//	     [spki <hash>]`;
//	doh: server = https://URL, опционально format/spki — верб
//	     `dns-proxy https upstream <url> [dnsm|json] [spki <hash>]`
//	     (токена sni у https-верба нет — см. ниже).
//
// Поле On (`on <iface>`) парсится и валидируется, но В ВЕРБ НЕ РЕНДЕРИТСЯ:
// глобальный `dns-proxy tls/https upstream` ключ on НЕ поддерживается —
// живой ndm 5.01.C, поле 16.12 (`… sni X spki Y on eth3` = argument parse
// error[7405602]; тот же верб без on = success, проба пошаговая). Поле
// остаётся в декларации как probe-hint (интент привязки плеча) и задел на
// per-interface синтаксис будущих ndm.
//
// Поле SNI у doh-плеча В ndm-ВЕРБ НЕ РЕНДЕРИТСЯ: у `dns-proxy https
// upstream` нет токена sni — официальный CLI-синтаксис (KeeneticOS 3.8,
// NDM-2040; Command Reference 4.1 разд. 3.21.12): `https upstream {url}
// {json|dnsm} [spki {hash}] [on {iface}] [domain {dom}]`, format —
// ПОЗИЦИОННЫЙ токен; SNI DoH ndm выводит из host'а URL. Живой ndm 5.01.C,
// поле 27.12 (KN-1810): `… <url> sni cloudflare-dns.com spki <pin>` =
// argument parse error[7405602]; тот же URL без sni принят и отрендерился
// `https upstream <url> dnsm` (sni+spki у tls — дословно приняты, 16.12).
// SNI doh-плеча остаётся probe-hint-ом: пробы монитора (dnsprobe.ProbeDOH)
// и dns-блок sing-box его носят.
//
// Priority — больший раньше в списке healthy-апстримов (порядок `ip
// name-server` и тегов dns-блока sing-box); по умолчанию 0.
type DNSUpstream struct {
	Server   string `yaml:"server"`             // udp: IPv4; dot: addr; doh: https://URL
	Proto    string `yaml:"proto"`              // udp | dot | doh (см. константы DNSProto*)
	Priority int    `yaml:"priority,omitempty"` // больший = выше
	Port     int    `yaml:"port,omitempty"`     // dot: порт TLS (дефолт 853)
	SNI      string `yaml:"sni,omitempty"`      // dot: ServerName TLS в ndm-верб; doh: probe-hint (у https-верба токена sni нет — поле 27.12)
	SPKI     string `yaml:"spki,omitempty"`     // dot/doh: пин SPKI (base64 SHA-256)
	On       string `yaml:"on,omitempty"`       // probe-hint: в верб НЕ рендерится (ndm 5.01.C отвергает on у глобального tls/https upstream — поле 16.12)
	Format   string `yaml:"format,omitempty"`   // doh: dnsm | json
	Detour   string `yaml:"detour,omitempty"`   // "" = direct (движок: БЕЗ ключа detour — plain dialer; литерал detour:"direct" = FATAL старта sing-box 1.14, см. daemon.dnsDetourOf); "tunnel" = через туннельный outbound sing-box (DNS-TUN, тикет 0a756639); при tunnel server обязан быть IP-литералом

	// fallbackLeg — маркер синтетической ноги dns.fallback (DNSFallback.Legs).
	// Неэкспортирован: yaml/json-поверхность его не видит (roundtrip декларации
	// байт-в-байт), копии структуры по конвейеру (health-монитор → failover →
	// рендер) маркер сохраняют. Гарантия «декларация владельца первична»
	// (v1.18.10): rebuildDNSBlock держит ноги ПОСЛЕ декларированных апстримов —
	// dns.final и старшие теги kgate-up-N остаются на декларации, нога не
	// может переопределить первичный путь (класс полевого дефекта 23.12:
	// dns.fallback.dot_direct убила движок — нога обязана быть ДОПОЛНИТЕЛЬНЫМ
	// апстримом, никогда не переопределением).
	fallbackLeg bool
}

// IsFallbackLeg — апстрим является синтетической ногой dns.fallback (маркер
// fallbackLeg; декларация владельца — всегда false). Потребитель: порядок
// рендера dns-блока движка (ноги после декларации — декларация первична).
func (u DNSUpstream) IsFallbackLeg() bool { return u.fallbackLeg }

// EffPort — фактический порт DoT (дефолт 853 при незаданном).
func (u DNSUpstream) EffPort() int {
	if u.Port > 0 {
		return u.Port
	}
	return dnsDotDefaultPort
}

// ID — канонический идентификатор записи для дрейф-сверки с running-config
// и сообщений лога. Форма совпадает с парсером parseDNSUpstreamIDs (daemon).
func (u DNSUpstream) ID() string {
	switch u.Proto {
	case DNSProtoDOT:
		return "dot:" + u.Server + ":" + strconv.Itoa(u.EffPort())
	case DNSProtoDOH:
		return "doh:" + u.Server
	default:
		return "udp:" + u.Server
	}
}

// AddVerb — ndm-верб постановки записи (truth table kgate-015: CLI 5.0
// Ultra, разд. 3.23.9–3.23.13 для dns-proxy; `ip name-server <ip>` —
// задокументированная udp-форма, живёт с первой версии deploy).
// Ключи рендерятся в порядке синтаксиса ndm: dot — addr, port, sni, spki;
// doh — url, format (позиционный), spki. on НЕ рендерится — ndm 5.01.C
// отвергает on у глобального tls/https upstream (поле-факт в DNSUpstream);
// поле On декларации — probe-hint. sni у doh НЕ рендерится — у https-верба
// нет токена sni (поле 27.12 error[7405602]); SNI doh — probe-hint.
func (u DNSUpstream) AddVerb() string {
	switch u.Proto {
	case DNSProtoDOT:
		v := "dns-proxy tls upstream " + u.Server + " " + strconv.Itoa(u.EffPort())
		if u.SNI != "" {
			v += " sni " + u.SNI
		}
		if u.SPKI != "" {
			v += " spki " + u.SPKI
		}
		return v
	case DNSProtoDOH:
		// Документированный синтаксис https-верба ndm (KeeneticOS 3.8
		// NDM-2040; Command Reference 4.1 разд. 3.21.12):
		//   https upstream <url> [<dnsm|json>] [spki <hash>]
		// format — ПОЗИЦИОННЫЙ аргумент (значение dnsm|json), НЕ ключевое
		// слово `format X`; токена sni у https-верба нет (SNI DoH = host
		// URL). Поле 27.12 (KN-1810, 5.01.C): `… <url> sni cloudflare-dns.com
		// spki <pin>` = argument parse error[7405602]; тот же URL без sni
		// принят (`https upstream <url> dnsm`). Поэтому sni в doh-верб НЕ
		// идёт (probe-hint проб/движка), spki остаётся (документирован для
		// https). Прежний рендер `format <x>` ключевым словом тоже вне
		// синтаксиса ndm — сведён к позиционному значению.
		v := "dns-proxy https upstream " + u.Server
		if u.Format != "" {
			v += " " + u.Format // позиционный токен {dnsm|json}
		}
		if u.SPKI != "" {
			v += " spki " + u.SPKI
		}
		return v
	default:
		return "ip name-server " + u.Server
	}
}

// RemoveVerb — ndm-верб снятия записи (формы отката: `no ip name-server
// <ip>`, `no dns-proxy tls upstream <addr> <port>` — порт обязателен,
// `no dns-proxy https upstream <url>`). no-форма безопасна и на
// несуществующей записи (идемпотентный destroy/restore).
func (u DNSUpstream) RemoveVerb() string {
	switch u.Proto {
	case DNSProtoDOT:
		return "no dns-proxy tls upstream " + u.Server + " " + strconv.Itoa(u.EffPort())
	case DNSProtoDOH:
		return "no dns-proxy https upstream " + u.Server
	default:
		return "no ip name-server " + u.Server
	}
}

// Канонические формы ног dns.fallback (P1 266d48e7; полевой профиль —
// шапка DNSFallback): сервер/SNI DoT-плеча и URL DoH-плеча. Единый источник
// формы: DNSFallback.Legs (рендер ног) и DNSFallbackDotDirectLeg (синтетика
// DNS-FAILOVER демона) — расползания форм нет.
const (
	dnsFallbackDotServer = "1.1.1.1"
	dnsFallbackDotSNI    = "cloudflare-dns.com"
	dnsFallbackDohURL    = "https://1.1.1.1/dns-query"
)

// DNSFallbackDotDirectLeg — каноническая форма ноги dot_direct: DoT 1.1.1.1:853
// direct, SNI cloudflare-dns.com (форма живого ndm-верба поля; проба 23.12 —
// round-trip с полем и с SNI=IP, берём документированную). Порт не задаётся:
// EffPort() даёт RFC 7858 дефолт 853. Direct-семантика пути: Detour пуст —
// движок рендерит ногу БЕЗ ключа detour (plain dialer sing-box 1.14: прямой
// dial по OS-маршрутизации, мимо туннельного detour). Литерал detour:"direct"
// недопустим — FATAL старта движка (см. daemon.dnsDetourOf; поле 23.12).
func DNSFallbackDotDirectLeg() DNSUpstream {
	return DNSUpstream{Server: dnsFallbackDotServer, Proto: DNSProtoDOT, SNI: dnsFallbackDotSNI, fallbackLeg: true}
}

// dnsFallbackDohTunnelLeg — каноническая форма ноги doh_tunnel: DoH по
// IP-литералу (bootstrap-рекурсии нет: URL без hostname — резолвить нечего),
// detour=tunnel — запросы идут через туннельный outbound движка.
func dnsFallbackDohTunnelLeg() DNSUpstream {
	return DNSUpstream{Server: dnsFallbackDohURL, Proto: DNSProtoDOH, Detour: DNSDetourTunnel, fallbackLeg: true}
}

// Legs — синтетические апстримы флагов ноги (порядок: dot_direct, doh_tunnel).
// Ноги несут маркер fallbackLeg (IsFallbackLeg) и добавляются ПОСЛЕ декларации
// (EffectiveUpstreams): вторичность гарантируется и порядком списка, и
// маркером — рендер dns-блока держит ноги последними независимо от
// proto-ранга (декларация только из doh не отдаёт ноге dot ни тег kgate-up-0,
// ни dns.final — декларация первична).
func (f DNSFallback) Legs() []DNSUpstream {
	var out []DNSUpstream
	if f.DotDirect {
		out = append(out, DNSFallbackDotDirectLeg())
	}
	if f.DohTunnel {
		out = append(out, dnsFallbackDohTunnelLeg())
	}
	return out
}

// EffectiveUpstreams — эффективное множество апстримов: декларация + ноги
// dns.fallback. Дедуп ноги — по ID И ПУТИ (класс detour: tunnel/direct):
// задекларированный эквивалент того же пути глушит флаг (форма владельца
// со всеми полями первична), а декларация ТОГО ЖЕ сервера через туннель
// ногу direct НЕ глушит (полевой случай P1: dot 1.1.1.1:853 detour=tunnel +
// dot_direct = два разных пути к одному серверу — оба рендерятся). Единый
// источник для health-монитора (пробы/remediation), генератора sing-box и
// failover — обе плоскости видят одно множество.
func (d *DNS) EffectiveUpstreams() []DNSUpstream {
	out := append([]DNSUpstream(nil), d.Upstreams...)
	for _, leg := range d.Fallback.Legs() {
		legTunneled := leg.Detour == DNSDetourTunnel
		dup := false
		for _, u := range d.Upstreams {
			if u.ID() == leg.ID() && (u.Detour == DNSDetourTunnel) == legTunneled {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, leg)
		}
	}
	return out
}

// DNSHealth — параметры пробника health-монитора (kgate-015). Пустые поля =
// дефолты (Params): 60s / 750ms / 1500ms.
type DNSHealth struct {
	ProbeInterval string `yaml:"probe_interval"` // период раунда проб (duration)
	Timeout       string `yaml:"timeout"`        // таймаут одной пробы (duration)
	DegradedMs    int    `yaml:"degraded_ms"`    // порог p50-латентности degraded (ms)
}

// Params — разрешённые значения с дефолтами. Длительности через model.Dur
// (как daemon.supervisor_interval): невалидная строка тихо = дефолт, но
// ВАЛИДАЦИЯ (DNS.Validate) битую строку отвергает громко — сюда доходит
// только осмысленное.
func (h DNSHealth) Params() (probeInterval, timeout time.Duration, degradedMs int) {
	probeInterval = Dur(h.ProbeInterval, 60*time.Second)
	timeout = Dur(h.Timeout, 750*time.Millisecond)
	degradedMs = h.DegradedMs
	if degradedMs <= 0 {
		degradedMs = 1500
	}
	return probeInterval, timeout, degradedMs
}

// Managed — секция dns.upstreams непуста: kgate управляет апстримами ndnproxy.
func (d *DNS) Managed() bool { return len(d.Upstreams) > 0 }

// DetourMode — DNS-TUN (дизайн B, тикет 0a756639): хоть один декларированный
// апстрим ходит через туннель. В этом режиме kgate владеет dns-блоком sing-box
// ЦЕЛИКОМ (серверы с detour + LAN-мост dns-in + cache/optimistic), а
// ndnproxy-поверхность ndm сводится к единственной записи-мосту
// `ip name-server <host>:<DNSInboundPort>` (host — LAN-адрес роутера,
// Config.DNSBridgeHost: ndm не принимает loopback) — dot/doh-вербы ndm в этом
// режиме не генерятся (апстримы ndm не ходят).
func (d *DNS) DetourMode() bool { return DetourModeOf(d.Upstreams) }

// DetourModeOf — детур-режим по слайсу апстримов (генератор/health-монитор
// работают со здоровым подмножеством, а не с декларацией целиком).
func DetourModeOf(ups []DNSUpstream) bool {
	for _, up := range ups {
		if up.Detour == DNSDetourTunnel {
			return true
		}
	}
	return false
}

// OrderedUpstreams — апстримы в порядке приоритета (priority по убыванию,
// равные — в порядке декларации). Единый порядок для healthy-списка
// (remediation) и dns-блока sing-box (configgen).
func OrderedUpstreams(ups []DNSUpstream) []DNSUpstream {
	out := append([]DNSUpstream(nil), ups...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority > out[j].Priority })
	return out
}

// dnsBlocklistTokenRE — допустимая форма домена блок-листа: буквы/цифры,
// точки, дефисы, опциональный префикс "+." (поддомены, форма sing-box
// domain_suffix). Всё прочее (пробелы, $, кавычки, ;) — fail-loud в
// Validate и вычёркивание при рендере (include-файл может нести мусор —
// там вычёркивание, не отказ всего рендера).
var dnsBlocklistTokenRE = regexp.MustCompile(`^(\+\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// dnsBlocklistTokenOK — форма домена блок-листа (lowercase уже на входе).
func dnsBlocklistTokenOK(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || len(s) > 253 {
		return false
	}
	return dnsBlocklistTokenRE.MatchString(s)
}

// dnsFqdnRE — ndm-безопасная форма fqdn: только [a-z0-9.-], метки без
// ведущего/хвостового дефиса, ровно по одной точке между метками (кавычки,
// метасимволы и shell-токены отсечены самим charset'ом — тот же дух, что
// в Policies.Validate).
var dnsFqdnRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// DNSFqdnOK — канонический барьер ndm-безопасной fqdn-формы (беллист
// dnsFqdnRE + потолок длины 253, прецедент dnsBlocklistTokenOK/
// ValidEntryToken — круг 13 C17: единый источник и для писателей, и для
// валидатора dns.hosts; без потолка барьеры сходились только на коротких
// именах). Экспортирована для барьеров чужих sh-вербов (deploy
// unbind-скрипты destroy-стадии, daemon dnsapi, decl dns_host): до
// волны-3 там жил байт-близнец с дисциплиной «чинить ОБА в одном
// коммите» — теперь единый источник, twin-тест deploy-пакета пинит
// совпадение вердиктов на общей таблице векторов (evil/valid).
func DNSFqdnOK(fqdn string) bool { return len(fqdn) <= 253 && dnsFqdnRE.MatchString(fqdn) }

// spkiRE — форма SPKI-пина: base64 SHA-256 SubjectPublicKeyInfo — ровно
// 43 символа base64 + '=' (32 байта → 44 символа с одним паддингом).
var spkiRE = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// Validate проверяет декларацию dns.hosts: ndm-безопасный fqdn и строгая
// IPv4-форма адреса, политику aaaa (1.11.0: enum ""|allow|deny), а также
// upstreams + health (kgate-015): известный proto (udp|dot|doh; tcp отвергнут
// с пояснением), формы server/port/sni/spki/on/format по семействам,
// дубликаты записей. Каждое сообщение называет оскорбивший элемент конфига.
func (d *DNS) Validate() error {
	switch d.AAAA {
	case "", "allow", "deny", "auto":
	default:
		return fmt.Errorf("dns.aaaa: %q — разрешены allow|deny|auto (deny = фильтр AAAA-ответов для LAN)", d.AAAA)
	}
	// DNS-BLOCKLIST (v1.18.7): структурные ошибки декларации — fail-loud на
	// старте (включённый блок без содержимого и без dns.upstreams = kgate не
	// владеет dns-блоком движка, правило некуда рендерить). Отсутствие
	// include-файла на старте НЕ ошибка: файл может появиться позже — чтение
	// идёт на каждый рендер, отказ читается громко (dns_blocklist.go).
	if d.Blocklist.Enabled {
		if len(d.Blocklist.Domains) == 0 && strings.TrimSpace(d.Blocklist.File) == "" {
			return fmt.Errorf("dns.blocklist: включён, но ни доменов, ни include-файла не задано — перечислите домены или укажите файл (см. examples/kgate.yaml.example)")
		}
		if !d.Managed() {
			return fmt.Errorf("dns.blocklist: требует dns.upstreams — kgate рендерит блок-лист только в свой dns-блок движка (легаси-режим без апстримов блок не носит)")
		}
	}
	for _, dm := range d.Blocklist.Domains {
		if !dnsBlocklistTokenOK(dm) {
			return fmt.Errorf("dns.blocklist[%q]: не похоже на домен (разрешены буквы/цифры, точки, дефисы; опциональный префикс \"+.\" для поддоменов)", dm)
		}
	}
	// dns.fallback (P1 266d48e7): структурные барьеры декларации — fail-loud
	// на старте, не тихий no-op. Ноги добавляются к декларации апстримов
	// (владелец задаёт режим и формы), а не заменяют её; doh_tunnel ходит
	// через туннель sing-box — детур-режим определяется ДЕКЛАРАЦИЕЙ
	// (хоть один апстрим detour: tunnel), флаги ног его не включают.
	if d.Fallback.DotDirect || d.Fallback.DohTunnel {
		if !d.Managed() {
			return fmt.Errorf("dns.fallback: требует dns.upstreams — ноги отказоустойчивости добавляются к декларации апстримов, а не заменяют её (задекларируй хотя бы один апстрим)")
		}
		if d.Fallback.DohTunnel && !DetourModeOf(d.Upstreams) {
			return fmt.Errorf("dns.fallback.doh_tunnel: требует декларированный апстрим с detour: tunnel — нога ходит через туннель sing-box, детур-режим определяется декларацией (флаги ноги её не меняют)")
		}
	}
	for fqdn, ip := range d.Hosts {
		if !DNSFqdnOK(fqdn) { // единый барьер с писателем/destroy-unbind (C17)
			return fmt.Errorf("dns.hosts[%q]: fqdn пустой, длиннее 253, не в нижнем регистре, без точки или содержит недопустимые для ndm символы", fqdn)
		}
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			return fmt.Errorf("dns.hosts[%q]: адрес %q — не IPv4 (ожидается форма 192.168.1.10)", fqdn, ip)
		}
	}
	seen := map[string]bool{} // дубликат записи (по ID) = недекларированная неоднозначность плана
	for i, up := range d.Upstreams {
		what := fmt.Sprintf("dns.upstreams[%d] (proto %q, server %q)", i, up.Proto, up.Server)
		switch up.Proto {
		case DNSProtoUDP, DNSProtoDOT, DNSProtoDOH:
		case "":
			return fmt.Errorf("%s: не задан proto — разрешены udp|dot|doh", what)
		default:
			return fmt.Errorf("%s: proto %q — разрешены udp|dot|doh (отдельного tcp нет: ndm TCP:53-upstream не документирован, TCP-транспорт = DoT)", what, up.Proto)
		}
		if ndmUnsafeName(up.Server) || strings.ContainsAny(up.Server, ":[]") && up.Proto != DNSProtoDOH {
			// server идёт в ndm-верб как argv-токен без кавычек; порт/скобки —
			// формы host:port, они живут в отдельных полях (port), не в server
			return fmt.Errorf("%s: server пустой или содержит недопустимые для ndm символы", what)
		}
		for _, tok := range []struct{ name, v string }{{"sni", up.SNI}, {"spki", up.SPKI}, {"on", up.On}} {
			if tok.v != "" && ndmUnsafeName(tok.v) {
				return fmt.Errorf("%s: %s %q — пустой или недопустимый для ndm токен", what, tok.name, tok.v)
			}
		}
		switch up.Proto {
		case DNSProtoUDP:
			ip := net.ParseIP(up.Server)
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("%s: server %q — не IPv4-литерал (верб ip name-server принимает адрес)", what, up.Server)
			}
			if up.Port != 0 || up.Format != "" {
				return fmt.Errorf("%s: у udp-апстрима нет полей port/format (порт UDP:53 фиксирован вербом)", what)
			}
		case DNSProtoDOT:
			if net.ParseIP(up.Server) == nil && !dnsFqdnRE.MatchString(up.Server) {
				return fmt.Errorf("%s: server %q — не IPv4 и не fqdn (форма 1.1.1.1 или one.one.one.one)", what, up.Server)
			}
			if up.Port < 0 || up.Port > 65535 {
				return fmt.Errorf("%s: port %d — вне 1..65535", what, up.Port)
			}
			if up.Format != "" {
				return fmt.Errorf("%s: у dot-апстрима нет поля format (format — только у doh)", what)
			}
		case DNSProtoDOH:
			u, err := url.Parse(up.Server)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				return fmt.Errorf("%s: server %q — не https://URL (верб dns-proxy https upstream принимает URL)", what, up.Server)
			}
			switch up.Format {
			case "", "dnsm", "json":
			default:
				return fmt.Errorf("%s: format %q — разрешены dnsm|json", what, up.Format)
			}
			if up.Port != 0 {
				return fmt.Errorf("%s: у doh-апстрима нет поля port — порт часть URL (задано %d)", what, up.Port)
			}
		}
		// detour (DNS-TUN, тикет 0a756639): enum ""|"tunnel"; tunnel требует
		// IP-литерал — detour-сервер, чей server — домен, резолвился бы
		// доменным резолвером движка, а тот сам резолвится этим же блоком
		// (петля bootstrap DNS: генератор держит только IP-литералы,
		// domain_resolver в генерённый конфиг не тащится).
		switch up.Detour {
		case "", DNSDetourTunnel:
		default:
			return fmt.Errorf("%s: detour %q — разрешены \"\" (direct, легаси) | %q", what, up.Detour, DNSDetourTunnel)
		}
		if up.Detour == DNSDetourTunnel {
			switch up.Proto {
			case DNSProtoDOT:
				if net.ParseIP(up.Server) == nil {
					return fmt.Errorf("%s: detour=%s требует IP-литерал в server, %q — домен даёт петлю bootstrap (detour-сервер резолвится этим же dns-блоком)", what, DNSDetourTunnel, up.Server)
				}
			case DNSProtoDOH:
				host := ""
				if u, perr := url.Parse(up.Server); perr == nil {
					host = u.Hostname()
				}
				if host == "" || net.ParseIP(host) == nil {
					return fmt.Errorf("%s: detour=%s требует IP-литерал в host URL, %q — домен даёт петлю bootstrap (detour-сервер резолвится этим же dns-блоком)", what, DNSDetourTunnel, up.Server)
				}
			default: // udp — server уже обязан быть IPv4-литералом (ветка выше)
			}
		}
		if up.SNI != "" && !dnsFqdnRE.MatchString(up.SNI) {
			return fmt.Errorf("%s: sni %q — не fqdn", what, up.SNI)
		}
		if up.SPKI != "" && !spkiRE.MatchString(up.SPKI) {
			return fmt.Errorf("%s: spki %q — не base64-форма SHA-256 пина (43–44 символа [A-Za-z0-9+/=])", what, up.SPKI)
		}
		id := up.ID()
		if seen[id] {
			return fmt.Errorf("%s: запись %q указана дважды — одной записи соответствует один ndm-верб", what, id)
		}
		seen[id] = true
	}
	if h := d.Health; h.ProbeInterval != "" {
		pi := Dur(h.ProbeInterval, 0)
		if pi <= 0 {
			return fmt.Errorf("dns.health.probe_interval: %q — не длительность (форма 60s/2m)", h.ProbeInterval)
		}
		// пол 5s (каскад-2): раунд проб это N×timeout последовательных ndmc/сокет
		// операций + remediation-вербы; интервалы ниже пола изнашивают ndmc/pty и
		// устраивают гонки remediation самой с собой — конфигурация-ошибка
		if pi < 5*time.Second {
			return fmt.Errorf("dns.health.probe_interval: %q — ниже пола 5s (раунд проб = N×timeout + remediation; чаще — износ ndmc и самогонки remediation)", h.ProbeInterval)
		}
	}
	if h := d.Health; h.Timeout != "" && Dur(h.Timeout, 0) <= 0 {
		return fmt.Errorf("dns.health.timeout: %q — не длительность (форма 750ms/2s)", h.Timeout)
	}
	if d.Health.DegradedMs < 0 {
		return fmt.Errorf("dns.health.degraded_ms: %d — отрицательный", d.Health.DegradedMs)
	}
	// непустая секция dns (задан health) без апстримов — секция-полумера:
	// health без upstream ничего не пробует и молча игнорировался бы
	if d.Health != (DNSHealth{}) && !d.Managed() {
		return fmt.Errorf("dns.health задан без dns.upstreams — некем управлять; декларируй upstreams или убери секцию health")
	}
	return nil
}

func (c *Config) fillDefaults() {
	if c.Host == "" {
		c.Host = "192.168.1.1"
	}
	if c.SSHPort == 0 {
		c.SSHPort = 222
	}
	if c.SSHUser == "" {
		c.SSHUser = "root"
	}
	if c.SSHKey == "" {
		// self-managed key: generated on demand and bootstrapped onto the router
		c.SSHKey = os.Getenv("HOME") + "/.kgate/id_ed25519"
	}
	if c.API.Port == 0 {
		c.API.Port = 9443
	}
	if c.Panel.Port == 0 {
		c.Panel.Port = 8443
	}
	if c.Panel.ReturnURL == "" {
		c.Panel.ReturnURL = "http://192.168.1.1/"
	}
	home := os.Getenv("HOME") + "/.kgate"
	if c.API.CA == "" {
		c.API.CA = home + "/ca.crt"
	}
	if c.API.Cert == "" {
		c.API.Cert = home + "/client.crt"
	}
	if c.API.Key == "" {
		c.API.Key = home + "/client.key"
	}
	d := &c.Daemon
	if d.SingBoxBin == "" {
		d.SingBoxBin = "/opt/sbin/sing-box"
	}
	if d.SingBoxConfig == "" {
		d.SingBoxConfig = "/opt/etc/sing-box/config.json"
	}
	if d.SingBoxLog == "" {
		d.SingBoxLog = "/opt/var/log/singbox.log"
	}
	if d.XrayBin == "" {
		d.XrayBin = "/opt/sbin/xray"
	}
	if d.XrayConfig == "" {
		d.XrayConfig = "/opt/etc/xray/config.json"
	}
	if d.XrayLog == "" {
		d.XrayLog = "/opt/var/log/xray.log"
	}
	if d.RelayListen == "" {
		d.RelayListen = "127.0.0.1:1090"
	}
	if d.RelayUpstream == "" {
		d.RelayUpstream = "127.0.0.1:1080"
	}
	if d.DNSFilterListen == "" {
		d.DNSFilterListen = ":5399"
	}
	if d.RlimitNofile == 0 {
		d.RlimitNofile = 8192
	}
	if d.Interval == "" {
		d.Interval = "15s"
	}
	if d.AutoupDelay == "" {
		d.AutoupDelay = "25s"
	}
	if d.APIListen == "" {
		d.APIListen = ":9443"
	}
	if d.WebRoot == "" {
		d.WebRoot = "/opt/etc/kgate"
	}
	if d.Log == "" {
		d.Log = "/opt/var/log/kgate.log"
	}
	// Поле 16.12: kgate.log разросся до 466MB за месяц (per-connection строки
	// релея); поле 23.12: singbox.log до 751MB — с v1.19.0 leg-4 порог
	// действует на все собственные логи, превышение на тике → хвост 10MB в
	// цепь .1/.2, текущий файл до нуля (daemon.go rotateLogTick).
	// Явный log_max_mb < 0 — сознательное отключение ротации владельцем.
	if d.LogMaxMB == 0 {
		d.LogMaxMB = 50
	}
	// Каскад 16.12 P2 (arch leg): порог ≤ keep (10MB) даёт steady-state
	// «усечение каждый тик» — flash-износ + стол супервизора. Кламп до
	// 12 (= keep + запас): ниже порог бессмыслен по построению.
	if d.LogMaxMB > 0 && d.LogMaxMB < 12 {
		d.LogMaxMB = 12
	}
	// autoup-гэп (v1.18.10): подъём туннеля после старта/рестарта демона —
	// ПОВЕДЕНИЕ ПО УМОЛЧАНИЮ продукта (intent-файл остаётся операторским
	// off-switch'ем). Явный `boot_autoup: false` уважается (громкий skip).
	if d.BootAutoup == nil {
		on := true
		d.BootAutoup = &on
	}
	// ADR-0002 п. 1/6: глобальный v6-mode block = сегодняшнее поведение
	// байт-в-байт; kill_switch strict = ратифицированный fail-closed; ось
	// ipv6 сегментов нормализуется в inherit. Оси protocols/split/ru
	// НАМЕРЕННО не нормализуются («» = дефолт оси, применяется в Effective*):
	// валидация структурных конфликтов (UnmarshalYAML) видит только явно
	// заданные оси — нормализация уничтожила бы это знание.
	if c.Policies.IPv6.Mode == "" {
		c.Policies.IPv6.Mode = IPv6Block
	}
	for name, sp := range c.Policies.SegmentBindings {
		if sp.IPv6 == "" {
			sp.IPv6 = IPv6Inherit
			c.Policies.SegmentBindings[name] = sp
		}
	}
	if c.Tun.KillSwitch == "" {
		c.Tun.KillSwitch = KillSwitchStrict
	}
	if c.Tun.MTU == 0 {
		c.Tun.MTU = TunDefaultMTU
	}
}

// Load reads the YAML config; a missing file yields defaults.
func Load(path string) (*Config, error) {
	c := &Config{}
	if path != "" {
		c.SourcePath = path // источник для громких строк гвардов (state-load)
		b, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err == nil {
			if err := yamlUnmarshal(b, c); err != nil {
				return nil, err
			}
		}
	}
	c.fillDefaults()
	applyEnv(c)
	expandHomes(c)
	return c, nil
}

// expandHome rewrites a leading ~ (or ~/) with the user's home directory:
// yaml/env values arrive as literals and os.ReadFile does not expand them
// (the shipped template uses ~/.kgate/... — found by the full
// destroy→config create→deploy E2E).
func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/"))
		}
	}
	return p
}

// expandHomes expands ~ in the client-side file paths after all config
// sources (yaml > defaults > env) have been merged.
func expandHomes(c *Config) {
	c.SSHKey = expandHome(c.SSHKey)
	c.API.CA = expandHome(c.API.CA)
	c.API.Cert = expandHome(c.API.Cert)
	c.API.Key = expandHome(c.API.Key)
}

// applyEnv применяет переменные окружения KGATE_* поверх yaml.
// Приоритет: env > yaml > встроенные дефолты. Именование зеркалит yaml-пути.
func applyEnv(c *Config) {
	envStr := func(key string, dst *string) {
		if v := os.Getenv(key); v != "" {
			*dst = v
		}
	}
	envInt := func(key string, dst *int) {
		if v := os.Getenv(key); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				*dst = n
			}
		}
	}
	envStr("KGATE_HOST", &c.Host)
	envStr("KGATE_SUBSCRIBE_URL", &c.Subscription.URL)
	envStr("KGATE_SERVER_IP", &c.ServerIP)
	envInt("KGATE_SSH_PORT", &c.SSHPort)
	envStr("KGATE_SSH_USER", &c.SSHUser)
	envStr("KGATE_SSH_KEY", &c.SSHKey)

	envInt("KGATE_API_PORT", &c.API.Port)
	envStr("KGATE_API_CA", &c.API.CA)
	envStr("KGATE_API_CERT", &c.API.Cert)
	envStr("KGATE_API_KEY", &c.API.Key)

	envStr("KGATE_PANEL_PASSWORD", &c.Panel.Password)
	envInt("KGATE_PANEL_PORT", &c.Panel.Port)
	envStr("KGATE_PANEL_RETURN_URL", &c.Panel.ReturnURL)

	envStr("KGATE_DAEMON_SINGBOX_BIN", &c.Daemon.SingBoxBin)
	envStr("KGATE_DAEMON_SINGBOX_CONFIG", &c.Daemon.SingBoxConfig)
	envStr("KGATE_DAEMON_SINGBOX_LOG", &c.Daemon.SingBoxLog)
	envStr("KGATE_DAEMON_RELAY_LISTEN", &c.Daemon.RelayListen)
	envStr("KGATE_DAEMON_RELAY_UPSTREAM", &c.Daemon.RelayUpstream)
	envStr("KGATE_DAEMON_DNSFILTER_LISTEN", &c.Daemon.DNSFilterListen)
	envStr("KGATE_DNS_AAAA", &c.DNS.AAAA)
	envStr("KGATE_DAEMON_API_LISTEN", &c.Daemon.APIListen)
	envStr("KGATE_DAEMON_WEB_ROOT", &c.Daemon.WebRoot)
	envStr("KGATE_DAEMON_LOG", &c.Daemon.Log)
	if v := os.Getenv("KGATE_DAEMON_RLIMIT_NOFILE"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			c.Daemon.RlimitNofile = n
		}
	}
	if v := os.Getenv("KGATE_DAEMON_BOOT_AUTOUP"); v != "" {
		on := v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
		c.Daemon.BootAutoup = &on
	}
}

func Dur(s string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return def
	}
	return d
}
