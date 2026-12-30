package cli

// config.go — верб `kgate config` (create/view/path/edit/lint) и его хелперы
// (перенос из main.go, волна F Phase 2, ADR-0006 п.3). Шаблон конфига
// приходит параметром (embed остаётся в main.go до фазы 3 — go:embed не
// ходит выше каталога пакета). Пакет НЕ импортирует internal/deploy.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"kgate/internal/daemon"
	"kgate/internal/model"
	"kgate/internal/subscribe"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// templateMarkers stay from the untouched template: if they survive the edit,
// the config is not filled in yet and we say so loudly.
var templateMarkers = []string{"203.0.113.10"}

// runEditor opens path in $VISUAL/$EDITOR (vi as last resort) and waits.
func runEditor(path string) error {
	editor := firstNonEmpty(os.Getenv("VISUAL"), os.Getenv("EDITOR"), "vi")
	cmd := exec.Command(editor, path)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("редактор %q: %v — отредактируй файл вручную: %s", editor, err, path)
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// configCmd is the `kgate config` group: create/view/path/edit/lint.
// template — встроенный yaml-шаблон (main.go embed, ADR-0006: payload
// переедет в модуль на фазе 3).
func configCmd(template []byte) *cobra.Command {
	cfg := &cobra.Command{
		Use:   "config",
		Short: "работа с yaml-конфигом (create/view/path/edit/lint)",
		Long: `Конфиг по дефолтному пути: ~/.kgate/kgate.yaml (переопределяется -c и $KGATE_CONFIG).

  kgate config create — создать конфиг из встроенного шаблона и открыть редактор
  kgate config view   — показать текущий конфиг
  kgate config path   — напечатать путь к конфигу
  kgate config edit   — открыть конфиг в редакторе
  kgate config lint   — roundtrip-проверка рендера (потерянные/изменённые поля)`,
	}
	create := &cobra.Command{
		Use:   "create",
		Short: "создать конфиг из шаблона по дефолтному пути и открыть редактор",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("config") {
				cfgPath = canonicalCfgPath() // fresh setups target the canonical path, never the CWD
			}
			if cfgPath == "" {
				cfgPath = defaultCfgPath()
			}
			if _, err := os.Stat(cfgPath); err == nil {
				return fmt.Errorf("конфиг уже существует: %s — правь через `kgate config edit`", cfgPath)
			}
			if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(cfgPath, template, 0o600); err != nil {
				return err
			}
			fmt.Println("создан:", cfgPath)
			if err := runEditor(cfgPath); err != nil {
				fmt.Println("WARN:", err)
			}
			b, _ := os.ReadFile(cfgPath)
			var stale []string
			for _, m := range templateMarkers {
				if strings.Contains(string(b), m) {
					stale = append(stale, m)
				}
			}
			if len(stale) > 0 {
				fmt.Printf("ВНИМАНИЕ: в конфиге остались шаблонные значения (%s) — замени их реальными\n",
					strings.Join(stale, ", "))
			}
			fmt.Printf("конфиг готов: %s\nдальше: kgate deploy\n", cfgPath)
			return nil
		},
	}
	view := &cobra.Command{
		Use:   "view",
		Short: "показать содержимое конфига (subscription.url — маскированно)",
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := os.ReadFile(cfgPath)
			if err != nil {
				return fmt.Errorf("конфига нет (%s) — создай: kgate config create", cfgPath)
			}
			// KGATE/P36: config view — stdout-путь, а в yaml живёт
			// subscription.url с токеном фида. Печать — с маскированием;
			// раз маскировать нечем (складка/flow в нечитаемом yaml) —
			// громкая подавка, не токен наружу.
			b, err = maskFeedURLInConfig(b)
			if err != nil {
				return err
			}
			fmt.Println(string(b))
			return nil
		},
	}
	path := &cobra.Command{
		Use:   "path",
		Short: "напечатать путь к конфигу",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(cfgPath)
		},
	}
	edit := &cobra.Command{
		Use:   "edit",
		Short: "открыть конфиг в редакторе ($VISUAL/$EDITOR)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := os.Stat(cfgPath); err != nil {
				return fmt.Errorf("конфига нет (%s) — создай: kgate config create", cfgPath)
			}
			return runEditor(cfgPath)
		},
	}
	// config lint — roundtrip-гарантия рендера (wishlist №3, тикет 68a885ef
	// п.3): рендер дважды терял декларации молча (detour — DNS мимо туннеля;
	// mtu — откат на 1500). lint исполняет прод-конвейер рендера офлайн и
	// репортит каждое поле декларации, не доехавшее до конфига движка, и
	// каждый лист скелета, потерянный rebuild-степами.
	lintSkeletonPath := ""
	lintJSON := false
	lint := &cobra.Command{
		Use:   "lint",
		Short: "roundtrip-проверка рендера: yaml → конфиг движка, репорт потерянных/изменённых полей",
		Long: `Roundtrip-гарантия рендера (класс молчаливых потерь detour/mtu).

parse текущего yaml → тот же рендер, что у тика демона на роутере
(блоклист-аугмент + генерация + dns-инвариант) → diff → репорт:
  ПОТЕРЯНО — поле декларации не доехало до конфига движка (или лист
             скелета снёс rebuild-степ);
  ИЗМЕНЕНО — доехало, но со значением, отличным от декларации/скелета.

Проверяются поля декларации, за которые отвечает рендер: tun.mtu,
dns.upstreams[] (server/port/sni/spki/detour), dns.blocklist.domains;
остальное — обход листьев скелета вне зон собственности рендера
(outbounds, experimental, …). Матрица tun — синтетический lint-сегмент:
политики устройств/сегментов требуют живой таблицы ndm и проверяются
демоном на роутере.

Скелет (вход рендера):
  --skeleton <path>          — явный путь (напр. копия /opt/etc/sing-box/config.json);
  иначе daemon.singbox_config с диска — на роутере это живой конфиг;
  на ноутбуке скопируй живой конфиг: ssh router 'cat /opt/etc/sing-box/config.json' > /tmp/config.json.

Код возврата 1 = есть находки (годится в CI/пре-деплой-проверку).`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			c := load()
			if err := c.Validate(); err != nil {
				return fmt.Errorf("конфиг %s не прошёл валидацию — lint отклонён: %v", cfgPath, err)
			}
			skel, src, err := lintSkeletonBytes(c, lintSkeletonPath)
			if err != nil {
				return err
			}
			bridgeHost, bridgeErr := c.DNSBridgeHost()
			if bridgeErr != nil {
				bridgeHost = "" // fail-closed рендера скажет сам, если детур-режим требует мост
			}
			rep, err := daemon.LintRender(daemon.LintInput{
				Skeleton: skel,
				// ЭФФЕКТИВНОЕ множество (декларация + ноги dns.fallback):
				// демон рендерит dns-блок из него (healthyDNSUpstreams), и
				// lint обязан предсказывать рендер демона ЦЕЛИКОМ — дефект
				// 23.12 (dot_direct → detour:"direct" → FATAL старта движка)
				// жил именно в ноге, которой lint декларации не видел.
				Upstreams:         c.DNS.EffectiveUpstreams(),
				MTU:               c.Tun.MTU,
				BlocklistDomains:  c.DNS.Blocklist.Domains,
				BlocklistDeclared: c.DNS.Blocklist.Declared(),
				BridgeHost:        bridgeHost,
				PrivateThrows:     c.Tun.PrivateThrows, // route-loop leg: покрытие throw-декларации
			})
			if err != nil {
				return fmt.Errorf("config lint: %v", err)
			}
			rep.Skeleton = src
			if lintJSON {
				b, jerr := json.MarshalIndent(rep, "", "  ")
				if jerr != nil {
					return fmt.Errorf("config lint: json: %v", jerr)
				}
				fmt.Println(string(b))
			} else {
				fmt.Printf("скелет: %s\n%s\n", src, rep.Note)
				fmt.Printf("проверено: деклараций %d, листьев скелета %d\n", rep.Checked, rep.Leaves)
				if len(rep.Findings) == 0 {
					fmt.Println("OK: потерь/изменений не найдено")
				}
				for _, f := range rep.Findings {
					fmt.Printf("%s  %s\n    %s\n", lintKindLabel(f.Kind), f.Path, f.Detail)
				}
			}
			if len(rep.Findings) > 0 {
				return fmt.Errorf("config lint: %d находок (потеряно/изменено) — рендер не гарантирован", len(rep.Findings))
			}
			return nil
		},
	}
	lint.Flags().StringVar(&lintSkeletonPath, "skeleton", "", "путь к config.json движка (скелет рендера; дефолт: daemon.singbox_config с диска)")
	lint.Flags().BoolVar(&lintJSON, "json", false, "репорт в JSON (для скриптов/CI)")
	for _, c := range []*cobra.Command{create, view, path, edit, lint} {
		cfg.AddCommand(c)
	}
	return cfg
}

// lintSkeletonBytes — вход рендера lint: явный --skeleton, иначе путь
// daemon.singbox_config с диска (на роутере это живой конфиг). На ноутбуке
// файла нет — громкая подсказка вместо молчаливой подмены скелета.
func lintSkeletonBytes(c *model.Config, flagPath string) ([]byte, string, error) {
	path := flagPath
	if path == "" {
		path = c.Daemon.SingBoxConfig
	}
	if path == "" {
		return nil, "", fmt.Errorf("скелет рендера не найден: ни --skeleton, ни daemon.singbox_config в конфиге — укажи путь к config.json движка")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("скелет %s не читается (%v) — на ноутбуке скопируй живой конфиг с роутера: ssh <router> 'cat /opt/etc/sing-box/config.json' > /tmp/config.json и передай --skeleton /tmp/config.json", path, err)
	}
	return b, path, nil
}

// lintKindLabel — человекочитаемая метка находки.
func lintKindLabel(kind string) string {
	if kind == "lost" {
		return "ПОТЕРЯНО"
	}
	return "ИЗМЕНЕНО"
}

// maskFeedURLInConfig — маскирование subscription.url в дампе конфига для
// `kgate config view` (KGATE/P36). Значение берётся из yaml (основной
// путь); нечитаемый yaml — строчный скаут блока subscription (view —
// разово и диагностика битого конфига, но токен наружу пустить нельзя).
// Найдено значение, но оно не литерал в тексте (складка/экранирование) —
// fail-closed: печать подавлена с честной причиной.
func maskFeedURLInConfig(b []byte) ([]byte, error) {
	feedURL, err := configFeedURL(b)
	if err != nil {
		return nil, err
	}
	if feedURL == "" {
		return b, nil
	}
	masked, found := subscribe.MaskURLInText(b, feedURL)
	if !found {
		return nil, fmt.Errorf("config view: значение subscription.url (%s) не встречается в файле буквально (складка/экранирование yaml) — печать подавлена, токен наружу не пустим; сам файл покажет kgate config path", subscribe.MaskedURL(feedURL))
	}
	return masked, nil
}

// configFeedURL — значение subscription.url из текста конфига.
func configFeedURL(b []byte) (string, error) {
	var doc struct {
		Subscription struct {
			URL string `yaml:"url"`
		} `yaml:"subscription"`
	}
	if yaml.Unmarshal(b, &doc) == nil {
		return doc.Subscription.URL, nil
	}
	return guessSubscriptionURL(b)
}

// guessSubscriptionURL — строчный скаут для НЕЧИТАЕМОГО yaml: block-scalar
// (|/>) и inline-flow формы subscription-блока дают громкую подавку
// печати (маскировать нечем), остальное — значение url:-строки блока.
func guessSubscriptionURL(b []byte) (string, error) {
	lines := strings.Split(string(b), "\n")
	for i, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		key, rest, hasColon := strings.Cut(trimmed, ":")
		if !hasColon || strings.TrimSpace(key) != "subscription" {
			continue
		}
		rest = strings.TrimSpace(rest)
		if rest == "" {
			// блок: ищем url: на строках с бо́льшим отступом, до дедента
			baseIndent := len(ln) - len(strings.TrimLeft(ln, " \t"))
			for _, sub := range lines[i+1:] {
				st := strings.TrimSpace(sub)
				if st == "" || strings.HasPrefix(st, "#") {
					continue
				}
				indent := len(sub) - len(strings.TrimLeft(sub, " \t"))
				if indent <= baseIndent {
					break // блок subscription закончился
				}
				k, v, ok := strings.Cut(st, ":")
				if !ok || strings.TrimSpace(k) != "url" {
					continue
				}
				v = strings.TrimSpace(v)
				if v == "" || strings.HasPrefix(v, "|") || strings.HasPrefix(v, ">") {
					return "", fmt.Errorf("config view: subscription.url записан блоковой складкой — замаскировать строчно нечем, печать подавлена (файл: kgate config path)")
				}
				return strings.Trim(strings.Trim(v, `"`), `'`), nil
			}
			continue
		}
		if strings.HasPrefix(rest, "{") {
			return "", fmt.Errorf("config view: subscription задан inline-flow в нечитаемом yaml — маскировать нечем, печать подавлена (файл: kgate config path)")
		}
		// subscription: <значение> — скаляр вместо блока (битый yaml тут и так);
		// url-ключа нет
		continue
	}
	return "", nil
}
