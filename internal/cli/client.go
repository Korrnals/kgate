package cli

// client.go — CLI-хелперы роутерной поверхности (перенос из main.go, волна F
// Phase 2, ADR-0006 п.3): ru/dns/man-обвязка mTLS-клиента. Пакет НЕ
// импортирует internal/deploy — гейт приёмки фазы 2.

import (
	"fmt"
	"net"
	"os"
	"strings"

	"kgate/internal/model"
	"kgate/internal/subscribe"
)

func stdoutIsTTY() bool {
	st, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

// readRUAccount читает учётку из локального файла. Пустой путь — учётка не передана
// (демон возьмёт уже записанную). Содержимое не печатается.
func readRUAccount(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("не прочитал файл учётки: %w", err)
	}
	return string(b), nil
}

// validateDNSHostPin — ранняя валидация пина на CLI-границе (тот же барьер,
// что повторит демон: hostname-токен + IPv4-литерал). Ошибка ДО mTLS-вызова —
// роутер не дёргается зря.
func validateDNSHostPin(host, ip string) error {
	if !model.ValidEntryToken(host) {
		return fmt.Errorf("%q — не hostname-токен (буквы/цифры/./-, ≤253)", host)
	}
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil || p.To4() == nil {
		return fmt.Errorf("%q — не IPv4-литерал: dns.hosts несёт IPv4 (ndm-верб ip host)", ip)
	}
	return nil
}

// checkRUExpectFp — сверка учётки с парой fp из ready-верба провайдера до
// ЛЮБОЙ записи (--expect-fp <bare>,<auth>; урок 97c7481b: двухфазная выдача
// секретов, применять только после формального ready-верба с ДВУМЯ fp —
// bare-password fp И auth fp). Несовпадение = отказ ДО RUApply: роутер и
// учётка на нём не тронуты (reject-до-записи, Security 5ead0d7f). В тексте
// ошибки только хэши и имена — учётка не печатается.
func checkRUExpectFp(uri, expect string) error {
	want := strings.Split(expect, ",")
	if len(want) != 2 || strings.TrimSpace(want[0]) == "" || strings.TrimSpace(want[1]) == "" {
		return fmt.Errorf("--expect-fp ждёт ДВА fp через запятую (bare,auth) из ready-верба провайдера — получено %q", expect)
	}
	bare, auth, err := subscribe.AccountFps(uri)
	if err != nil {
		return fmt.Errorf("учётка для сверки fp: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(want[0]), bare) || !strings.EqualFold(strings.TrimSpace(want[1]), auth) {
		return fmt.Errorf("отказ ДО записи: fp учётки (%s,%s) НЕ совпали с ожиданием из ready-верба (%s,%s) — материал не выдан/полуротация/чужая учётка; роутер не тронут",
			bare, auth, strings.TrimSpace(want[0]), strings.TrimSpace(want[1]))
	}
	fmt.Printf("expect-fp сошёлся: bare=%s auth=%s — применяю\n", bare, auth)
	return nil
}
