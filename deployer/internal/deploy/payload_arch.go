// payload_arch.go — H6 (волна H, срез v1.19.8): гейт «архитектура цели vs
// встроенный payload» для роутер-лега kgate deploy/reinstall.
//
// Полевой провал KN-1810 (отчёт 30.12): штатный `kgate deploy` с релизного
// бинаря нёс arm64-payload на mipsel-роутер — класс INC-1712 (mipsle↔arm64
// путаница артефактов), который на Ultra снял стек и оставил LAN без сети.
// Селектора payload в одном бинаре нет by construction: deployer embed-ит
// ОДИН payload.tgz (deploy_real.go), а Makefile `payload-mipsel` кладёт
// mipsle-бинарь в ТОТ ЖЕ слот-имя kgate-arm64 (INC-1712-гигиена 17.12) —
// значит имя члена тарa не истина, и архитектура читается из ELF-заголовков
// payload на живом пути, ДО первой передачи.
//
// Решение (минимальный честный мост, без осечки):
//   - deploy: Preflight уже читает arch цели («arch: <uname -m>») — тот же
//     вывод сверяется с ELF payload; несовпадение/неизвестная arch =
//     r.fatal ДО стадии Files() (роутер не тронут);
//   - reinstall: тот же verdict отдельным read-only шагом перед staging
//     (g8) — зелёная фаза остаётся без разрушений;
//   - mipsle-роутер получает громкую инструкцию легального канала: opkg ipk
//     из ассетов релиза/фида (sha по checksums-sha256.txt) и `kgate update`
//     (сам читает ipk-канал с v1.19.8, internal/update H6), либо сборку
//     деплойера с mipsle-payload: `make build-mipsel`.
//
// Полное решение (mipsle-payload в релизном embed) ИСПОЛНЕНО L6 (v1.19.8):
// второй embed-слот payload-mipsel.tgz под тегом kgate_real_payload_mipsel
// (deploy_real_mipsel.go), выбор ветки по arch цели — payload_select.go;
// этот гейт остаётся стражем выбранной ветки.
package deploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"kgate/internal/policy"
)

// payloadArchGateMembers — члены payload, чей ELF заголовок обязан
// соответствовать архитектуре цели: слот бинаря kgate и движок sing-box.
var payloadArchGateMembers = []string{"kgate-arm64", "sing-box"}

// elfArchFromHeader определяет архитектуру по 20-байтному ELF-заголовку:
// e_ident[EI_CLASS] (байт 4), EI_DATA (5, обязана little-endian), e_machine
// (18-19 LE). Совпадает с od-гейтами Makefile/`scripts/build-ipk.sh`
// (aarch64 = class64+EM_AARCH64 183; mipsle = class32+EM_MIPS 8) — инвентарь
// поддерживаемых артефактов, не произвол: big-endian/mips64/riscv в матрице
// нет (docs/admin/requirements.md).
func elfArchFromHeader(h []byte) (string, error) {
	if len(h) < 20 {
		return "", fmt.Errorf("член payload короче ELF-заголовка (%d байт)", len(h))
	}
	if string(h[0:4]) != "\x7fELF" {
		return "", fmt.Errorf("член payload — не ELF (magic %q)", h[0:4])
	}
	if h[5] != 1 {
		return "", errors.New("ELF не little-endian (mipsle-линия — LE; BE-машин в матрице нет)")
	}
	machine := binary.LittleEndian.Uint16(h[18:20])
	switch {
	case h[4] == 2 && machine == 183:
		return "aarch64", nil
	case h[4] == 1 && machine == 8:
		return "mipsle", nil
	default:
		return "", fmt.Errorf("поддержка не заявлена: ELF class=%d e_machine=%d", h[4], machine)
	}
}

// payloadELFArchs читает архитектуры бинарных членов payload (tar.gz).
// kgate-arm64 ОБЯЗАН присутствовать (payload без него битый); sing-box —
// проверяется, если есть (payload-mipsel/common несёт оба; минимальные
// фикстурные payload'ы без движка не блокируются).
func payloadELFArchs(payload []byte) (map[string]string, error) {
	gz, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("payload не читается как tar.gz: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("чтение payload-тара: %w", err)
		}
		// H11 (поле 31.12, Netcraze): матчинг идёт по filepath.Base, а в живом
		// payload-таре есть КАТАЛОГ root/opt/etc/sing-box/ — его base тоже
		// «sing-box», данных нет → io.ReadFull возвращает EOF, и гейт вешался
		// на собственном валидном payload («член sing-box: чтение ELF-заголовка:
		// EOF»). Синтетические фикстуры тестов были плоскими — дефект жил только
		// на реальных тарах. Страж: смотрим РЕГУЛЯРНЫЕ entry; каталоги/симлинки/
		// прочее пропускаем.
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := filepath.Base(h.Name)
		if name != "kgate-arm64" && name != "sing-box" {
			continue
		}
		if _, seen := out[name]; seen {
			continue // первая regular-запись выигрывает (двойников в матрице нет)
		}
		hdr := make([]byte, 20)
		if _, err := io.ReadFull(tr, hdr); err != nil {
			return nil, fmt.Errorf("член %s: чтение ELF-заголовка: %w", name, err)
		}
		a, err := elfArchFromHeader(hdr)
		if err != nil {
			return nil, fmt.Errorf("член %s: %w", name, err)
		}
		out[name] = a
		if len(out) == len(payloadArchGateMembers) {
			break // оба искомых члена прочитаны — за каталогами не гонимся
		}
	}
	if _, ok := out["kgate-arm64"]; !ok {
		return nil, errors.New("в payload нет члена kgate-arm64 (битый payload)")
	}
	return out, nil
}

// routerArchFromOutput вытаскивает uname -m из вывода пробы: строка
// «arch: <X>» (preflight-deploy) или голая строка-uname (reinstall-шаг).
// ANSI-шум прошивки срезается, как в остальных читателях роутерного вывода.
func routerArchFromOutput(out string) string {
	for _, l := range strings.Split(policy.StripANSI(out), "\n") {
		l = strings.TrimSpace(l)
		if rest, ok := strings.CutPrefix(l, "arch:"); ok {
			return strings.TrimSpace(rest)
		}
		switch l {
		case "aarch64", "arm64", "mips", "mipsel", "mipsle":
			return l
		}
	}
	return ""
}

// mapRouterArch связывает uname -m с ожидаемой архитектурой payload. mips*/
// mipsel → mipsle: матрица собирает только softfloat-LE (MT7621 KN-1810);
// BE-модификации того же класса не поддерживаются (в выводе отказа — что
// uname не резолвится в поддерживаемый payload).
func mapRouterArch(uname string) string {
	switch uname {
	case "aarch64", "arm64":
		return "aarch64"
	case "mips", "mipsel", "mipsle":
		return "mipsle"
	default:
		return ""
	}
}

// mipselChannelAdvice — громкая инструкция легального канала для mipsel-роутера
// (тот же текст — в отказе install.sh; прецедент fail-loud KN-1810).
const mipselChannelAdvice = "штатный канал mipsel (KN-1810): opkg install kgate_<ver>-mipsel-1_mipsel-3.4.ipk — ассет есть в файлах релиза и в opkg-фиде, sha по checksums-sha256.txt; с v1.19.8 `kgate update` на роутере сам выбирает ipk; " +
	"деплойер с mipsle-payload: make build-mipsel (payload-mipsel embed). Пуш arm64-payload на mipsel запрещён — класс INC-1712 (двигатель не стартует, стек падает вместе с сетью)"

// payloadArchMismatch вердикт H6: «архитектура цели из вывода пробы vs
// встроенный payload». nil — сверка пройдена; иначе — готовый текст
// громкого отказа (nil = payload подходит, НЕ «не проверено»). Прежняя
// сигнатура (главный слот Payload) сохранена обёрткой над
// payloadArchMismatchFor — пины H6 не ослаблены (L6, v1.19.8).
func payloadArchMismatch(probeOut string) error {
	return payloadArchMismatchFor(Payload, probeOut)
}

// payloadArchMismatchFor — вердикт H6 над КОНКРЕТНЫМИ байтами payload
// (L6: селектор payload_select.go отдаёт ветку, выбранную под цель;
// двухветочный бинарь сверяет выбранную ветку, а не «главный слот»).
// Тот же страж, те же тексты отказа: селекция не снимает гейт — она сужает
// его адрес до байтов, которые реально поедут на роутер.
func payloadArchMismatchFor(payload []byte, probeOut string) error {
	uname := routerArchFromOutput(probeOut)
	if uname == "" {
		return errors.New("архитектура роутера не прочитана из пробы (нет строки «arch: <uname -m>»/сбой транспорта) — передача payload ОТМЕНЕНА до первой мутации (гейт H6; fail-loud: вслепую сверять payload нельзя)")
	}
	want := mapRouterArch(uname)
	if want == "" {
		return fmt.Errorf("архитектура роутера %q вне матрицы поддержки (aarch64 / mipsel по uname mips*) — payload не подходит ни под одну собираемую ветку; передача ОТМЕНЕНА", uname)
	}
	archs, err := payloadELFArchs(payload)
	if err != nil {
		return fmt.Errorf("архитектура встроенного payload не читается (%w) — передача ОТМЕНЕНА (fail-loud, H6)", err)
	}
	for _, m := range payloadArchGateMembers {
		if a, ok := archs[m]; ok && a != want {
			base := fmt.Errorf("роутер %s (uname: %s), встроенный payload: член %s — %s; push ОТМЕНЁН до первой мутации (гейт H6, класс INC-1712)", want, uname, m, a)
			if want == "mipsle" {
				return fmt.Errorf("%w — %s", base, mipselChannelAdvice)
			}
			return fmt.Errorf("%w — payload собран веткой payload-mipsel (mipsle в слоте kgate-arm64); для aarch64 собирай деплойер с arm64-payload: make payload (или бери релизный бинарь)", base)
		}
	}
	return nil
}
