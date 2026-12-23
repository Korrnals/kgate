package subscribe

// converge — конвергенция поколения фида (архком 23.12, протокол acf5144d п.7 /
// позиция PA b587fe0d item 7 / приёмка Security 5ead0d7f п.7). Корень
// инцидента полуротации 23.12 (49da1872, 97c7481b): один GET без проверки
// целостности превращает применение в «лотерею фронтов» — CDN-edge может отдать
// закэшированный СТАРЫЙ конверт при живом новом (или наоборот), клиент
// применяет непохожее поколение и получает час 404-шторма на auth-отказе.
//
// ЭВРИСТИКА БЕЗ провайдера (п.7: блокер «нужен field-map» опровергнут):
// конвергенция считается по СЫРЫМ БАЙТАМ выдачи, не по семантике полей.
// generation-fp = sha256(raw body) + длина — это НЕ конкурирует с
// провайдерским fp-каноном (sha256(password после «:»), 21965ddc): тот
// остаётся CR-071 proposal с условием возврата, этот — целостность доставки.
//
// Протокол: два GET с интервалом 15–30с; тела байт-равны → применять;
// разошлись → НЕ применять (громкая ошибка расхождения; планирование
// повторных пар и статус — ответственность вызывающего: демон считает
// пары с backoff ≤3 и пишет feed=divergent в состояние, CLI просто
// отказывает). Чurn-guard ≤1 double-fetch на refresh-цикл и пол цикла
// реализованы у планировщика (internal/daemon), не здесь.
//
// Инварианты (Security 5ead0d7f): НЕТ retry-until-stable (расхождение —
// вердикт, а не повод долбить выдачу); капы нагрузки остаются; тексты ошибок
// не несут ни URL, ни тело — только хэши.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Интервал двух проб поколения. var-сеams (тесты/демон подменяют без
// реальных 15–30с пауз); прод-значение — ратифицировано архкомом 23.12.
const (
	PairGapMin = 15 * time.Second
	PairGapMax = 30 * time.Second
)

// PairGapFn — выбор интервала между пробами (равномерно PairGapMin..PairGapMax;
// джиттер против синхронного флота клиентов на одной выдаче). Seam тестов.
var PairGapFn = func() time.Duration {
	return PairGapMin + time.Duration(rand.Float64()*float64(PairGapMax-PairGapMin))
}

// PairSleepFn — пауза между пробами. Seam тестов (ноль).
var PairSleepFn = time.Sleep

// GenerationFp — отпечаток ПОКОЛЕНИЯ фида: sha256 сырого тела + длина.
// Длина входит в отпечаток против pathological-коллизий и делает fp
// читаемым в логах/state («<sha>:<bytes>»). Считается по СЫРЫМ байтам ДО
// парсинга: расхождение фронтов видно даже когда оба тела формально
// валидны (поле-map не нужен).
func GenerationFp(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]) + ":" + strconv.Itoa(len(body))
}

// FeedDivergedError — две пробы одного фида за интервал конвергенции дали
// РАЗНЫЕ байты. Это НЕ транспортная ошибка и НЕ повод ретрая: вердикт
// «выдача не сошлась» (49da1872 — не рефетчить вслепую).
type FeedDivergedError struct {
	FPFirst, FPSecond string
	Gap               time.Duration
}

func (e *FeedDivergedError) Error() string {
	return fmt.Sprintf("выдача фида не сошлась: пробы за %v дали поколения %s ≠ %s — подозревай ротацию у провайдера; ПОКОЛЕНИЕ НЕ применено, старое остаётся активным (повторные пары — с backoff, не вслепую)",
		e.Gap, e.FPFirst, e.FPSecond)
}

// IsDiverged — различимость вердикта расхождения вне пакета (ошибки
// планировщика демона идут через строковое поле handoff).
func IsDiverged(err error) bool {
	var de *FeedDivergedError
	return errors.As(err, &de)
}

// ConvergeWith — фид как ДВЕ пробы поверх поданного fetch-ера (протокол
// п.7): равны → тело первой (совпавшее поколение); разошлись →
// *FeedDivergedError и НИКАКОГО тела — применить расходящееся окно
// невозможно по построению. Ошибка любой из проб наружу как ошибка
// (прерванный цикл, не вердикт). Демон подаёт свой одиночный фетчер
// (таймаут/транспорт/ca-bundle), CLI — FetchWithClient.
//
// Локальный путь (без «://», оператор поручился за файл — Fetch) НЕ
// спаривается: файл не меняется между пробами, пауза была бы чистым
// ожиданием; fp считается, конвергенция тривиальна.
func ConvergeWith(locator string, do func() ([]byte, error)) ([]byte, error) {
	first, err := do()
	if err != nil {
		return nil, err
	}
	if !strings.Contains(locator, "://") {
		return first, nil
	}
	gap := PairGapFn()
	PairSleepFn(gap)
	second, err := do()
	if err != nil {
		return nil, err
	}
	fp1, fp2 := GenerationFp(first), GenerationFp(second)
	if fp1 != fp2 {
		return nil, &FeedDivergedError{FPFirst: fp1, FPSecond: fp2, Gap: gap}
	}
	return first, nil
}

// FetchConverged — ConvergeWith поверх стандартного клиента подписки.
func FetchConverged(urlStr string, client *http.Client) ([]byte, error) {
	return ConvergeWith(urlStr, func() ([]byte, error) { return FetchWithClient(urlStr, client) })
}

// AccountFps — ДВА отпечатка учётки для RU-протокола готовой выдачи
// (урок 97c7481b: двухфазная выдача secretes, ready-верб несёт пару fp):
//   - bare = sha256(password-часть после первого «:» в userinfo)[:12] —
//     провайдерский канон (21965ddc: «user:pw», хэшируется часть после
//     двоеточия; имена query-параметров семантики не доказывают);
//   - auth = sha256(полный userinfo «user:pw»)[:12].
//
// Формат [:12] — как у провайдера в ready-вербе. Однотокенный userinfo
// (без «:») даёт одинаковые fp — честная деградация канона, не ошибка.
// «user:pw» и «user%3Apw» дают ОДНУ И ТУ ЖЕ пару fp (pre-decode до split —
// board 25aba655 п.2): ready-верб сверяется с материалонезависимым
// форматом URI, который kgate сам пишет в ru-exit. base64-файл учётки
// декодируется (тот же путь, что Parse для списков).
// Возвращает ПУСТЫЕ fp и ошибку на неразбираемом входе — сверка обязана
// быть честной, нулевой хэш «совпал бы» с пустым ожиданием.
func AccountFps(raw string) (bare, auth string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("учётка пуста — сверка fp невозможна")
	}
	if dec, derr := base64.StdEncoding.DecodeString(s); derr == nil && strings.Contains(string(dec), "://") {
		s = strings.TrimSpace(string(dec))
	} else if dec, derr := base64.RawStdEncoding.DecodeString(s); derr == nil && strings.Contains(string(dec), "://") {
		s = strings.TrimSpace(string(dec))
	}
	if !strings.Contains(s, "://") {
		return "", "", fmt.Errorf("учётка не разбирается: ни URI, ни base64 URI")
	}
	u, perr := url.Parse(s)
	if perr != nil || u.User == nil {
		return "", "", fmt.Errorf("учётка: userinfo не найден (URI без creds?)")
	}
	// ДЕКОДИРОВАННЫЙ userinfo: String() переэкранирует (@→%40), а провайдер
	// считает канон по реальному паролю — то, что sing-box шлёт на auth.
	user := u.User.Username()
	pass, hasPass := u.User.Password()
	if !hasPass {
		// %3A-кодированное двоеточие: Go делит userinfo по ЛИТЕРАЛЬНОМУ «:»
		// ДО unescape — в формате, который сам kgate пишет в ru-exit
		// («abyss_ru%3Apw@…»), двоеточие внутри закодированного токена
		// разделителем не становится: hasPass=false, и прежний путь давал
		// bare==auth=sha256(decoded userinfo), отвергая каноническую пару
		// провайдера на позитивном --expect-fp (board 25aba655 п.2 /
		// 81a8ce16). Канон (21965ddc) определён по ДЕКОДИРОВАННОМУ userinfo —
		// после decode доискиваемся первого «:» в Username() (он уже
		// раз(unescaped)). Литеральный «:» сохраняет приоритет: ветка трогает
		// только случай hasPass=false, смешанная форма «u%3Av:pw» остаётся
		// разобранной по литеральному разделителю — как это делает и
		// sing-box при auth.
		if i := strings.Index(user, ":"); i >= 0 {
			pass, hasPass = user[i+1:], true
			user = user[:i]
		}
	}
	fp12 := func(part string) string {
		sum := sha256.Sum256([]byte(part))
		return hex.EncodeToString(sum[:])[:12]
	}
	if hasPass {
		// Go делит userinfo по ПЕРВОМУ «:» — тот же канон, что «после
		// двоеточия» у провайдера (21965ddc)
		return fp12(pass), fp12(user + ":" + pass), nil
	}
	return fp12(user), fp12(user), nil
}
