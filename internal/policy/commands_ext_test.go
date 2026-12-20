package policy_test

// Каскад волна-4: пин эквивалентности чарсета команд-генераторов канону.
// checkToken (package policy) недоступен извне — пин идёт через экспортную
// поверхность BindSegmentCmd, чей сегмент проходит ровно через checkToken.
// Внешний test-пакет легален: model импортирует policy, но не policy_test —
// цикла нет; внутренний test-пакет policy импортировать model не может.

import (
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// TestCheckToken_MatchesCanon — 3 вектора на эквивалентность
// checkToken ≡ model.NdmVerbTokenOK: валидный токен (точка в чарсете
// допустима — ndm-сегменты вида Home.wifi проходят), \r-вектор (reject
// каноном — прежний собственный чарсет checkToken БЕЗ \r пропускал бы его:
// найденный волной-4 дрейф, третий барьер семейства), sh-живой «;».
func TestCheckToken_MatchesCanon(t *testing.T) {
	for _, s := range []string{"Home.wifi", "a\rb", "a;reboot"} {
		_, err := policy.BindSegmentCmd(s, "ok-name")
		if (err == nil) != model.NdmVerbTokenOK(s) {
			t.Fatalf("checkToken(%q) вердикт %v, канон model.NdmVerbTokenOK = %v — чарсеты разошлись", s, err == nil, model.NdmVerbTokenOK(s))
		}
	}
}
