package daemon

import (
	"testing"

	"kgate/internal/subscribe"
)

// TestRUFailover_ExitTagMatchesSubscribeManagedTag — пин канонического тега
// ru-exit против единственного источника строки subscribe.RuntimeTagRUExit
// (нога D v1.18.9, тикет c8b3d94a: managed-классификация kgate-рендера в
// passthrough деплоя подписочного дома). Зеркало пина interim-цели
// (TestRUFailover_InterimTagMatchesSubscribeSelector): демон рендерит
// outbound под ruExitTag (augmentRUExitOutbound — единственный эмиттер),
// deploy-путь классифицирует тот же тег как managed по константе subscribe —
// расхождение строк = managed-гейт перестаёт узнавать собственный рендер
// демона (регрессия самострела f1e759e8: fail-loud «расхождение версий» на
// перепиненном фронте) молча. Константа subscribe экспортная, поэтому пин
// компилец-эквивалентен алиасу fallbackOutbound = subscribe.RuntimeTagFallback.
func TestRUFailover_ExitTagMatchesSubscribeManagedTag(t *testing.T) {
	if ruExitTag != subscribe.RuntimeTagRUExit {
		t.Fatalf("ruExitTag = %q — расхождение с subscribe.RuntimeTagRUExit (%q) молча ломает managed-классификацию passthrough: деплой снова роняет на собственном рендере демона (самострел f1e759e8)",
			ruExitTag, subscribe.RuntimeTagRUExit)
	}
}
