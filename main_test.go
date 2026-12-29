// Тест реестра роутерных заглушек (волна F Phase 3). Проверяет, что
// глаголы-заглушки перечислены в этом пакете полностью, зарегистрированы
// в дереве команд root-бинаря и дают громкий отказ с направлением;
// мутация (убрать глагол из таблицы / смягчить отказ) красит тест.
package main

import (
	"strings"
	"testing"
)

// wantDeployVerbs — реестр: ровно эти восемь глаголов деплой-семьи
// представлены заглушками (порядок не важен, состав — важен).
var wantDeployVerbs = map[string]string{
	"deploy":    "apply",
	"setup":     "",
	"destroy":   "undeploy",
	"purge":     "uninstall",
	"reinstall": "",
	"subscribe": "",
	"rollback":  "",
	"certs":     "",
}

func TestRouterStubRegistry_C19F3(t *testing.T) {
	if len(deployFamily) != len(wantDeployVerbs) {
		t.Fatalf("реестр заглушек: %d записей, хочу %d", len(deployFamily), len(wantDeployVerbs))
	}
	root := buildRoot()
	seen := map[string]string{}
	for _, v := range deployFamily {
		seen[v.use] = v.aliases
		cmd, _, err := root.Find([]string{v.use})
		if err != nil || cmd == nil || cmd.Name() != v.use {
			t.Errorf("глагол %q не зарегистрирован в дереве root", v.use)
			continue
		}
		if cmd.RunE == nil {
			t.Errorf("заглушка %q без RunE — молчаливый no-op вместо громкого отказа", v.use)
			continue
		}
		cmd.SetOut(&strings.Builder{})
		cmd.SetErr(&strings.Builder{})
		err = cmd.RunE(cmd, nil)
		if err == nil {
			t.Errorf("заглушка %q вернула nil — отказ пропал", v.use)
			continue
		}
		// D10/R16 (coupling с текстом main.go): релизное имя бинаря —
		// kgate (.goreleaser.yaml builds id=kgate, binary: kgate);
		// «kgate-deployer» — не релизное имя, отказ обязан направлять
		// в него, а не в несуществующий артефакт. Вторая нога пина
		// держит возврат к старому тексту (substring «kgate» внутри
		// «kgate-deployer» иначе проходил бы зелёным).
		if !strings.Contains(err.Error(), "бинарем kgate") || strings.Contains(err.Error(), "kgate-deployer") {
			t.Errorf("отказ %q не направляет в релизный бинарь kgate (модуль ./deployer): %v", v.use, err)
		}
		if !cmd.SilenceUsage {
			t.Errorf("заглушка %q печатает usage поверх отказа (SilenceUsage=false)", v.use)
		}
	}
	for use, alias := range wantDeployVerbs {
		if got, ok := seen[use]; !ok {
			t.Errorf("глагол %q отсутствует в таблице deployFamily", use)
		} else if got != alias {
			t.Errorf("алиас %q: %q, хочу %q", use, got, alias)
		}
		if alias != "" {
			cmd, _, err := root.Find([]string{alias})
			if err != nil || cmd == nil || cmd.Name() != use {
				t.Errorf("алиас %q не резолвится в заглушку %q", alias, use)
			}
		}
	}
	// роутерная поверхность жива: serve обязан остаться настоящим глаголом.
	if cmd, _, err := root.Find([]string{"serve"}); err != nil || cmd == nil {
		t.Errorf("serve потерян из root-дерева: %v", err)
	}
	// help непустой и не «unknown command».
	var sb strings.Builder
	root.SetOut(&sb)
	root.SetErr(&sb)
	if err := root.Help(); err != nil {
		t.Fatalf("Help(): %v", err)
	}
	if !strings.Contains(sb.String(), "Available Commands") {
		t.Error("help пуст — дерево не отрендерилось")
	}
}
