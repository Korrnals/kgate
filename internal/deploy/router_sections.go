package deploy

// router_sections.go — lenient-извлечение merge-критичных секций роутерного
// yaml (каскад D-4, полевой деплой №1). model.Parse СТРОГ к секции policies
// (неизвестное подполе/структурный конфликт = отказ разбора ВСЕГО yaml) —
// чужой/битый/незнакомый роутерный yaml выкидывал с водой и ru_exit
// («роутерный yaml не прочитан (новая установка?)» при живом файле), и
// утилитные привязки. Здесь: разбор по узлам, извлекаются ТОЛЬКО секции
// merge'ей (subscription.ru_exit + policies), ядовитые формы санитизируются
// дисциплиной писателя демона (NO-VPN/none осей не несёт — adoptDeviceLine),
// битые ключи пропускаются честно. Не-merge-секции НЕ извлекаются: их
// источником остаётся локальный конфиг (мержи их всё равно не читают).

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// lenientRUExit — теневая форма subscription.ru_exit (тип анонимный в
// model.Config — те же yaml-теги; RUExitFront именованный).
type lenientRUExit struct {
	URI         string              `yaml:"uri"`
	Enabled     bool                `yaml:"enabled"`
	Node        string              `yaml:"node"`
	AccountRef  string              `yaml:"account_ref"`
	Fronts      []model.RUExitFront `yaml:"fronts"`
	ExitDevices []string            `yaml:"exit_devices"`
}

// lenientRouterSections — Config из ТОЛЬКО merge-критичных секций
// роутерного yaml; файл, который не разобрался целиком, всё ещё несёт
// ru_exit/policies. Ошибка = yaml не узел-отображение (честный отказ —
// извлекать нечего).
func lenientRouterSections(raw []byte) (*model.Config, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("lenient: yaml не разбирается: %v", err)
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("lenient: корень yaml — не отображение")
	}
	top := root.Content[0]
	cfg := &model.Config{}

	// subscription.ru_exit
	if sub := mapValueNode(top, "subscription"); sub != nil && sub.Kind == yaml.MappingNode {
		if rx := mapValueNode(sub, "ru_exit"); rx != nil && rx.Kind == yaml.MappingNode {
			var rxL lenientRUExit
			if err := rx.Decode(&rxL); err == nil {
				cfg.Subscription.RUExit.URI = rxL.URI
				cfg.Subscription.RUExit.Enabled = rxL.Enabled
				cfg.Subscription.RUExit.Node = rxL.Node
				cfg.Subscription.RUExit.AccountRef = rxL.AccountRef
				cfg.Subscription.RUExit.Fronts = rxL.Fronts
				cfg.Subscription.RUExit.ExitDevices = rxL.ExitDevices
			}
		}
	}

	// policies (per-device ноги матрицы входят: mac/policy/оси)
	if pol := mapValueNode(top, "policies"); pol != nil && pol.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(pol.Content); i += 2 {
			switch pol.Content[i].Value {
			case "segments":
				if segs := pol.Content[i+1]; segs.Kind == yaml.MappingNode {
					for j := 0; j+1 < len(segs.Content); j += 2 {
						name := strings.TrimSpace(segs.Content[j].Value)
						val := segs.Content[j+1]
						if name == "" {
							continue
						}
						switch val.Kind {
						case yaml.ScalarNode:
							if policy.ValidPolicyName(val.Value) {
								if cfg.Policies.Segments == nil {
									cfg.Policies.Segments = map[string]string{}
								}
								cfg.Policies.Segments[name] = val.Value
							}
						case yaml.MappingNode:
							sp := lenientSegmentPolicy(val)
							if sp != nil && policy.ValidPolicyName(sp.Policy) {
								if cfg.Policies.SegmentBindings == nil {
									cfg.Policies.SegmentBindings = map[string]model.SegmentPolicy{}
								}
								cfg.Policies.SegmentBindings[name] = *sp
								if cfg.Policies.Segments == nil {
									cfg.Policies.Segments = map[string]string{}
								}
								cfg.Policies.Segments[name] = sp.Policy
							}
						}
					}
				}
			case "devices":
				if devs := pol.Content[i+1]; devs.Kind == yaml.SequenceNode {
					for _, item := range devs.Content {
						if item.Kind != yaml.MappingNode {
							continue // строковая форма невалидна — не трогаем
						}
						macNode := mapValueNode(item, "mac")
						polNode := mapValueNode(item, "policy")
						if macNode == nil || polNode == nil || polNode.Kind != yaml.ScalarNode {
							continue
						}
						mac := strings.ToLower(strings.TrimSpace(macNode.Value))
						if !policy.ValidMAC(mac) || !policy.ValidPolicyName(polNode.Value) {
							continue // битый ключ — пропускаем честно
						}
						dp := model.DevicePolicy{MAC: mac, Policy: polNode.Value}
						if v := mapValueNode(item, "protocols"); v != nil && v.Kind == yaml.ScalarNode {
							dp.Protocols = v.Value
						}
						if v := mapValueNode(item, "split"); v != nil && v.Kind == yaml.ScalarNode {
							dp.Split = v.Value
						}
						if v := mapValueNode(item, "ru"); v != nil && v.Kind == yaml.ScalarNode {
							dp.RU = v.Value
						}
						sanitizeDeviceAxes(&dp)
						cfg.Policies.Devices = append(cfg.Policies.Devices, dp)
					}
				}
			}
		}
	}
	return cfg, nil
}

// lenientSegmentPolicy — объектная форма сегмента (union): только известные
// поля, оси при политике-исключении санитизируются (писатель демона осей
// не оставляет).
func lenientSegmentPolicy(val *yaml.Node) *model.SegmentPolicy {
	sp := &model.SegmentPolicy{}
	if v := mapValueNode(val, "policy"); v != nil && v.Kind == yaml.ScalarNode {
		sp.Policy = v.Value
	} else {
		return nil // без policy объект не интерпретируем
	}
	if v := mapValueNode(val, "ipv6"); v != nil && v.Kind == yaml.ScalarNode {
		sp.IPv6 = v.Value
	}
	if v := mapValueNode(val, "protocols"); v != nil && v.Kind == yaml.ScalarNode {
		sp.Protocols = v.Value
	}
	if v := mapValueNode(val, "split"); v != nil && v.Kind == yaml.ScalarNode {
		sp.Split = v.Value
	}
	if v := mapValueNode(val, "ru"); v != nil && v.Kind == yaml.ScalarNode {
		sp.RU = v.Value
	}
	if sp.Policy == policy.PolicyNoVPN || sp.Policy == policy.PolicyNone {
		sp.IPv6, sp.Protocols, sp.Split, sp.RU = "", "", "", ""
	}
	return sp
}

// sanitizeDeviceAxes — та же дисциплина для device-ног.
func sanitizeDeviceAxes(dp *model.DevicePolicy) {
	if dp.Policy == policy.PolicyNoVPN || dp.Policy == policy.PolicyNone {
		dp.Protocols, dp.Split, dp.RU = "", "", ""
	}
}

// mapValueNode — значение-по-ключу yaml-отображения (локальное зеркало
// yamlMapValue: своя пара в каждом пакете — кросс-пакетный экспорт не
// окупается).
func mapValueNode(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}
