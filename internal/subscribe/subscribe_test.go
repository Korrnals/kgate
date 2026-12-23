package subscribe

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseVLESSReality(t *testing.T) {
	uri := "vless://d3361c9a-1cf5-4e4f-b7a1-7a3f7afbcc85@cdn.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBLICKEY123&sid=abcd&type=tcp#RU-Front"
	n, err := parseVLESS(uri)
	if err != nil {
		t.Fatal(err)
	}
	if n.Type != "vless" || n.Tag != "sub-RU-Front" {
		t.Fatalf("tag/type: %+v", n)
	}
	ob := n.Outbound
	if ob["uuid"] != "d3361c9a-1cf5-4e4f-b7a1-7a3f7afbcc85" || ob["server"] != "cdn.example.com" {
		t.Fatalf("outbound: %+v", ob)
	}
	if ob["flow"] != "xtls-rprx-vision" {
		t.Fatalf("flow missing")
	}
	tls := ob["tls"].(map[string]any)
	if tls["server_name"] != "www.microsoft.com" {
		t.Fatalf("sni: %+v", tls)
	}
	reality := tls["reality"].(map[string]any)
	if reality["public_key"] != "PUBLICKEY123" || reality["short_id"] != "abcd" {
		t.Fatalf("reality: %+v", reality)
	}
}

func TestParseHysteria2(t *testing.T) {
	uri := "hysteria2://secretpw@hy2.example.net:8443/?sni=hy2.example.net&obfs=salamander&obfs-password=obfspw#Backup-HY2"
	n, err := parseHysteria2(uri)
	if err != nil {
		t.Fatal(err)
	}
	if n.Outbound["password"] != "secretpw" || n.Outbound["server"] != "hy2.example.net" {
		t.Fatalf("outbound: %+v", n.Outbound)
	}
	if n.Outbound["server_port"] != 8443 {
		t.Fatalf("port: %+v", n.Outbound)
	}
	obfs := n.Outbound["obfs"].(map[string]any)
	if obfs["password"] != "obfspw" {
		t.Fatalf("obfs: %+v", obfs)
	}
}

func TestParseSS(t *testing.T) {
	// форма ss://base64(method:pass@host:port)#name
	inner := "chacha20-ietf-poly1305:sspass@10.2.3.4:8388"
	uri := "ss://" + base64.RawStdEncoding.EncodeToString([]byte(inner)) + "#SS-Node"
	n, err := parseSS(uri)
	if err != nil {
		t.Fatal(err)
	}
	ob := n.Outbound
	if ob["method"] != "chacha20-ietf-poly1305" || ob["password"] != "sspass" || ob["server"] != "10.2.3.4" {
		t.Fatalf("ss outbound: %+v", ob)
	}
}

func TestParseURIListBase64(t *testing.T) {
	list := "vless://uuid-1@a.example:443?sni=a.example#Node-A\nhysteria2://pw@b.example:443?sni=b.example#Node-B"
	b64 := base64.StdEncoding.EncodeToString([]byte(list))
	nodes, err := Parse([]byte(b64))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("nodes: %d", len(nodes))
	}
}

func TestParseSingboxJSON(t *testing.T) {
	cfg := `{"outbounds":[
		{"type":"vless","tag":"my-vless","server":"x","server_port":443,"uuid":"u"},
		{"type":"direct","tag":"direct"},
		{"type":"selector","tag":"sel","outbounds":["my-vless"]}
	]}`
	nodes, err := Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Tag != "sub-my-vless" {
		t.Fatalf("json nodes: %+v", nodes)
	}
}

func TestMergeRewritesRoute(t *testing.T) {
	skeleton := []byte(`{
		"inbounds":[{"type":"mixed","tag":"proxy-in"}],
		"outbounds":[{"type":"hysteria2","tag":"hy2-out"},{"type":"direct","tag":"direct"}],
		"route":{"final":"hy2-out","rules":[
			{"clash_mode":"Global","outbound":"hy2-out"},
			{"ip_is_private":true,"outbound":"direct"},
			{"rule_set":["geoip-ru"],"outbound":"direct"}
		]}
	}`)
	nodes, _ := Parse([]byte("vless://u1@n1.example:443#Exit-1\nvless://u2@n2.example:443#Exit-2"))
	merged, err := Merge(skeleton, nodes)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(merged, &cfg); err != nil {
		t.Fatal(err)
	}
	obs := cfg["outbounds"].([]any)
	var tags []string
	var sel map[string]any
	for _, o := range obs {
		om := o.(map[string]any)
		tags = append(tags, om["tag"].(string))
		if om["tag"] == "sub-proxy" {
			sel = om
		}
	}
	if len(tags) != 4 { // direct + 2 nodes + selector
		t.Fatalf("tags: %v", tags)
	}
	if sel == nil || sel["default"] != "sub-Exit-1" {
		t.Fatalf("selector: %+v", sel)
	}
	route := cfg["route"].(map[string]any)
	if route["final"] != "sub-proxy" {
		t.Fatalf("final: %v", route["final"])
	}
	for _, r := range route["rules"].([]any) {
		rm := r.(map[string]any)
		if rm["outbound"] == "hy2-out" {
			t.Fatalf("stale hy2-out reference: %+v", rm)
		}
	}
	if !strings.Contains(string(merged), "sub-Exit-2") {
		t.Fatalf("второй узел потерян")
	}
}

// ---- wave-2: hostile-input coverage for the wave-1 hardening ----

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestParseSS_NoAt_NoPanic(t *testing.T) {
	// wave-1 MAJOR-1: "method:pass" без @ — было паникой (slice [:-1])
	cases := []string{
		"ss://" + b64("method:pass") + "#x",
		"ss://" + b64("m:p@host") + "#x", // без порта
	}
	for i, uri := range cases {
		n, err := parseSS(uri)
		if err == nil {
			t.Fatalf("case %d: ожидалась ошибка, получен узел %+v", i, n)
		}
	}
}

func TestParseURIList_HostileLinesErrorNotPanic(t *testing.T) {
	// wave-1 MAJOR-1 регрессия: мусор в фиде = чистая ошибка (fail-loud),
	// НИКОГДА паника — скомпрометированный фид не роняет management-тул
	hostile := []string{
		"ss://" + b64("method:pass") + "#x",
		"ss://" + b64("m:p@host") + "#x",
		"ss://!!!bad-b64!!!",
		"vless://",
		"hysteria2://",
		"trojan://",
		"not a uri at all",
		"×«»garbage×«»",
	}
	for _, uri := range hostile {
		nodes, err := parseURIList(uri)
		if err == nil && len(nodes) == 0 {
			t.Fatalf("%q: ни ошибки, ни узлов — тихий no-op?", uri)
		}
	}
	list := strings.Join(hostile, "\n")
	if _, err := Parse([]byte(b64(list))); err == nil {
		t.Fatal("фид целиком из мусора должен дать чистую ошибку")
	}
}

func TestParseSingboxJSON_DuplicateTagsDeduped(t *testing.T) {
	// wave-1 MAJOR-3: два outbound с одним тегом → дубль валит sing-box
	j := []byte(`{"outbounds":[
		{"type":"vless","tag":"proxy","server":"a","server_port":443,"uuid":"u"},
		{"type":"trojan","tag":"proxy","server":"b","server_port":443,"password":"p"}
	]}`)
	nodes, err := parseSingboxJSON(j)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 {
		t.Fatalf("nodes = %d, want 1 (дубликат отброшен)", len(nodes))
	}
}

func TestParseSingboxJSON_PortBoundsAndTypes(t *testing.T) {
	bad := []byte(`{"outbounds":[{"type":"vless","tag":"p","server":"a","server_port":99999,"uuid":"u"}]}`)
	if _, err := parseSingboxJSON(bad); err == nil {
		t.Fatal("99999 прошёл — ожидалась ошибка границ порта")
	}
	nonNum := []byte(`{"outbounds":[{"type":"vless","tag":"p","server":"a","server_port":"443","uuid":"u"}]}`)
	if _, err := parseSingboxJSON(nonNum); err == nil {
		t.Fatal("строковый server_port прошёл — ожидалась ошибка типа")
	}
}

func TestParseSingboxJSON_DanglingDetourDropped(t *testing.T) {
	// wave-1 MINOR-4: detour на отфильтрованный outbound (selector/пустой тег)
	j := []byte(`{"outbounds":[
		{"type":"selector","tag":"sel","outbounds":["x"]},
		{"type":"vless","tag":"p","server":"a","server_port":443,"uuid":"u","detour":"sel"}
	]}`)
	nodes, err := parseSingboxJSON(j)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if _, has := n.Outbound["detour"]; has {
			t.Fatalf("висячий detour остался: %+v", n.Outbound)
		}
	}
}

func TestMerge_SelectorTagCollisionRenamed(t *testing.T) {
	// wave-1 MAJOR-2: селектор "sub-proxy" священен — узел с фрагментом
	// "sub-proxy" коллидирует и переименовывается (дубль тега валит sing-box)
	nodes := []Node{
		{Tag: "sub-proxy", Outbound: map[string]any{"type": "vless", "server": "a", "server_port": 443}},
		{Tag: "proxy", Outbound: map[string]any{"type": "trojan", "server": "b", "server_port": 443}},
	}
	out, err := Merge([]byte(`{"outbounds":[{"type":"hysteria2","tag":"hy2-out","server":"s","server_port":1}],"route":{"rules":[{"outbound":"hy2-out"}]}}`), nodes)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	tags := map[string]int{}
	for _, ob := range cfg["outbounds"].([]any) {
		m := ob.(map[string]any)
		tags[m["tag"].(string)]++
	}
	if tags[selectorTag] != 1 {
		t.Fatalf("селектор задублирован: %v", tags)
	}
	if tags["sub-proxy-2"] != 1 {
		t.Fatalf("коллидирующий узел не переименован в sub-proxy-2: %v", tags)
	}
	if tags["proxy"] != 1 {
		t.Fatalf("обычный узел 'proxy' должен сохранить тег: %v", tags)
	}
}

// wave-2 F9: политика редиректов подписочного клиента — только https и тот же
// host: https→http downgrade и чужой host отклонены (утечка URL фида и
// plaintext-загрузка конфигов).
func TestFetch_RedirectPolicy(t *testing.T) {
	final := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("payload-ok"))
	}))
	defer final.Close()

	start := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			w.Write([]byte("payload-ok"))
			return
		}
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	}))
	defer start.Close()
	// прод-политика fetchClient + доверие к тестовому серту start-сервера
	client := fetchClient()
	client.Transport = start.Client().Transport

	// ok: редирект на свой же https-путь (тот же host)
	b, err := fetch(start.URL+"/start?to="+url.QueryEscape(start.URL+"/final"), client)
	if err != nil {
		t.Fatalf("same-host https redirect должен пройти: %v", err)
	}
	if string(b) != "payload-ok" {
		t.Fatalf("body = %q", string(b))
	}

	// отказ: редирект на http (downgrade)
	httpTarget := "http://" + strings.TrimPrefix(start.URL, "https://") + "/plain"
	if _, err := fetch(start.URL+"/start?to="+url.QueryEscape(httpTarget), client); err == nil {
		t.Fatal("редирект на http должен быть отклонён")
	} else if !strings.Contains(err.Error(), "только https") {
		t.Fatalf("неожиданная ошибка: %v", err)
	}

	// отказ: редирект на чужой host (другой тестовый сервер)
	if _, err := fetch(start.URL+"/start?to="+url.QueryEscape(final.URL+"/elsewhere"), client); err == nil {
		t.Fatal("редирект на чужой host должен быть отклонён")
	} else if !strings.Contains(err.Error(), "чужой host") {
		t.Fatalf("неожиданная ошибка: %v", err)
	}

	// тот же клиент с прод-политикой отклоняет и редирект-цепочку глубже 1-го шага
	if _, err := fetch(start.URL+"/start?to="+url.QueryEscape(httpTarget), client); err == nil {
		t.Fatal("клиент с прод-политикой должен отклонять redirect на http")
	}
}

// wave-3 N-9: начальный URL фида — только https; http:// отклонён ДО любого
// сетевого запроса (credentials вшиты в URL подписки).
func TestFetch_HTTPSOnlyInitialURL(t *testing.T) {
	hit := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.Write([]byte("x"))
	}))
	defer srv.Close()

	client := fetchClient()
	client.Transport = srv.Client().Transport

	httpURL := "http://" + strings.TrimPrefix(srv.URL, "https://") + "/feed"
	if _, err := fetch(httpURL, client); err == nil {
		t.Fatal("http:// фид должен быть отклонён")
	} else if !strings.Contains(err.Error(), "только по https") {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if hit {
		t.Fatal("сетевой запрос при http:// фиде не должен выполняться")
	}
	if _, err := fetch(srv.URL, client); err != nil {
		t.Fatalf("https:// фид должен пройти: %v", err)
	}
}

// cache-busting (полуротация 23.12, протокол 8d94ea2a): фетч обязан требовать
// ревалидации у origin (no-cache), иначе CDN-edge отдаёт закэшированный СТАРЫЙ
// конверт — «лотерея фронтов» во время ротации кред.
func TestFetch_CacheBustingHeaders(t *testing.T) {
	var gotCC, gotPragma string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCC = r.Header.Get("Cache-Control")
		gotPragma = r.Header.Get("Pragma")
		w.Write([]byte("payload-ok"))
	}))
	defer srv.Close()
	client := fetchClient()
	client.Transport = srv.Client().Transport
	if _, err := fetch(srv.URL+"/feed", client); err != nil {
		t.Fatalf("фетч должен пройти: %v", err)
	}
	if gotCC != "no-cache" {
		t.Fatalf("Cache-Control = %q, хочу no-cache (ревалидация у origin против stale-edge конверта)", gotCC)
	}
	if gotPragma != "no-cache" {
		t.Fatalf("Pragma = %q, хочу no-cache (HTTP/1.0-совместимый cache-bust)", gotPragma)
	}
}

// ---- passthrough операторских аутбаундов (design-P2 17.12, backlog V1161) ----

// ptSkeleton — скелет deploy-шаблона (форма family: hy2-out + direct + RU-split).
var ptSkeleton = []byte(`{
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "final": "hy2-out",
    "rules": [
      {"domain_suffix": [".ru"], "outbound": "direct"},
      {"outbound": "hy2-out"}
    ]
  },
  "inbounds": []
}`)

// ptOutboundTags — карта тег → outbound merged-конфига.
func ptOutboundTags(t *testing.T, merged []byte) map[string]map[string]any {
	t.Helper()
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(merged, &cfg); err != nil {
		t.Fatalf("merged не парсится: %v", err)
	}
	tags := map[string]map[string]any{}
	for _, om := range cfg.Outbounds {
		tg, _ := om["tag"].(string)
		tags[tg] = om
	}
	return tags
}

// TestMergeLive_Passthrough_KeepsOperatorOutbound — subscribe update: узлы
// прошлой подписки (prevNodes) заменяются свежим парсом, ручной операторский
// аутбаунд (chain-relay) ПЕРЕЖИВАЕТ merge.
func TestMergeLive_Passthrough_KeepsOperatorOutbound(t *testing.T) {
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "trojan", "tag": "sub-Exit-2", "server": "198.51.100.22", "server_port": 443, "password": "p"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1", "sub-Exit-2"], "default": "sub-Exit-1"},
    {"type": "vless", "tag": "chain-relay", "server": "198.51.100.20", "server_port": 443, "uuid": "op-uuid"}
  ],
  "route": {"final": "sub-proxy", "rules": [{"outbound": "sub-proxy"}]},
  "inbounds": []
}`)
	// свежий парс провайдера: состав узлов сменился (Exit-9 вместо Exit-1/2)
	nodes, err := Parse([]byte("vless://u9@n9.example:443#Exit-9"))
	if err != nil {
		t.Fatal(err)
	}
	merged, res, err := MergeLive(live, ptSkeleton, nodes, []string{"sub-Exit-1", "sub-Exit-2"})
	if err != nil {
		t.Fatal(err)
	}
	tags := ptOutboundTags(t, merged)
	if _, ok := tags["chain-relay"]; !ok {
		t.Fatalf("операторский chain-relay стёрт update'ом: теги merged = %v", tags)
	}
	if tags["chain-relay"]["server"] != "198.51.100.20" {
		t.Fatalf("поле операторского chain-relay перекроено: %+v", tags["chain-relay"])
	}
	if _, ok := tags["sub-Exit-1"]; ok {
		t.Fatal("узел прошлой подписки sub-Exit-1 не заменён свежим парсом")
	}
	if _, ok := tags["sub-Exit-9"]; !ok {
		t.Fatal("узел свежей подписки sub-Exit-9 потерян")
	}
	if _, ok := tags[selectorTag]; !ok {
		t.Fatal("селектор sub-proxy потерян")
	}
	if len(res.Kept) != 1 || res.Kept[0] != "chain-relay" {
		t.Fatalf("отчёт passthrough: Kept = %v, хочу [chain-relay]", res.Kept)
	}
	if len(res.Detours) != 0 {
		t.Fatalf("отчёт passthrough: лишние Detours = %v", res.Detours)
	}
}

// TestMergeLive_Passthrough_TagCollisionFails — коллизия тега операторского
// аутбаунда с тегом свежей подписки = fail-loud: ни тихой перезаписи, ни
// тихого выкидывания, ошибка называет тег и remedy.
func TestMergeLive_Passthrough_TagCollisionFails(t *testing.T) {
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-9", "server": "198.51.100.99", "server_port": 443, "uuid": "op"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-9"], "default": "sub-Exit-9"}
  ],
  "route": {"final": "sub-proxy", "rules": []},
  "inbounds": []
}`)
	nodes, err := Parse([]byte("vless://u9@n9.example:443#Exit-9")) // свежий парс даст sub-Exit-9
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = MergeLive(live, ptSkeleton, nodes, nil)
	if err == nil {
		t.Fatal("коллизия тега не подняла ошибку — тихая перезапись?")
	}
	if !strings.Contains(err.Error(), "коллизия") || !strings.Contains(err.Error(), "sub-Exit-9") {
		t.Fatalf("ошибка не называет коллизию и тег: %v", err)
	}
	if !strings.Contains(err.Error(), "переименуйте") {
		t.Fatalf("ошибка без remedy: %v", err)
	}
}

// TestMergeLive_Passthrough_DanglingDetourDropped — detour операторского
// аутбаунда на убывший тег сносится (образец parseSingboxJSON ~136: ссылка
// на не-surviving тег валит старт sing-box); detour на выживший
// операторский аутбаунд переживает merge.
func TestMergeLive_Passthrough_DanglingDetourDropped(t *testing.T) {
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Gone", "server": "198.51.100.31", "server_port": 443, "uuid": "u"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Gone"], "default": "sub-Gone"},
    {"type": "vless", "tag": "chain-hop", "server": "198.51.100.32", "server_port": 443, "uuid": "c", "detour": "sub-Gone"},
    {"type": "vless", "tag": "chain-relay", "server": "198.51.100.20", "server_port": 443, "uuid": "op", "detour": "chain-hop"}
  ],
  "route": {"final": "sub-proxy", "rules": []},
  "inbounds": []
}`)
	nodes, err := Parse([]byte("vless://u9@n9.example:443#Exit-9"))
	if err != nil {
		t.Fatal(err)
	}
	merged, res, err := MergeLive(live, ptSkeleton, nodes, []string{"sub-Gone"})
	if err != nil {
		t.Fatal(err)
	}
	tags := ptOutboundTags(t, merged)
	if _, has := tags["chain-hop"]["detour"]; has {
		t.Fatalf("висячий detour на sub-Gone остался: %+v", tags["chain-hop"])
	}
	if dv, _ := tags["chain-relay"]["detour"].(string); dv != "chain-hop" {
		t.Fatalf("detour на выживший операторский аутбаунд снесён: %+v", tags["chain-relay"])
	}
	if len(res.Detours) != 1 || res.Detours[0] != "chain-hop" {
		t.Fatalf("отчёт passthrough: Detours = %v, хочу [chain-hop]", res.Detours)
	}
}

// TestPassthrough_DeployHouse_LiveEditSurvives — путь Files() деплоя в
// подписочном доме: локальная merged-копия обновляется операторскими
// аутбаундами, добавленными в живой конфиг ВРУЧНУЮ после apply и
// ОТСУТСТВУЮЩИМИ в копии — chain-relay И reality-out → Kept как прежде
// (reality-out операторский: установлен по документированной процедуре,
// демон лишь перепонтирует правила — requirements.md:54); Skipped не
// задействован. Идентичность live-тега с копией — отдельный путь
// идемпотент-Kept (RuntimeFallbackIdempotent).
func TestPassthrough_DeployHouse_LiveEditSurvives(t *testing.T) {
	nodes, err := Parse([]byte("vless://u1@n1.example:443#Exit-1"))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := Merge(ptSkeleton, nodes)
	if err != nil {
		t.Fatal(err)
	}
	// живой конфиг: результат прошлого apply + ручные chain-relay и
	// reality-out оператора (в копии их нет — genuinely новые)
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1"], "default": "sub-Exit-1"},
    {"type": "vless", "tag": "chain-relay", "server": "198.51.100.20", "server_port": 443, "uuid": "op-uuid"},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.23", "server_port": 443, "uuid": "fo-uuid"}
  ],
  "route": {"final": "sub-proxy", "rules": [{"outbound": "sub-proxy"}]},
  "inbounds": []
}`)
	out, res, err := Passthrough(live, merged, []string{"sub-Exit-1"})
	if err != nil {
		t.Fatal(err)
	}
	tags := ptOutboundTags(t, out)
	if om, ok := tags["chain-relay"]; !ok || om["server"] != "198.51.100.20" {
		t.Fatalf("ручной chain-relay стёрт деплоем подписочного дома: %v", tags)
	}
	if tags[RuntimeTagFallback] == nil || tags[RuntimeTagFallback]["server"] != "198.51.100.23" {
		t.Fatalf("genuinely новый операторский reality-out (в live, НЕ в копии) не перенесён: %v", tags)
	}
	if !containsTag(res.Kept, "chain-relay") || !containsTag(res.Kept, RuntimeTagFallback) {
		t.Fatalf("отчёт passthrough: Kept = %v, хочу [chain-relay reality-out]", res.Kept)
	}
	if containsTag(res.Skipped, RuntimeTagFallback) {
		t.Fatalf("операторский reality-out классифицирован kgate-owned (Skipped): Skipped = %v", res.Skipped)
	}
	// пустой live (чистый роутер) — merged без изменений
	merged2, err := Merge(ptSkeleton, nodes)
	if err != nil {
		t.Fatal(err)
	}
	same, _, err := Passthrough(nil, merged2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(same, merged2) {
		t.Fatal("пустой live изменил merged-конфиг")
	}
}

// TestPassthrough_DeployHouse_RuntimeFallbackIdempotent — регресс-пин
// полевого инцидента 20.12 (deploy rc=1 на files-стадии: «коллизия тега»
// live reality-out против merged-копии, сохранившей тот же тег с
// apply-времени) и семантики идемпотент-Kept. Контракт requirements.md:54:
// ручной reality-out не стирается и заново не заливается, проба fallback
// находит его по живому конфигу (operations.md:307, :337-339 — после apply
// демон пере-вооружает фолбэк сам); reality-out = ОПЕРАТОРСКИЙ аутбаунд,
// демон лишь перепонтирует правила (entry_fallback.go), единство тега
// демона и subscribe держит компиляционный алиас fallbackOutbound =
// subscribe.RuntimeTagFallback. Отчёт Passthrough (Kept/Skipped/Detours/
// Members) громко логируется всеми тремя прод-потребителями: deploy.Files,
// CLI apply (main.go), daemon refresh-цикл (subscribe_refresh.go — Kept
// одной строкой, Skipped/Detours/Members построчно). Семантика:
//
//	(а) инцидентная пара live reality-out == копия reality-out (контент
//	    идентичен, порядок JSON-ключей не должен ломать сравнение) →
//	    УСПЕХ, no-op keep: тег в Kept (не Skipped, не ошибка), тело в
//	    результате — из КОПИИ (копия не тронута), громкая строка
//	    «идемпотентно»;
//	(б) второй деплой тем же ручным аутбаундом (результат (а) снова как
//	    копия против того же live) → снова no-op успех, НЕ rc=1
//	    (регресс W12-design F2).
func TestPassthrough_DeployHouse_RuntimeFallbackIdempotent(t *testing.T) {
	nodes, err := Parse([]byte("vless://u1@n1.example:443#Exit-1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Merge(ptSkeleton, nodes); err != nil {
		t.Fatal(err)
	}
	// merged-копия, сохранившая reality-out с apply-времени (в поле —
	// subscribe-config.json); ключи reality-out в ДРУГОМ порядке, чем в
	// живом конфиге — каноническое сравнение порядок не должно ломать
	mergedWithFO := []byte(`{
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443},
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"tag": "reality-out", "uuid": "apply-uuid", "server_port": 443, "server": "198.51.100.20", "type": "vless"}
  ],
  "route": {"final": "hy2-out", "rules": [{"outbound": "hy2-out"}]},
  "inbounds": []
}`)
	// живой конфиг: результат прошлого apply + перепонтированные на
	// reality-out правила (деградация hy2, entry-failover)
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1"], "default": "sub-Exit-1"},
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443, "uuid": "apply-uuid"}
  ],
  "route": {"final": "reality-out", "rules": [{"outbound": "reality-out"}]},
  "inbounds": []
}`)
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)
	out, res, err := Passthrough(live, mergedWithFO, []string{"sub-Exit-1"})
	if err != nil {
		t.Fatalf("passthrough роняет деплой на идентичной паре live-vs-копия (регрессия инцидента 20.12): %v", err)
	}
	if !containsTag(res.Kept, RuntimeTagFallback) {
		t.Fatalf("идемпотентный reality-out не в Kept (no-op keep): Kept = %v, Skipped = %v", res.Kept, res.Skipped)
	}
	if containsTag(res.Skipped, RuntimeTagFallback) {
		t.Fatalf("reality-out классифицирован kgate-owned (Skipped) — против requirements.md:54: Skipped = %v", res.Skipped)
	}
	if !strings.Contains(logBuf.String(), "идемпотентно") || !strings.Contains(logBuf.String(), RuntimeTagFallback) {
		t.Fatalf("нет громкой строки «идемпотентно»: лог = %q", logBuf.String())
	}
	// тело в результате — из КОПИИ (копия не тронута, live не перезаливает).
	// ЧЕСТНАЯ ОГОВОРКА (мр-10 W12b-QA): uuid-assert НЕдискриминативен по
	// построению — при идентичной паре live несёт тот же uuid «apply-uuid»,
	// что и копия, т.е. value-пин не различает «тело из копии» и «тело из
	// live»; семантика «копия не перезаливается» реально охраняется
	// RuntimeFallbackDiverges (различающееся тело → fail-loud «расхождение
	// версий», тихой перезаписи телом live нет). Здесь пин — регресс-сторож
	// формы результата, не дискриминативный эксперимент.
	tags := ptOutboundTags(t, out)
	if tags[RuntimeTagFallback]["uuid"] != "apply-uuid" {
		t.Fatalf("reality-out перекроен телом из live (копия должна остаться нетронутой): %+v", tags[RuntimeTagFallback])
	}
	// route.final — из КОПИИ (мр-10 W12b-QA): копия несёт «hy2-out», live —
	// «reality-out» (перепонтировано фолбэком). Без пина будущий «merge
	// route из live» прошёл бы зелёным, а фолбэк не ре-армился бы с копии.
	var rt struct {
		Route struct {
			Final string `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal(out, &rt); err != nil {
		t.Fatal(err)
	}
	if rt.Route.Final != "hy2-out" {
		t.Fatalf("route.final = %q, хочу \"hy2-out\" из копии (route из live пере-залился — фолбэк не ре-армится с копии)", rt.Route.Final)
	}
	// (б) второй деплой тем же ручным аутбаундом: выход (а) снова как
	// копия против того же live → no-op успех, НЕ rc=1 (W12-design F2)
	out2, res2, err := Passthrough(live, out, []string{"sub-Exit-1"})
	if err != nil {
		t.Fatalf("второй деплой тем же ручным аутбаундом упал (регресс W12-design F2): %v", err)
	}
	if !containsTag(res2.Kept, RuntimeTagFallback) {
		t.Fatalf("второй деплой: reality-out не в Kept: Kept = %v, Skipped = %v", res2.Kept, res2.Skipped)
	}
	if !bytes.Equal(out2, out) {
		t.Fatal("второй деплой изменил конфиг (ожидался байт-в-байт no-op)")
	}
}

// TestPassthrough_DeployHouse_RuntimeFallbackDiverges — live reality-out
// РАЗЛИЧАЕТСЯ с копией (ручная правка ПОСЛЕ apply: сменился uuid) →
// fail-loud «расхождение версий», замена отменена: ни тихой перезаписи
// телом из live, ни тихого выкидывания одного из тел (requirements.md:54
// запрещает и то и другое; автоматическое слияние двух версий не может
// быть безопасным — решает оператор ручной сверкой).
func TestPassthrough_DeployHouse_RuntimeFallbackDiverges(t *testing.T) {
	mergedWithFO := []byte(`{
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443},
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443, "uuid": "apply-uuid"}
  ],
  "route": {"final": "hy2-out", "rules": [{"outbound": "hy2-out"}]},
  "inbounds": []
}`)
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1"], "default": "sub-Exit-1"},
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443, "uuid": "hand-edited-uuid"}
  ],
  "route": {"final": "reality-out", "rules": [{"outbound": "reality-out"}]},
  "inbounds": []
}`)
	_, _, err := Passthrough(live, mergedWithFO, []string{"sub-Exit-1"})
	if err == nil {
		t.Fatal("расхождение live-vs-копия не подняло ошибку — тихая перезапись?")
	}
	if !strings.Contains(err.Error(), "расхождение версий") || !strings.Contains(err.Error(), RuntimeTagFallback) {
		t.Fatalf("ошибка не называет расхождение версий и тег: %v", err)
	}
	if !strings.Contains(err.Error(), "ручная сверка") {
		t.Fatalf("ошибка без remedy «ручная сверка»: %v", err)
	}
	// UX-хвост f1e759e8: гейт обязан нести рабочее ремеди — продуктовый путь
	// «обнови копию subscribe update, затем повтори deploy» (в поле
	// деплой-репетиции v1.18.6 22.12 оператор уперся в гейт без подсказки;
	// прежний текст отсылал только к «ручной сверке», а CopyOnlyNotice —
	// к несуществующей команде «kgate subscribe apply»)
	if !strings.Contains(err.Error(), "kgate subscribe update") || !strings.Contains(err.Error(), "повтори deploy") {
		t.Fatalf("ошибка без ремеди-подсказки «kgate subscribe update → повтори deploy»: %v", err)
	}
}

// TestPassthrough_DeployHouse_ManagedRUExitRefreshes — managed-классификация
// kgate-рендера в passthrough деплоя (унификация с apply-путём, тикет
// c8b3d94a; самострел f1e759e8 — деплой v1.18.6 22.12). Демон рендерит
// ru-exit из декларации subscription.ru_exit и перепинивает фронт
// (pinRUExitFront) — apply-копия, снятая до перепина, отличается от живого
// тела. Различающееся тело managed-тега — НЕ fail-loud «расхождение версий»,
// а refresh телом живого конфига (приоритет декларации; копия отстала),
// тег в отчёте Refreshed. Фенсы семантики:
//
//	(а) без managed-набора (декларации ru_exit нет — ручной аутбаунд с этим
//	    тегом) та же пара остаётся fail-loud — операторская защита в силе;
//	(б) реальность operator-тега (reality-out) managed-набор не щадит —
//	    расхождение по-прежнему fatal (requirements.md:54);
//	(в) идентичное тело managed-тега — прежний идемпотент-Kept.
func TestPassthrough_DeployHouse_ManagedRUExitRefreshes(t *testing.T) {
	// apply-копия: скелет + узел + селектор + операторский reality-out +
	// ru-exit с фронтом A (снят до перепина фронта демоном)
	copyStale := []byte(`{
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443},
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1"], "default": "sub-Exit-1"},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443, "uuid": "apply-uuid"},
    {"type": "vless", "tag": "ru-exit", "server": "198.51.100.30", "server_port": 443, "uuid": "ru-uuid"}
  ],
  "route": {"final": "sub-proxy", "rules": [{"outbound": "sub-proxy"}]},
  "inbounds": []
}`)
	// живой конфиг: демон перепинил фронт ru-exit (A → B), остальное идентично
	liveRepinned := []byte(`{
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443},
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1"], "default": "sub-Exit-1"},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443, "uuid": "apply-uuid"},
    {"type": "vless", "tag": "ru-exit", "server": "198.51.100.31", "server_port": 443, "uuid": "ru-uuid"}
  ],
  "route": {"final": "sub-proxy", "rules": [{"outbound": "sub-proxy"}]},
  "inbounds": []
}`)
	managed := map[string]bool{RuntimeTagRUExit: true}
	out, res, err := PassthroughManaged(liveRepinned, copyStale, []string{"sub-Exit-1"}, managed)
	if err != nil {
		t.Fatalf("managed-тег с перепиненным фронтом уронил деплой (самострел f1e759e8): %v", err)
	}
	tags := ptOutboundTags(t, out)
	if tags[RuntimeTagRUExit] == nil || tags[RuntimeTagRUExit]["server"] != "198.51.100.31" {
		t.Fatalf("тело managed-тега не взято из живого конфига (фронт B): %v", tags[RuntimeTagRUExit])
	}
	if len(res.Refreshed) != 1 || res.Refreshed[0] != RuntimeTagRUExit {
		t.Fatalf("отчёт passthrough: Refreshed = %v, хочу [%s]", res.Refreshed, RuntimeTagRUExit)
	}
	if containsTag(res.Kept, RuntimeTagRUExit) {
		t.Fatal("refresh попал в Kept — смешение семантики: Kept = тело копии, Refreshed = тело живого")
	}
	if !containsTag(res.Kept, RuntimeTagFallback) {
		t.Fatalf("идентичный операторский reality-out потерял идемпотент-Kept: Kept = %v", res.Kept)
	}

	// (а) без managed-набора (декларации нет — ручной аутбаунд) та же пара
	// остаётся fail-loud: операторская защита не ослабляется
	if _, _, err := Passthrough(liveRepinned, copyStale, []string{"sub-Exit-1"}); err == nil {
		t.Fatal("расхождение ru-exit без декларации прошло тихо — операторская защита сломана")
	}

	// (б) reality-out (operator) managed-набор не щадит: расхождение = fatal
	liveEditedFO := []byte(`{
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443},
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1"], "default": "sub-Exit-1"},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443, "uuid": "hand-edited-uuid"},
    {"type": "vless", "tag": "ru-exit", "server": "198.51.100.31", "server_port": 443, "uuid": "ru-uuid"}
  ],
  "route": {"final": "sub-proxy", "rules": [{"outbound": "sub-proxy"}]},
  "inbounds": []
}`)
	_, _, err = PassthroughManaged(liveEditedFO, copyStale, []string{"sub-Exit-1"}, managed)
	if err == nil {
		t.Fatal("расхождение операторского reality-out прошло через managed-набор тихо")
	}
	if !strings.Contains(err.Error(), RuntimeTagFallback) {
		t.Fatalf("fatal не называет операторский тег: %v", err)
	}

	// (в) идентичное тело managed-тега — прежний идемпотент-Kept, не Refreshed
	_, res, err = PassthroughManaged(copyStale, copyStale, []string{"sub-Exit-1"}, managed)
	if err != nil {
		t.Fatalf("идемпотентный деплой с managed-набором уронил: %v", err)
	}
	if len(res.Refreshed) != 0 {
		t.Fatalf("идентичное тело попало в Refreshed: %v", res.Refreshed)
	}
	if !containsTag(res.Kept, RuntimeTagRUExit) {
		t.Fatalf("идентичный managed-тег потерял идемпотент-Kept: Kept = %v", res.Kept)
	}
}

// TestPassthrough_RotationUpdateDeployNoManualStep — гейт-кейс тикета
// f1e759e8: ротация (daemon refresh + перепин фронта) → subscribe update →
// deploy проходит БЕЗ ручного шага; и деплой со стейл-копией (то, что поле
// делало 22.12) больше не роняется managed-гейтом на собственном рендере.
// Моделируется продуктовой последовательностью (MergeLive/PassthroughManaged —
// те же потребители, что deploy.Files / CLI apply / daemon refresh):
//
//  1. apply (ru_exit задекларирован, reality-out установлен): копия несёт
//     ru-exit с фронтом A;
//  2. ротация фида (Exit-1 → Exit-2) + перепин фронта демоном (A → B):
//     живой конфиг уехал вперёд, копия и локальный state отстали;
//  3. деплой со стейл-копией (поле, 22.12): managed-refresh телом живого —
//     не fatal;
//  4. subscribe update (CLI-merge со стейл-prevNodes): не fatal, копия
//     обновляется;
//  5. deploy после update: идемпотентный проход без ручной сверки.
func TestPassthrough_RotationUpdateDeployNoManualStep(t *testing.T) {
	// 1. apply: живой конфиг до apply несёт операторский reality-out и
	// daemon-рендер ru-exit с фронтом A
	live0 := []byte(`{
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443},
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443, "uuid": "apply-uuid"},
    {"type": "vless", "tag": "ru-exit", "server": "198.51.100.30", "server_port": 443, "uuid": "ru-uuid"}
  ],
  "route": {"final": "hy2-out", "rules": [{"outbound": "hy2-out"}]},
  "inbounds": []
}`)
	nodes1, err := Parse([]byte("vless://u1@n1.example:443#Exit-1"))
	if err != nil {
		t.Fatal(err)
	}
	copyApplied, _, err := MergeLive(live0, ptSkeleton, nodes1, nil)
	if err != nil {
		t.Fatal(err)
	}
	// пуш = mergedApply; копия = mergedApply (порядок снятия копии apply-пути)
	// 2. ротация: свежий фид Exit-2, daemon refresh (live-as-skeleton),
	// затем перепин фронта A → B
	nodes2, err := Parse([]byte("vless://u2@n2.example:443#Exit-2"))
	if err != nil {
		t.Fatal(err)
	}
	mergedRefresh, _, err := MergeLive(copyApplied, copyApplied, nodes2, []string{"sub-Exit-1"})
	if err != nil {
		t.Fatalf("daemon refresh на ротации уронил: %v", err)
	}
	liveRotated, err := replaceOutboundServer(mergedRefresh, RuntimeTagRUExit, "198.51.100.31")
	if err != nil {
		t.Fatal(err)
	}
	managed := map[string]bool{RuntimeTagRUExit: true}

	// 3. деплой со стейл-копией (полевой кейс 22.12): не fatal, тело
	// ru-exit — живой фронт B, свежий узел переживает как extra
	outStale, resStale, err := PassthroughManaged(liveRotated, copyApplied, []string{"sub-Exit-1"}, managed)
	if err != nil {
		t.Fatalf("деплой со стейл-копией уронил managed-гейтом (самострел f1e759e8): %v", err)
	}
	staleTags := ptOutboundTags(t, outStale)
	if staleTags[RuntimeTagRUExit]["server"] != "198.51.100.31" {
		t.Fatalf("стейл-деплой откатил фронт демона телом копии: %v", staleTags[RuntimeTagRUExit])
	}
	if _, ok := staleTags["sub-Exit-2"]; !ok {
		t.Fatalf("свежий узел ротации потерян деплоем со стейл-копией: %v", staleTags)
	}
	if !containsTag(resStale.Refreshed, RuntimeTagRUExit) {
		t.Fatalf("перепиненный фронт не в Refreshed: %+v", resStale)
	}

	// 4. subscribe update: CLI-merge со стейл-prevNodes — обязан пройти
	mergedUpdate, _, err := MergeLive(liveRotated, ptSkeleton, nodes2, []string{"sub-Exit-1"})
	if err != nil {
		t.Fatalf("subscribe update уронил на ротации: %v", err)
	}

	// 5. deploy после update: идемпотентный проход, ноль ручных шагов
	outDeploy, resDeploy, err := PassthroughManaged(liveRotated, mergedUpdate, []string{"sub-Exit-2"}, managed)
	if err != nil {
		t.Fatalf("deploy после update уронил (нужен ручной шаг?): %v", err)
	}
	deployTags := ptOutboundTags(t, outDeploy)
	if _, ok := deployTags["sub-Exit-2"]; !ok {
		t.Fatalf("свежий узел потерян после update+deploy: %v", deployTags)
	}
	if deployTags[RuntimeTagRUExit]["server"] != "198.51.100.31" {
		t.Fatalf("фронт демона откачен копией: %v", deployTags[RuntimeTagRUExit])
	}
	if len(resDeploy.Refreshed) != 0 {
		t.Fatalf("деплой после update дал ложный refresh: %v", resDeploy.Refreshed)
	}
	if !containsTag(resDeploy.Kept, RuntimeTagRUExit) || !containsTag(resDeploy.Kept, RuntimeTagFallback) {
		t.Fatalf("идемпотент-Kept потерян после update: Kept = %v", resDeploy.Kept)
	}
}

// replaceOutboundServer — тестовый перепин фронта: меняет server у
// outbound-тега в конфиге (форма augmentRUExitOutbound: приоритет декларации).
func replaceOutboundServer(cfg []byte, tag, server string) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(cfg, &m); err != nil {
		return nil, err
	}
	obs, _ := m["outbounds"].([]any)
	for _, o := range obs {
		om, _ := o.(map[string]any)
		if tg, _ := om["tag"].(string); tg == tag {
			om["server"] = server
			break
		}
	}
	m["outbounds"] = obs
	return json.MarshalIndent(m, "", "  ")
}

// TestMergeLive_NilLive_BehavesLikeMerge — subscribe до deploy (чистый
// роутер): без живого конфига MergeLive = чистый Merge.
func TestMergeLive_NilLive_BehavesLikeMerge(t *testing.T) {
	nodes, err := Parse([]byte("vless://u1@n1.example:443#Exit-1"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := Merge(ptSkeleton, nodes)
	if err != nil {
		t.Fatal(err)
	}
	got, res, err := MergeLive(nil, ptSkeleton, nodes, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("MergeLive без live отличается от Merge")
	}
	if len(res.Kept) != 0 || len(res.Detours) != 0 {
		t.Fatalf("отчёт passthrough без live не пуст: %+v", res)
	}
}

// TestMergeLive_RemoveKeepsOperatorArtifacts — subscribe remove трогает
// только локальные артефакты (состояние + копия), живой конфиг остаётся;
// повторный add (state пуст → prevNodes nil) сохраняет ручной операторский
// chain-relay. Тег прошлой подписки без состояния считается операторским
// (владельческий список восстановить неоткуда) — задокументировано в
// operations.md: чистый возврат в статический дом = rm + deploy --only files.
func TestMergeLive_RemoveKeepsOperatorArtifacts(t *testing.T) {
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Old", "server": "198.51.100.41", "server_port": 443, "uuid": "u"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Old"], "default": "sub-Old"},
    {"type": "vless", "tag": "chain-relay", "server": "198.51.100.20", "server_port": 443, "uuid": "op-uuid"}
  ],
  "route": {"final": "sub-proxy", "rules": [{"outbound": "sub-proxy"}]},
  "inbounds": []
}`)
	nodes, err := Parse([]byte("vless://u2@n2.example:443#Exit-2"))
	if err != nil {
		t.Fatal(err)
	}
	merged, res, err := MergeLive(live, ptSkeleton, nodes, nil) // state удалён remove'ом
	if err != nil {
		t.Fatal(err)
	}
	tags := ptOutboundTags(t, merged)
	if _, ok := tags["chain-relay"]; !ok {
		t.Fatalf("операторский chain-relay потерян при add после remove: %v", tags)
	}
	for _, want := range []string{"chain-relay", "sub-Old"} {
		if !containsTag(res.Kept, want) {
			t.Fatalf("отчёт passthrough: Kept = %v, хочу %q внутри", res.Kept, want)
		}
	}
}

func containsTag(tags []string, want string) bool {
	for _, tg := range tags {
		if tg == want {
			return true
		}
	}
	return false
}

// TestPassthrough_ReMarshalByteStable — байт-пин re-marshal (design-P2 17.12):
// Passthrough перекладывает merged через map[string]any + MarshalIndent.
// merged всегда приходит из Merge, который маршалит тем же MarshalIndent над
// map[string]any (ключи сортируются алфавитно, float64-числа и HTML-эскейп
// идентичны) — если живой конфиг не принёс ни одного операторского
// аутбаунда, вывод обязан совпасть байт-в-байт. Нарушится, если кто-то сменит
// энкодер одной из сторон (SetEscapeHTML(false), упорядоченный маршал) —
// тихое преобразование конфигов должно быть поймано здесь.
func TestPassthrough_ReMarshalByteStable(t *testing.T) {
	nodes, err := Parse([]byte("vless://u1@n1.example:443#Exit-1"))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := Merge(ptSkeleton, nodes)
	if err != nil {
		t.Fatal(err)
	}
	// live = результат прошлого apply (тот же merged): все теги kgate-owned
	live := append([]byte(nil), merged...)
	out, res, err := Passthrough(live, merged, []string{"sub-Exit-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, merged) {
		t.Fatalf("re-marshal не байт-стабилен: %d vs %d байт — Passthrough молча преобразует merged", len(out), len(merged))
	}
	if len(res.Kept) != 0 || len(res.Detours) != 0 {
		t.Fatalf("owned-only live дал непустой отчёт: %+v", res)
	}
}

// TestStateNodeTagsAt — канонический читатель состояния: нет файла = (nil, nil)
// (подписка не добавлялась), валидный nodes = список, битый JSON и нестрока в
// nodes = ошибка (fail-loud: тихий пропуск исказил бы владельческий список).
func TestStateNodeTagsAt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "subscribe.json")

	tags, err := stateNodeTagsAt(p)
	if err != nil {
		t.Fatalf("нет файла: ошибка не эмулируется: %v", err)
	}
	if tags != nil {
		t.Fatalf("нет файла: tags = %v, хочу nil", tags)
	}

	if err := os.WriteFile(p, []byte(`{"url":"https://sub.example/feed","nodes":["sub-Exit-1","sub-Exit-2"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tags, err = stateNodeTagsAt(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) != 2 || tags[0] != "sub-Exit-1" || tags[1] != "sub-Exit-2" {
		t.Fatalf("tags = %v, хочу [sub-Exit-1 sub-Exit-2]", tags)
	}

	if err := os.WriteFile(p, []byte(`{"nodes":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := stateNodeTagsAt(p); err == nil {
		t.Fatal("битый JSON не поднял ошибку — passthrough соврёт о владении")
	}

	if err := os.WriteFile(p, []byte(`{"nodes":["sub-Exit-1",42]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := stateNodeTagsAt(p); err == nil {
		t.Fatal("нестрока в nodes не подняла ошибку — тихий пропуск недопустим")
	}
}

// ---- P3-2: пины fail-loud веток Passthrough + member-списки/Skipped
// (фикс-волна TL-гейта 17.12). Всё адресно только на RFC5737. ----

// ptMerged — merged-конфиг из скелета с одним узлом подписки (база для
// Passthrough-пинов).
func ptMerged(t *testing.T) []byte {
	t.Helper()
	nodes, err := Parse([]byte("vless://u1@n1.example:443#Exit-1"))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := Merge(ptSkeleton, nodes)
	if err != nil {
		t.Fatal(err)
	}
	return merged
}

// TestPassthrough_MemberListDeadMemberCleaned — member-список операторского
// selector/urltest с умершим членом (тег прошлой подписки, не переживший
// merge) чистится зеркально detour: выжившие члены остаются в исходном
// порядке, факт чистки — в отчёте Members.
func TestPassthrough_MemberListDeadMemberCleaned(t *testing.T) {
	merged := ptMerged(t)
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Gone", "server": "198.51.100.31", "server_port": 443, "uuid": "u"},
    {"type": "selector", "tag": "op-sel", "outbounds": ["sub-Gone", "op-out", "direct"], "default": "op-out"},
    {"type": "vless", "tag": "op-out", "server": "198.51.100.20", "server_port": 443, "uuid": "op"}
  ],
  "route": {"final": "op-sel", "rules": []},
  "inbounds": []
}`)
	out, res, err := Passthrough(live, merged, []string{"sub-Gone"})
	if err != nil {
		t.Fatal(err)
	}
	tags := ptOutboundTags(t, out)
	members, _ := tags["op-sel"]["outbounds"].([]any)
	if len(members) != 2 || members[0] != "op-out" || members[1] != "direct" {
		t.Fatalf("member-список op-sel не почищен (умерший sub-Gone должен уйти, порядок выживших сохранён): %v", members)
	}
	if len(res.Members) != 1 || res.Members[0] != "op-sel" {
		t.Fatalf("отчёт passthrough: Members = %v, хочу [op-sel]", res.Members)
	}
	if !containsTag(res.Skipped, "sub-Gone") || !containsTag(res.Skipped, "direct") {
		t.Fatalf("kgate-owned теги не в отчёте Skipped: %v", res.Skipped)
	}
}

// TestPassthrough_MemberListEmptiedFails — чистка, опустошившая список
// целиком, = fail-loud: пустой selector/urltest движок не стартует, тихо
// оставить нельзя; ошибка называет тег и remedy.
func TestPassthrough_MemberListEmptiedFails(t *testing.T) {
	merged := ptMerged(t)
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Gone", "server": "198.51.100.31", "server_port": 443, "uuid": "u"},
    {"type": "urltest", "tag": "op-pool", "outbounds": ["sub-Gone"]}
  ],
  "route": {"final": "op-pool", "rules": []},
  "inbounds": []
}`)
	_, _, err := Passthrough(live, merged, []string{"sub-Gone"})
	if err == nil {
		t.Fatal("опустевший member-список не поднял ошибку — движок на таком не стартует")
	}
	if !strings.Contains(err.Error(), "опустел") || !strings.Contains(err.Error(), "op-pool") {
		t.Fatalf("ошибка не называет опустевший список и тег: %v", err)
	}
	if !strings.Contains(err.Error(), "пересоберите") {
		t.Fatalf("ошибка без remedy: %v", err)
	}
}

// TestPassthrough_MemberNonStringFails — нестроковый member = fail-loud:
// файл не похож на валидный конфиг движка.
func TestPassthrough_MemberNonStringFails(t *testing.T) {
	merged := ptMerged(t)
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "selector", "tag": "op-sel", "outbounds": ["direct", 42]}
  ],
  "route": {"final": "op-sel", "rules": []},
  "inbounds": []
}`)
	_, _, err := Passthrough(live, merged, nil)
	if err == nil {
		t.Fatal("нестроковый member не поднял ошибку")
	}
	if !strings.Contains(err.Error(), "не строка") || !strings.Contains(err.Error(), "op-sel") {
		t.Fatalf("ошибка не называет member и список: %v", err)
	}
}

// TestPassthrough_OwnedTagSkippedNotCarried — kgate-owned теги живого конфига
// (скелетные + узлы прошлой подписки) НЕ переносятся (заменяются свежим
// парсом/скелетом), но каждая потеря — в отчёте Skipped.
func TestPassthrough_OwnedTagSkippedNotCarried(t *testing.T) {
	merged := ptMerged(t)
	live := []byte(`{
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443},
    {"type": "vless", "tag": "sub-Old", "server": "198.51.100.41", "server_port": 443, "uuid": "u"},
    {"type": "vless", "tag": "op-out", "server": "198.51.100.20", "server_port": 443, "uuid": "op"}
  ],
  "route": {"final": "hy2-out", "rules": []},
  "inbounds": []
}`)
	out, res, err := Passthrough(live, merged, []string{"sub-Old"})
	if err != nil {
		t.Fatal(err)
	}
	tags := ptOutboundTags(t, out)
	if _, ok := tags["sub-Old"]; ok {
		t.Fatal("узел прошлой подписки перенесён — его заменит свежий парс")
	}
	if _, ok := tags["op-out"]; !ok {
		t.Fatal("операторский op-out потерян")
	}
	if !containsTag(res.Skipped, "hy2-out") || !containsTag(res.Skipped, "sub-Old") {
		t.Fatalf("Skipped должен назвать обе замены (скелетный hy2-out + прошлый узел): %v", res.Skipped)
	}
	if !containsTag(res.Kept, "op-out") {
		t.Fatalf("Kept должен нести операторский аутбаунд: %v", res.Kept)
	}
}

// TestPassthrough_NoTagFails — outbound живого конфига без тега = fail-loud:
// владение не классифицировать.
func TestPassthrough_NoTagFails(t *testing.T) {
	merged := ptMerged(t)
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "server": "198.51.100.20", "server_port": 443, "uuid": "op"}
  ],
  "route": {"final": "direct", "rules": []},
  "inbounds": []
}`)
	_, _, err := Passthrough(live, merged, nil)
	if err == nil {
		t.Fatal("безтеговый outbound не поднял ошибку — владение не классифицировать")
	}
	if !strings.Contains(err.Error(), "без тега") {
		t.Fatalf("ошибка не называет причину: %v", err)
	}
}

// TestPassthrough_DuplicateTagFails — дубль тега в живом конфиге = fail-loud:
// живой движок такого не допускает, дубль = мусорный/чужой файл.
func TestPassthrough_DuplicateTagFails(t *testing.T) {
	merged := ptMerged(t)
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "op-out", "server": "198.51.100.20", "server_port": 443, "uuid": "op"},
    {"type": "vless", "tag": "op-out", "server": "198.51.100.21", "server_port": 443, "uuid": "op2"}
  ],
  "route": {"final": "direct", "rules": []},
  "inbounds": []
}`)
	_, _, err := Passthrough(live, merged, nil)
	if err == nil {
		t.Fatal("дубль тега не поднял ошибку")
	}
	if !strings.Contains(err.Error(), "дубль") || !strings.Contains(err.Error(), "op-out") {
		t.Fatalf("ошибка не называет дубль и тег: %v", err)
	}
}

// TestPassthrough_InvalidLiveJSONFails — невалидный JSON живого конфига =
// ошибка парсинга (не «чистый роутер», не тихий пропуск passthrough).
func TestPassthrough_InvalidLiveJSONFails(t *testing.T) {
	merged := ptMerged(t)
	_, _, err := Passthrough([]byte("{не-JSON"), merged, nil)
	if err == nil {
		t.Fatal("невалидный JSON живого конфига не поднял ошибку")
	}
	if !strings.Contains(err.Error(), "живой конфиг") {
		t.Fatalf("ошибка не указывает на живой конфиг: %v", err)
	}
}

// ---- порт-хоппинг hysteria2 (слайс hy2-porthop, поле 19.12) ----

// TestParseHysteria2_PortHopping_LiveFeedForm — живая форма фида
// (синтетические креды): мультипорт в authority + percent-encoded auth +
// obfs + sni. До фикса url.Parse падал на «invalid port ":443,20000-50000"
// after host» и валил ВСЮ подписку.
func TestParseHysteria2_PortHopping_LiveFeedForm(t *testing.T) {
	uri := "hysteria2://subuser%3Asubpass@cdn.example.com:443,20000-50000/" +
		"?obfs=salamander&obfs-password=obfspw&sni=cdn.example.com#Hop-Node"
	n, err := parseHysteria2(uri)
	if err != nil {
		t.Fatal(err)
	}
	if n.Outbound["server"] != "cdn.example.com" || n.Outbound["server_port"] != 443 {
		t.Fatalf("server/port: %+v", n.Outbound)
	}
	// auth percent-decoded: %3A в userinfo — двоеточие user:pass
	if n.Outbound["password"] != "subuser:subpass" {
		t.Fatalf("password: %+v", n.Outbound["password"])
	}
	// sing-box server_ports: end ИНКЛЮЗИВНЫЙ (sing-quic hysteria.ParsePorts,
	// `i <= end`, пиннутый sing-box 1.14.4 — бинарник поле принял) → форма
	// URI «a-b» тоже инклюзивна, числа переносятся БЕЗ +1; одиночные как
	// «p:p» (ParsePorts отклоняет записи без «:»).
	want := []string{"443:443", "20000:50000"}
	if !reflect.DeepEqual(n.ServerPorts, want) {
		t.Fatalf("ServerPorts = %v, want %v", n.ServerPorts, want)
	}
	if !reflect.DeepEqual(n.Outbound["server_ports"], want) {
		t.Fatalf("outbound server_ports: %+v", n.Outbound["server_ports"])
	}
	obfs, ok := n.Outbound["obfs"].(map[string]any)
	if !ok || obfs["type"] != "salamander" || obfs["password"] != "obfspw" {
		t.Fatalf("obfs: %+v", n.Outbound["obfs"])
	}
	tls, ok := n.Outbound["tls"].(map[string]any)
	if !ok || tls["server_name"] != "cdn.example.com" {
		t.Fatalf("tls: %+v", n.Outbound["tls"])
	}
}

// TestParseHysteria2_PortHopping_Hy2AliasRangeOnly — алиас hy2:// и список
// из одного диапазона (без одиночного порта): server_port = начало диапазона.
func TestParseHysteria2_PortHopping_Hy2AliasRangeOnly(t *testing.T) {
	n, err := parseHysteria2("hy2://pw@r.example:20000-50000/?sni=r.example#x")
	if err != nil {
		t.Fatal(err)
	}
	if n.Outbound["server_port"] != 20000 {
		t.Fatalf("server_port: %+v", n.Outbound)
	}
	if want := []string{"20000:50000"}; !reflect.DeepEqual(n.ServerPorts, want) {
		t.Fatalf("ServerPorts = %v, want %v", n.ServerPorts, want)
	}
}

// TestParseHysteria2_PortHopping_MultiSingles — список одиночных портов.
func TestParseHysteria2_PortHopping_MultiSingles(t *testing.T) {
	n, err := parseHysteria2("hysteria2://pw@m.example:443,8443,9000/#x")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"443:443", "8443:8443", "9000:9000"}
	if !reflect.DeepEqual(n.ServerPorts, want) {
		t.Fatalf("ServerPorts = %v, want %v", n.ServerPorts, want)
	}
	if n.Outbound["server_port"] != 443 {
		t.Fatalf("server_port: %+v", n.Outbound)
	}
}

// TestParseHysteria2_PortHopping_Negatives — мусорные списки портов:
// чистая контент-фри ошибка, ничего не эхоится.
func TestParseHysteria2_PortHopping_Negatives(t *testing.T) {
	bad := []string{
		"hysteria2://pw@h.example:443,abc/?x",     // мусор вместо порта
		"hysteria2://pw@h.example:443,/?x",        // пустой элемент списка
		"hysteria2://pw@h.example:,443/?x",        // пустой элемент в начале
		"hysteria2://pw@h.example:0-500/?x",       // 0 вне 1..65535
		"hysteria2://pw@h.example:1-70000/?x",     // верх вне 65535
		"hysteria2://pw@h.example:50000-20000/?x", // реверс диапазона
		"hysteria2://pw@h.example:443-/?x",        // оборванный диапазон
		"hysteria2://pw@h.example:+443-500/?x",    // не цифры
		"hysteria2://pw@:443,50000-20000/?x",      // пустой host
	}
	for i, uri := range bad {
		n, err := parseHysteria2(uri)
		if err == nil {
			t.Fatalf("case %d: ожидалась ошибка, получен %+v", i, n)
		}
		msg := err.Error()
		for _, secret := range []string{"h.example", "pw", "443", "50000", "20000", "abc"} {
			if strings.Contains(msg, secret) {
				t.Fatalf("case %d: ошибка эхоит часть URI (%q): %v", i, secret, msg)
			}
		}
	}
}

// TestParseHysteria2_SinglePort_NoServerPorts — регрессия одно-портовой
// формы: путь через url.Parse не изменился, hop-полей нет, omitempty держит
// маршал (и фид-хэш NodesFeedHash старых подписок) байт-в-байт прежним —
// иначе апгрейд даст ложное «фид изменился» на первом цикле refresh.
func TestParseHysteria2_SinglePort_NoServerPorts(t *testing.T) {
	n, err := parseHysteria2("hysteria2://secretpw@hy2.example.net:8443/?sni=hy2.example.net&obfs=salamander&obfs-password=obfspw#Backup-HY2")
	if err != nil {
		t.Fatal(err)
	}
	if n.ServerPorts != nil {
		t.Fatalf("ServerPorts у одно-портовой формы: %v", n.ServerPorts)
	}
	if _, ok := n.Outbound["server_ports"]; ok {
		t.Fatalf("outbound несёт server_ports у одно-портовой формы: %+v", n.Outbound)
	}
	b, err := json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "server_ports") {
		t.Fatalf("server_ports просочился в маршал одно-портового узла: %s", b)
	}
}

// TestParseURIList_PortHoppingEndToEnd — живая строка фида сквозь
// диспетчер parseURIList (и через base64-обёртку, как фид приходит реально).
func TestParseURIList_PortHoppingEndToEnd(t *testing.T) {
	line := "hysteria2://subuser%3Asubpass@cdn.example.com:443,20000-50000/?obfs=salamander&obfs-password=obfspw&sni=cdn.example.com#Hop-Node"
	for _, payload := range []string{line, base64.StdEncoding.EncodeToString([]byte(line))} {
		nodes, err := Parse([]byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 1 {
			t.Fatalf("nodes = %d, want 1", len(nodes))
		}
		want := []string{"443:443", "20000:50000"}
		if !reflect.DeepEqual(nodes[0].ServerPorts, want) {
			t.Fatalf("ServerPorts = %v, want %v", nodes[0].ServerPorts, want)
		}
	}
}

// TestParseErrors_ContentFree_NoCredentialEcho — дефект утечки 19.12:
// внутренняя ошибка url.Parse эхоила сырой URI с паролем (терминал/лог
// 0644). Свип по семейству: битый мультипорт-список при живых кредах —
// наружу только номер строки и схема, ни пароля, ни host, ни текстов net/url.
func TestParseErrors_ContentFree_NoCredentialEcho(t *testing.T) {
	const (
		pass = "top-secret-pw-9137"
		host = "cdn-private.example.net"
	)
	cases := []string{
		"hysteria2://bob%3A" + pass + "@" + host + ":443,xx-yy/?obfs=salamander&obfs-password=" + pass,
		"hysteria2://bob:" + pass + "@" + host + ":443,50000-20000/?x",
		"hysteria2://bob%3A" + pass + "@:443,abc/?x",
		// путь до url.Parse (список портов валиден, эхо печатает весь URI):
		// битый percent-escape
		"hysteria2://bob%3A" + pass + "@" + host + ":443,20000-50000/%zz?obfs-password=" + pass,
		// битый IPv6-host после пересборки канонического URI
		"hysteria2://bob%3A" + pass + "@[gg::1]:443,20000-50000/?x",
		"vless://uuid-" + pass + "@" + host + ":443,500/?x",
		"trojan://" + pass + "@" + host + ":443,500/?x",
		"ss://user:" + pass + "@" + host + ":443,500/?x",
	}
	for i, uri := range cases {
		_, err := parseURIList(uri)
		if err == nil {
			t.Fatalf("case %d: ожидалась ошибка", i)
		}
		msg := err.Error()
		for _, secret := range []string{pass, host, "bob", "uuid-", "invalid port", "net/url"} {
			if strings.Contains(msg, secret) {
				t.Fatalf("case %d: утечка в ошибке (%q): %v", i, secret, msg)
			}
		}
		if !strings.Contains(msg, "строка 1 (") {
			t.Fatalf("case %d: нет обёртки «строка N (схема)»: %v", i, msg)
		}
	}
}

// TestParseHysteria2_PortHopping_UnbracketedColonHostRejected — P3-1
// ревью hy2-porthop: сплиттер вовлекался на мусорных unbracketed-хостах
// с «:» — старый код отвергал весь URI на url.Parse, новый принимал бы
// мусорный узел (RawServer с хвостовым «:», фиктивные server_ports).
// Fail-loud как прежде: обе формы — ошибка, узел НЕ создаётся,
// содержимое URI не эхоится.
func TestParseHysteria2_PortHopping_UnbracketedColonHostRejected(t *testing.T) {
	bad := []string{
		"hysteria2://pw@fe80::1-443/?x",
		"hysteria2://pw@host::443-500/?x",
	}
	for i, uri := range bad {
		n, err := parseHysteria2(uri)
		if err == nil {
			t.Fatalf("case %d: мусорный узел принят: %+v", i, n)
		}
		msg := err.Error()
		for _, secret := range []string{"pw", "fe80", "host::", "443"} {
			if strings.Contains(msg, secret) {
				t.Fatalf("case %d: ошибка эхоит часть URI (%q): %v", i, secret, msg)
			}
		}
	}
}

// ---- микро-раунд-10 (финальный пин-слайс, волна-12b) ----

// TestMergeLive_Passthrough_TagCollisionIdenticalBodyKept — идемпотент-ветка
// carve-out на fresh-node коллизии (мр-10 W12b-docs+quality+design, P2):
// requirements.md:54 дополнен исключением — глубоко идентичное тело
// live-vs-merged (порядок JSON-ключей не важен) = no-op keep, НЕ отмена;
// потери контента нет (повторный apply того же фида при потерянном/пустом
// prevNodes). Различающееся тело при той же коллизии — отдельный
// fail-loud-путь («переименуйте», TestMergeLive_Passthrough_TagCollisionFails).
func TestMergeLive_Passthrough_TagCollisionIdenticalBodyKept(t *testing.T) {
	nodes, err := Parse([]byte("vless://u9@n9.example:443#Exit-9"))
	if err != nil {
		t.Fatal(err)
	}
	// первый apply: merged = скелет + узел sub-Exit-9 + селектор
	first, _, err := MergeLive(nil, ptSkeleton, nodes, nil)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)
	// повторный apply того же фида при ПОТЕРЯННОМ состоянии (prevNodes
	// пуст): узел живого конфига не классифицирован owned → коллизия с
	// тегом свежей подписки; тело глубоко идентично (тот же парс) →
	// идемпотент-Kept, не «переименуйте и повторите»
	merged, res, err := MergeLive(first, ptSkeleton, nodes, nil)
	if err != nil {
		t.Fatalf("идентичная пара live-vs-свежий узел уронила apply (carve-out requirements.md:54 не доставлен): %v", err)
	}
	if !containsTag(res.Kept, "sub-Exit-9") {
		t.Fatalf("идемпотентный узел не в Kept: Kept = %v, Skipped = %v", res.Kept, res.Skipped)
	}
	if !strings.Contains(logBuf.String(), "идемпотентно") || !strings.Contains(logBuf.String(), "sub-Exit-9") {
		t.Fatalf("нет громкой строки «идемпотентно»: лог = %q", logBuf.String())
	}
	tags := ptOutboundTags(t, merged)
	if tags["sub-Exit-9"]["uuid"] != "u9" {
		t.Fatalf("узел sub-Exit-9 перекроен: %+v", tags["sub-Exit-9"])
	}
}

// TestOwnedTags_ExactComposition — пин СОСТАВА множества kgate-owned
// (мр-10 W12b-QA P3-3: прежний recognize-пин был membership-only — ловил
// только удаление тега из списка; список kgateRuntimeTags снесён
// ре-ворком d148cef, единственный источник классификации — ownedTags).
// Расширение скелетного набора лишним тегом молча уводит операторские
// аутбаунды с этим тегом в Skipped; новый runtime-тег ВНЕ набора уходит в
// сторону Kept (безопасное направление). AST-нога скана
// entry_fallback/entry_failover на outbound-тег-константы отклонена как
// недёшево-избыточная: списка больше нет, источник тега фолбэка —
// константа subscribe.RuntimeTagFallback с компиляционным алиасом демона
// (fallbackOutbound, расхождение = ошибка компиляции).
func TestOwnedTags_ExactComposition(t *testing.T) {
	owned := ownedTags(nil)
	if len(owned) != 3 {
		t.Fatalf("скелетный набор kgate-owned разросся (%v) — лишний тег молча уведёт операторские аутбаунды в Skipped", owned)
	}
	for _, tg := range []string{legacyTag, selectorTag, directTag} {
		if !owned[tg] {
			t.Fatalf("скелетный тег %q выпал из ownedTags — классификация владельческих тегов слепа", tg)
		}
	}
	if owned[RuntimeTagFallback] {
		t.Fatal("reality-out классифицирован kgate-owned — против requirements.md:54 (операторский, идемпотент-Kept)")
	}
	withPrev := ownedTags([]string{"sub-Old"})
	if len(withPrev) != 4 || !withPrev["sub-Old"] {
		t.Fatalf("prevNodes не вошли в ownedTags: %v", withPrev)
	}
}

// TestPassthrough_CopyOnlyReported — не-скелетный тег merged-копии,
// отсутствующий в живом конфиге (оператор вывел reality-out из живого
// конфига), попадает в отчёт CopyOnly и в громкую строку CopyOnlyNotice —
// «никаких тихих перезаписей» (мр-10 W12b-sec): деплой молча ре-заливал
// выведенный тег из apply-копии. Скелетные теги (sub-proxy/direct) и узлы
// свежего фида (freshTags на MergeLive-пути) в отчёт не попадают.
func TestPassthrough_CopyOnlyReported(t *testing.T) {
	// apply-копия несёт reality-out; живой конфиг — нет (оператор вывел)
	copyCfg := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1"], "default": "sub-Exit-1"},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443, "uuid": "apply-uuid"}
  ],
  "route": {"final": "sub-proxy", "rules": []},
  "inbounds": []
}`)
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1"], "default": "sub-Exit-1"}
  ],
  "route": {"final": "sub-proxy", "rules": []},
  "inbounds": []
}`)
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)
	_, res, err := Passthrough(live, copyCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.CopyOnly) != 1 || res.CopyOnly[0] != RuntimeTagFallback {
		t.Fatalf("CopyOnly = %v, хочу [reality-out] (скелетные теги и живущие в live — не CopyOnly)", res.CopyOnly)
	}
	notice := res.CopyOnlyNotice()
	if notice == "" || !strings.Contains(notice, RuntimeTagFallback) || !strings.Contains(notice, "отсутствующие в живом конфиге") {
		t.Fatalf("громкая строка CopyOnly не называет тег/класс: %q", notice)
	}
	// MergeLive-путь: узлы свежего фида исключены (freshTags) — узел,
	// отсутствующий в live, не попадает в CopyOnly (спама нет)
	nodes, err := Parse([]byte("vless://u1@n1.example:443#Exit-1"))
	if err != nil {
		t.Fatal(err)
	}
	liveWithoutNode := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1"], "default": "sub-Exit-1"}
  ],
  "route": {"final": "sub-proxy", "rules": []},
  "inbounds": []
}`)
	_, resFresh, err := MergeLive(liveWithoutNode, ptSkeleton, nodes, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(resFresh.CopyOnly) != 0 {
		t.Fatalf("узел свежего фида (freshTags) попал в CopyOnly — спам на каждом apply: %v", resFresh.CopyOnly)
	}
}

// TestPassthrough_SkippedUnchangedDiscriminated — кри-волф канала потери
// (мр-10 W12b-sec): kgate-owned с идентичным телом live-vs-merged (direct
// переносится в merged из скелета байт-в-байт) — в SkippedUnchanged
// (штатная замена, агрегатная строка потребителя); различающееся тело
// (ручная правка оператора) остаётся в SkippedChanged — настоящая потеря.
func TestPassthrough_SkippedUnchangedDiscriminated(t *testing.T) {
	merged := ptMerged(t) // direct {"type":"direct","tag":"direct"} из скелета
	identical := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["direct"], "default": "direct"}
  ],
  "route": {"final": "sub-proxy", "rules": []},
  "inbounds": []
}`)
	_, res, err := Passthrough(identical, merged, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !containsTag(res.Skipped, directTag) {
		t.Fatalf("direct не в Skipped: %v", res.Skipped)
	}
	if !containsTag(res.SkippedUnchanged, directTag) {
		t.Fatalf("идентичное тело direct не распознано штатной заменой: SkippedUnchanged = %v", res.SkippedUnchanged)
	}
	if changed := res.SkippedChanged(); containsTag(changed, directTag) {
		t.Fatalf("кри-волф: идентичный direct в SkippedChanged (настоящая потеря): %v", changed)
	}
	// различающееся тело (ручная правка direct) — настоящая потеря
	handEdited := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct", "domain_resolver": "198.51.100.53"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["direct"], "default": "direct"}
  ],
  "route": {"final": "sub-proxy", "rules": []},
  "inbounds": []
}`)
	_, res2, err := Passthrough(handEdited, merged, nil)
	if err != nil {
		t.Fatal(err)
	}
	if containsTag(res2.SkippedUnchanged, directTag) {
		t.Fatalf("правленый direct классифицирован штатной заменой — потеря замаскирована: %v", res2.SkippedUnchanged)
	}
	if changed := res2.SkippedChanged(); !containsTag(changed, directTag) {
		t.Fatalf("правленый direct не в SkippedChanged (настоящая потеря): %v", changed)
	}
}

// TestMergeLive_CLIPath_CopyOnlyStructurallyEmpty — пин структурной пустоты
// CopyOnly на apply-пути CLI (обещание printPassthroughReport, main.go:
// «CopyOnlyNotice на этом пути НЕ печатается — и не должна»): CLI идёт через
// MergeLive со СКАЛЕТОМ examples/etc/sing-box/config.json (go:embed
// subscribeSkeleton в main.go) — outbounds скелета только owned-константы
// (hy2-out legacy + direct), merged несёт {direct, sub-proxy} ∪ узлы фида
// (freshTags), каждый тег mergedByTag ∈ owned ∪ seen ∪ fresh → CopyOnly
// структурно пуст. Мутация «скелет обзавёлся не-owned outbound-тегом» красит
// состав-пин; мутация «Merge/MergeLive стал нести лишние скелетные теги или
// потерял freshTags» красит пустоту пути — и тогда CLI обязан начать
// печатать CopyOnlyNotice (верни печать в printPassthroughReport).
func TestMergeLive_CLIPath_CopyOnlyStructurallyEmpty(t *testing.T) {
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("скелет CLI apply (../../examples/etc/sing-box/config.json) не читается: %v", err)
	}
	// состав скелета: outbound-теги только owned-константы — первый шаг
	// мутации («скелет обзавёлся не-owned тегом») ловится здесь
	var skelCfg struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(skel, &skelCfg); err != nil {
		t.Fatalf("скелет CLI apply не парсится: %v", err)
	}
	if len(skelCfg.Outbounds) == 0 {
		t.Fatalf("скелет CLI apply без outbounds — форма изменилась, переосмысли пин")
	}
	owned := ownedTags(nil)
	for _, ob := range skelCfg.Outbounds {
		if !owned[ob.Tag] {
			t.Fatalf("скелет CLI apply обзавёлся не-owned outbound-тегом %q — apply-путь может перестать быть пустым по CopyOnly; верни печать CopyOnlyNotice в printPassthroughReport и пересмотри пин", ob.Tag)
		}
	}
	// apply-форма: живой конфиг с owned-тегами (прошлая подписка + скелетные)
	// и операторским reality-out; фид несёт один живущий и один НОВЫЙ узел
	// (классика refresh: без freshTags новый узел спамил бы CopyOnly на
	// каждом apply)
	live := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443, "uuid": "u1"},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443, "uuid": "op-uuid"},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1", "reality-out"], "default": "sub-Exit-1"}
  ],
  "route": {"final": "sub-proxy"},
  "inbounds": []
}`)
	nodes, err := Parse([]byte("vless://u1@n1.example:443#Exit-1\nvless://u2@n2.example:443#Exit-2"))
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)
	_, res, err := MergeLive(live, skel, nodes, []string{"sub-Exit-1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.CopyOnly) != 0 {
		t.Fatalf("CopyOnly на apply-пути CLI не пуст (%v) — путь перестал быть структурно пустым; CLI обязан начать печатать CopyOnlyNotice (main.go)", res.CopyOnly)
	}
	// чистый роутер (nil live = поведение Merge) — путь обязан молчать так же
	_, resClean, err := MergeLive(nil, skel, nodes, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(resClean.CopyOnly) != 0 {
		t.Fatalf("CopyOnly на nil-live (чистый роутер) не пуст: %v", resClean.CopyOnly)
	}
}
