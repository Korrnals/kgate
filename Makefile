# kgate — сборка и артефакты
# Полный пайплайн: make build (скачает sing-box, соберёт kgate arm64 + хостовый,
# упакует payload для деплоя). Реальные конфиги кладутся в local/etc/* (gitignored),
# при их отсутствии используются examples/etc/*.
# Артефакты релиза: make release-binaries (Go-бинари) + make ipk (Entware-пакет).

SINGBOX_VER := 1.14.4
# MUSL static: Keenetic lacks a glibc loader (field 2026-11-11: dynamic binary = "not found")
SB_URL := https://github.com/SagerNet/sing-box/releases/download/v$(SINGBOX_VER)/sing-box-$(SINGBOX_VER)-linux-arm64-musl.tar.gz
VERSION := $(shell cat VERSION 2>/dev/null || echo 0.0.0-dev)
# Пин тулчейна: runner release-pipeline несёт go1.25.12 c GOTOOLCHAIN=local,
# а stdlib содержит called-уязвимости: волна 1.27.4 (GO-2026-6611..6617,
# GO-2026-6809, GO-2026-6859) и волна 1.27.5 (net/http+http2, mime/multipart,
# encoding/json — 6 called на 1.27.4, security-гейт 2026-12-15).
# GOTOOLCHAIN тут перекрывает runner'овский local — все сборки/гейты идут на
# одном тулчейне с чистым stdlib (голос: runner качает тулчейн при первом запуске).
export GOTOOLCHAIN := go1.27.5
# -s -w: strip debug tables — ~14.3MB → ~10-11MB (мало места на встроенных дисках роутеров)
LDFLAGS := -s -w -X kgate/internal/build.Version=$(VERSION)
# каталог релизных артефактов (goreleaser-хук разводит свои ipk в отдельный
# каталог — dist/ goreleaser держит под собой и требует пустым)
DIST_DIR ?= dist
# источник etc-дерева для payload: local/etc (реальные) или examples/etc (шаблоны)
ETC_DIR := $(if $(wildcard local/etc/sing-box/config.json),local/etc,examples/etc)

ensure-empty:
	@if [ ! -f internal/deploy/payload.tgz ]; then cp internal/deploy/payload.embed.tgz internal/deploy/payload.tgz; fi

build/kgate-arm64: ensure-empty
	@mkdir -p build
	GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o build/kgate-arm64 .

# upx-сжатие (если установлен): payload-бинари для роутера — flash/место критичны
# (релизные клиентские архивы не сжимаем — darwin-совместимость)
UPX := $(shell command -v upx 2>/dev/null)
build/sing-box:
	@mkdir -p build
	@if [ -f build/sing-box.local ]; then cp -f build/sing-box.local build/sing-box; \
	  echo "sing-box: локальный файл (offline-сборка)"; else \
	  curl -sSL --retry 3 -o build/sb.tgz "$(SB_URL)" && \
	  tar -xzf build/sb.tgz -C build --strip-components=1 --wildcards '*/sing-box' && \
	  rm -f build/sb.tgz; fi
	@chmod +x build/sing-box
	@if [ -n "$(UPX)" ]; then $(UPX) -q --best build/sing-box && echo "sing-box: upx-сжат"; else echo "sing-box: upx не найден — без сжатия"; fi

# ВНИМАНИЕ: payload (включая ndm-commands.sh) ВШИВАЕТСЯ в бинарь при сборке.
# Правка examples/ndm-commands.sh без `make build` деплоит СТАРЫЙ скрипт
# (field lesson 2026-11-11: deploy разлил старые описания политик).
payload: build/kgate-arm64 build/sing-box
	@$(MAKE) --no-print-directory payload-common ETC_DIR=$(ETC_DIR)

# санитизированный payload для релизных бинарей: ТОЛЬКО examples/etc —
# деплой из релиза ставит стек с шаблонным конфигом (плейсхолдеры), реальные
# креды в релизы не попадают by construction (урок инцидента v1.3.1)
payload-release: build/kgate-arm64 build/sing-box
	@$(MAKE) --no-print-directory payload-common ETC_DIR=examples/etc

payload-common:
	@cp -f examples/S99kgate examples/ndm-commands.sh build/
	@mkdir -p build/root/opt/etc/sing-box/rulesets build/root/opt/etc/ssh
	@cp -f $(ETC_DIR)/sing-box/config.json build/root/opt/etc/sing-box/config.json
	@cp -f $(ETC_DIR)/sing-box/rulesets/*.srs build/root/opt/etc/sing-box/rulesets/ 2>/dev/null || true
	@cp -f $(ETC_DIR)/ssh/authorized_keys build/root/opt/etc/ssh/authorized_keys
	@cp -f $(ETC_DIR)/passwd build/root/opt/etc/passwd
	@tar -czf internal/deploy/payload.tgz -C build kgate-arm64 sing-box S99kgate ndm-commands.sh root
	@ls -la internal/deploy/payload.tgz | awk '{print "payload: " $$5 " bytes (ETC_DIR=$(ETC_DIR))"}'

build: payload
	go build -tags kgate_real_payload -ldflags "$(LDFLAGS)" -o kgate .

# релизные Go-бинари: демон/клиент для роутера (arm64) и оператора (amd64)
# CGO_ENABLED=0 — оба бинаря должны быть статическими Go-исполняемыми файлами
# (без пина нативная amd64-сборка линкуется динамически через cgo)
release-binaries: ensure-empty
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/kgate-$(VERSION)-linux-arm64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/kgate-$(VERSION)-linux-amd64 .
	@ls -la $(DIST_DIR)/

# Entware .ipk: бинарник + init-скрипт + конфиг-пример; ставится opkg install
ipk: release-binaries build/sing-box
	@IPK_DIR=$(IPK_DIR) scripts/build-ipk.sh $(VERSION) $(DIST_DIR)/kgate-$(VERSION)-linux-arm64 build/sing-box

install-cli: build
	@mkdir -p ~/.local/bin && cp kgate ~/.local/bin/ && echo "установлен: ~/.local/bin/kgate"

# Обновить vendored CA-пул (Mozilla via curl.se) — делать перед релизом.
update-ca-bundle:
	@mkdir -p assets
	@curl -sSL --retry 3 -o assets/ca-bundle.crt https://curl.se/ca/cacert.pem
	@awk 'BEGIN{n=0} /BEGIN CERTIFICATE/{n++} END{print "CA bundle обновлён: " n " сертификатов"}' assets/ca-bundle.crt

# --- release-pipeline verify gates (make verify/lint/test/security) ----------
verify: ensure-empty ## compile all packages (embed needs the payload stub on fresh checkouts)
	go build ./...
lint: ensure-empty ## gofmt + go vet
	@out=$$(gofmt -l . 2>/dev/null); if [ -n "$$out" ]; then echo "gofmt needed: $$out"; exit 1; fi
	go vet ./...
test: ensure-empty ## go test ./...
	go test ./...
security: ## govulncheck на запиненном тулчейне: go run собирает analyzer тем же GOTOOLCHAIN —
## преbuilt-бинарь другой эпохи (напр. go1.25 на runner'е) не читает stdlib 1.26+
	go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...

clean:
	rm -rf build dist internal/deploy/payload.tgz kgate

# --- mipsel legacy (KN-1810 / MT7621 / EAEU) --------------------------------
# Жёсткие пины поля: go1.25+ рантайм замерзает в serve на ядре 4.9-ndm-5
# (futex_wait, поле 2026-11-30), go1.27 — SIGSEGV на init; mipsle-пин поднят
# go1.23.4 -> go1.24.13 (последний патч 1.24-линии: go.mod 1.24.0 требует
# минимум 1.24). FIELD-TEST REQUIRED at KN-1810 (M1): go1.24 на ядре
# 4.9-ndm-5 в поле НЕ тестирован — до прогона mipsle-артефакты в поле не
# выпускать; fallback при замерзании — documented known-limitation (LAN-only
# posture), решение на M1. go.mod держать на 1.24: фиксы x/crypto (v0.52.0+
# закрыли 7 CVE, v0.56.0 ещё 2) требуют go 1.25.0+/1.26.0 — недостижимо здесь.
# sing-box для mipsle готовых musl-бинарей не существует: сборка из исходников
# (SB_SRC) или локальный файл build/sing-box-mipsle.local (например, снятый
# с живого роутера).
# Член payload'а называется kgate-arm64 (deploy Files() ждёт это имя) —
# mipsle-бинарь кладётся в payload под ним.
MIPSLE_ENV := CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat
SB_SRC ?= /root/sing-box-src

build/kgate-mipsle: ensure-empty
	@mkdir -p build
	GOTOOLCHAIN=go1.24.13 $(MIPSLE_ENV) go build -ldflags "$(LDFLAGS)" -o build/kgate-mipsle .

build/sing-box-mipsle:
	@mkdir -p build
	@if [ -f build/sing-box-mipsle.local ]; then cp -f build/sing-box-mipsle.local build/sing-box-mipsle; \
	  echo "sing-box-mipsle: локальный файл (проверенный движок)"; elif [ -d "$(SB_SRC)" ]; then \
	  (cd "$(SB_SRC)" && GOTOOLCHAIN=go1.25.6 CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
	    go build -tags "with_utls,with_clash_api" -trimpath -ldflags "-s -w" -o "$(CURDIR)/build/sing-box-mipsle" ./cmd/sing-box) && \
	  echo "sing-box-mipsle: собран из $(SB_SRC) (без QUIC — hysteria2/tuic недоступны на 32-bit mips)"; else \
	  echo "sing-box-mipsle: нет $(SB_SRC) и нет build/sing-box-mipsle.local"; exit 1; fi
	@chmod +x build/sing-box-mipsle

payload-mipsel: build/kgate-mipsle build/sing-box-mipsle
	@$(MAKE) --no-print-directory payload-mipsel-common ETC_DIR=$(ETC_DIR)

payload-mipsel-common:
	@cp -f examples/S99kgate examples/ndm-commands.sh build/
	@cp -f build/kgate-mipsle build/kgate-arm64
	@cp -f build/sing-box-mipsle build/sing-box
	@mkdir -p build/root/opt/etc/sing-box/rulesets build/root/opt/etc/ssh
	@cp -f $(ETC_DIR)/sing-box/config.json build/root/opt/etc/sing-box/config.json
	@cp -f $(ETC_DIR)/sing-box/rulesets/*.srs build/root/opt/etc/sing-box/rulesets/ 2>/dev/null || true
	@cp -f $(ETC_DIR)/ssh/authorized_keys build/root/opt/etc/ssh/authorized_keys
	@cp -f $(ETC_DIR)/passwd build/root/opt/etc/passwd
	@tar -czf internal/deploy/payload.tgz -C build kgate-arm64 sing-box S99kgate ndm-commands.sh root
	@ls -la internal/deploy/payload.tgz | awk '{print "payload-mipsel: " $$5 " bytes (ETC_DIR=$(ETC_DIR))"}'

# деплойер для ноутбука (amd64) с ВШИТЫМ mipsle-payload: пушится в ветку,
# запускается в WSL против роутера. Хостовый бинарь — ядро 4.9-ndm-5 не
# касается его рантайма: глобальный GOTOOLCHAIN (go1.27.5), НЕ mipsle-пин.
build-mipsel: payload-mipsel
	CGO_ENABLED=0 go build -tags kgate_real_payload -ldflags "$(LDFLAGS)" -o kgate-deployer .

ipk-mipsel: build/kgate-mipsle build/sing-box-mipsle
	@mkdir -p $(DIST_DIR)
	@sed 's/ARCH="aarch64-3.10"/ARCH="mipsel-3.4"/' scripts/build-ipk.sh > build/build-ipk-mipsel.sh
	@IPK_DIR=$(DIST_DIR) bash build/build-ipk-mipsel.sh $(VERSION)-mipsel build/kgate-mipsle build/sing-box-mipsle

clean-mipsel:
	rm -f build/kgate-mipsle build/sing-box-mipsle build/kgate-arm64 build/sing-box build/sing-box-mipsle.local build/build-ipk-mipsel.sh kgate-deployer internal/deploy/payload.tgz


.PHONY: ensure-empty build/sing-box payload payload-release payload-common build release-binaries ipk install-cli update-ca-bundle verify lint test security clean build/kgate-mipsle build/sing-box-mipsle payload-mipsel payload-mipsel-common build-mipsel ipk-mipsel clean-mipsel
