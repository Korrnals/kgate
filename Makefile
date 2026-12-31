# kgate — сборка и артефакты (два модуля с волны F Phase 3, ADR-0006:
# root=kgate роутерный артефакт ≤go1.24 без ssh; ./deployer=kgate-deployer
# лэптоп-бинарь с деплой-семьей и x/crypto).
# Полный пайплайн: make build (скачает sing-box, соберёт kgate arm64 + хостовый,
# упакует payload для деплоя). Реальные конфиги кладутся в local/etc/* (gitignored),
# при их отсутствии используются examples/etc/*.
# Артефакты релиза: make release-binaries (Go-бинари) + make ipk (Entware-пакет).

# arm64 engine line (tracks install.sh SINGBOX_VER — scripts/tests gate).
# 1.14.11 = the field version since v1.19.2 (scp'd reference, bit-parity;
# binary sha256 64063d77… re-verified by fresh download 2026-12-25, tarball
# sha256 matches the GitHub API digest). The v1.19.3 ipk carried 1.14.10 —
# this pin lagged the field; mipsle (SB_MIPSLE_VER below) stays on its own
# field-tested line at 1.14.10.
SINGBOX_VER := 1.14.11
# MUSL static: Keenetic lacks a glibc loader (field 2026-11-11: dynamic binary = "not found")
SB_URL := https://github.com/SagerNet/sing-box/releases/download/v$(SINGBOX_VER)/sing-box-$(SINGBOX_VER)-linux-arm64-musl.tar.gz
# Пин arm64-движка (трекает SINGBOX_VER; R16 C1 / security SC-1): ассет и sha256
# сверены ОФИЦИАЛЬНЫМ скачиванием SB_URL 2026-12-30 (build/sb.tgz → sha256sum до
# распаковки) и кросс-подтверждены тем же значением SINGBOX_SHA256_arm64 в
# scripts/install.sh:40 (GitHub API digest, re-verified 2026-12-25). При бампе
# SINGBOX_VER — пересчитать и обновить ЗДЕСЬ и в install.sh (см.
# docs/admin/requirements.md; форма зеркала mipsle-блока ниже).
SB_SHA256 := e3baa266d0cdc3e893802c49464455fc043cf0e2712946ea438d01aad2a0624a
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
	@if [ ! -f deployer/internal/deploy/payload.tgz ]; then cp deployer/internal/deploy/payload.embed.tgz deployer/internal/deploy/payload.tgz; fi

# build/kgate-arm64 — РОУТЕРНЫЙ артефакт (root-модуль, serve + роутерные
# глаголы + заглушки деплой-семьи): в него не входит ssh/x/crypto
# (инвариант F3, `go list -deps . | grep ^golang.org/x/crypto` пуст). Член
# payload носит имя kgate-arm64 — deploy (kgate-deployer) кладёт его на
# роутер как /opt/sbin/kgate.
build/kgate-arm64: ensure-empty
	@mkdir -p build
	GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o build/kgate-arm64 .

# upx-сжатие (если установлен): payload-бинари для роутера — flash/место критичны
# (релизные клиентские архивы не сжимаем — darwin-совместимость)
UPX := $(shell command -v upx 2>/dev/null)
build/sing-box:
	@mkdir -p build
	@if [ -f build/sing-box.local ]; then cp -f build/sing-box.local build/sing-box; \
	  echo "WARN: sing-box: активирован build/sing-box.local — SB_SHA256 НЕ проверен (сознательный offline-escape; сверь движок руками; INC-1712 ELF-гейт ниже не снимается)"; \
	  echo "sing-box: sha256 локального файла (для сверки): $$(sha256sum build/sing-box | cut -d' ' -f1)"; else \
	  curl -sSL --retry 3 -o build/sb.tgz "$(SB_URL)" && \
	  echo "$(SB_SHA256)  build/sb.tgz" | sha256sum -c - || { rm -f build/sb.tgz; echo "FATAL: sing-box: sha256-пин SB_SHA256 не совпал (или скачивание оборвалось) — артефакт удалён, supply-chain гейт R16 C1"; exit 1; }; \
	  tar -xzf build/sb.tgz -C build --strip-components=1 --wildcards '*/sing-box' && \
	  rm -f build/sb.tgz && echo "sing-box: v$(SINGBOX_VER) linux-arm64-musl (sha256 ok)"; fi
	@chmod +x build/sing-box
	@od -A n -t u1 -j 4 -N 2 build/sing-box | awk '{exit !($$1==2 && $$2==1)}' \
	  && od -A n -t u1 -j 18 -N 2 build/sing-box | awk '{exit !($$1==183 && $$2==0)}' \
	  || { echo "FATAL: build/sing-box не aarch64-ELF (INC-1712-гейт: в aarch64-пакет 17.12 уехал mipsle — инцидент с сетью)"; exit 1; }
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
	@mkdir -p build/root/opt/etc/sing-box/rulesets build/root/opt/etc/ssh build/root/opt/etc/kgate
	@cp -f $(ETC_DIR)/sing-box/config.json build/root/opt/etc/sing-box/config.json
	@cp -f $(ETC_DIR)/sing-box/rulesets/*.srs build/root/opt/etc/sing-box/rulesets/ \
	  || { echo "FATAL: rulesets не собрались в payload (источник $(ETC_DIR)/sing-box/rulesets) — payload без .srs = молчаливая неверная маршрутизация на роутере (тикет eb5fe082)"; exit 1; }
	@cp -f $(ETC_DIR)/ssh/authorized_keys build/root/opt/etc/ssh/authorized_keys
	@cp -f $(ETC_DIR)/passwd build/root/opt/etc/passwd
	@cp -f assets/ca-bundle.crt build/root/opt/etc/kgate/ca-bundle.crt
	@tar -czf deployer/internal/deploy/payload.tgz -C build kgate-arm64 sing-box S99kgate ndm-commands.sh root
	@ls -la deployer/internal/deploy/payload.tgz | awk '{print "payload: " $$5 " bytes (ETC_DIR=$(ETC_DIR))"}'

# build — ЛЭПТОПНЫЙ kgate-deployer с вшитым payload (полный реестр глаголов):
# собирается из модуля ./deployer (require kgate + replace ../).
build: payload
	cd deployer && go build -tags kgate_real_payload -ldflags "$(LDFLAGS)" -o ../kgate .

# релизные Go-бинари: демон/клиент для роутера (arm64) и оператора (amd64)
# CGO_ENABLED=0 — оба бинаря должны быть статическими Go-исполняемыми файлами
# (без пина нативная amd64-сборка линкуется динамически через cgo)
# release-binaries: роутерные артефакты (root-модуль) для ipk/feed.
# Ноутбучные бинари (kgate-deployer) собирает goreleaser из ./deployer
# (builds.main) — здесь только слот ipk: aarch64-роутер.
release-binaries: ensure-empty
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/kgate-$(VERSION)-linux-arm64 .
	@ls -la $(DIST_DIR)/

# Entware .ipk: бинарник + init-скрипт + конфиг-пример; ставится opkg install
# SB_DECL_VER — объявленный движок в engine.pin (engine-guard v1.19.4 P1-2):
# источник пина = сборочная декларация $(SINGBOX_VER) (после ноги k8-B —
# 1.14.11), не «что стоит на поле»; sha256 ipk-скрипт считает от упакованного
# бинаря — при бампе SINGBOX_VER пин следует сам, без правок ног-потребителей.
ipk: release-binaries build/sing-box
	@SB_DECL_VER=$(SINGBOX_VER) IPK_DIR=$(IPK_DIR) scripts/build-ipk.sh $(VERSION) $(DIST_DIR)/kgate-$(VERSION)-linux-arm64 build/sing-box

install-cli: build
	@mkdir -p ~/.local/bin && cp kgate ~/.local/bin/ && echo "установлен: ~/.local/bin/kgate"

# Обновить vendored CA-пул (Mozilla via curl.se) — делать перед релизом.
update-ca-bundle:
	@mkdir -p assets
	@curl -sSL --retry 3 -o assets/ca-bundle.crt https://curl.se/ca/cacert.pem
	@awk 'BEGIN{n=0} /BEGIN CERTIFICATE/{n++} END{print "CA bundle обновлён: " n " сертификатов"}' assets/ca-bundle.crt

# --- release-pipeline verify gates (make verify/lint/test/security) ----------
# verify-цепочка несёт и shell-тесты (каскад-2, P2-10): bash -n + структурные
# ассерты + негативные кейсы ipk/feed — build без них пропускал бы поломку
# скриптов релиза до самого релиза
verify: ensure-empty test-scripts ## compile all packages of BOTH modules + shell-tests (embed needs the payload stub on fresh checkouts)
	go build ./...
	cd deployer && go build ./...
lint: ensure-empty ## gofmt + go vet (оба модуля; gofmt -l . рекурсивен и покрывает deployer/)
	@out=$$(gofmt -l . 2>/dev/null); if [ -n "$$out" ]; then echo "gofmt needed: $$out"; exit 1; fi
	go vet ./...
	cd deployer && go vet ./...
test: ensure-empty ## go test ./... (root) + ./... (kgate/deployer)
	go test ./...
	cd deployer && go test ./...
test-scripts: ## shell-тесты mips/legacy пути: ipk control (aarch64/mipsle), пины, структурные ассерты; + F4: артефактный гейт root-без-x/crypto и пины сплита; + R16 D6: парити деплой-глаголов (stubs↔RegisterCommands↔тест-реестр); + P32: ipk обеих архитектур в checksum-сводке (связность конфига и формата)
	bash scripts/tests/mips-native.test.sh
	bash scripts/tests/router-nodeps.test.sh
	bash scripts/tests/verbs-parity.test.sh
	bash scripts/tests/ipk-checksums.test.sh
security: ## govulncheck на запиненном тулчейне: go run собирает analyzer тем же GOTOOLCHAIN —
## преbuilt-бинарь другой эпохи (напр. go1.25 на runner'е) не читает stdlib 1.26+
	go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
	cd deployer && go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...

# L6 (v1.19.8): clean убирает ОБА embed-слота — mipsel-тар (payload-mipsel.tgz)
# переживает иначе обычную уборку и несёт тот же класс secret-состава, что
# payload.tgz (v1.3.1 урок)
clean:
	rm -rf build dist deployer/internal/deploy/payload.tgz deployer/internal/deploy/payload-mipsel.tgz kgate

# --- mipsel legacy (KN-1810 / MT7621 / EAEU) --------------------------------
# Жёсткие пины поля: go1.25+ рантайм замерзает в serve на ядре 4.9-ndm-5
# (futex_wait, поле 2026-11-30), go1.27 — SIGSEGV на init; mipsle-пин поднят
# go1.23.4 -> go1.24.13 (последний патч 1.24-линии: go.mod 1.24.0 требует
# минимум 1.24). FIELD-TEST REQUIRED at KN-1810 (M1): go1.24 на ядре
# 4.9-ndm-5 в поле НЕ тестирован — до прогона mipsle-артефакты в поле не
# выпускать; fallback при замерзании — documented known-limitation (LAN-only
# posture), решение на M1. История блока (снята срезом F3): с ноги C6-deps
# (x/crypto v0.56.0) корневой go.mod был поднят до 1.26.0, заморозка
# go1.24.13 перестала собирать модуль, и архком 2026-12-29 (KGATE/P9, комбо
# В→А) вывел mipsel из поезда v1.19.6. ВОЗВРАТ ИСПОЛНЕН (волна F Phase 3,
# срез F3): корень = роутер-модуль go 1.24.0 без x/crypto в build-графе
# (ssh-семья переехала в kgate/deployer, ADR-0006), build/kgate-mipsle ниже
# собирает РОУТЕРНЫЙ бинарь на go1.24.13 — rc=0; ноутбучный бинарь
# (kgate-deployer, полный состав глаголов) строится из ./deployer (go 1.26);
# before-hook ipk-mipsel в .goreleaser.yaml возвращён.
# sing-box-mipsle: НАТИВНЫЙ путь — запиненный релиз SagerNet (старое убеждение
# «готовых mipsle-бинарей не существует» исправлено 2026-12-15: ассет
# linux-mipsle-softfloat существует, имя и sha256 сверены с GitHub API, sha256
# источника перекрёстно подтверждён — тот же API-digest совпал с уже
# запиненным arm64-musl в scripts/install.sh; дополнительно сверено реальным
# скачиванием). Переопределения: build/sing-box-mipsle.local (приоритет —
# проверенный движок) и SB_SRC=<dir> — source-сборка без QUIC, только как
# offline-fallback при неудаче скачивания. ЧЕСТНО (R16 C2/SC-2): это осознанные
# offline-escape — на этих путях checksum-пин НЕ исполняется (печатается громкий
# echo с посчитанным sha256 для ручной сверки); гарантию пина даёт только
# скачанный tarball (SB_MIPSLE_SHA256 ниже; arm64-цель — SB_SHA256 выше).
# Член payload'а называется kgate-arm64 (deploy Files() ждёт это имя) —
# mipsle-бинарь кладётся в payload под ним.
MIPSLE_ENV := CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat
# Пин движка mipsle (трекает SINGBOX_VER): ассет и sha256 сверены с GitHub API
# release-метаданных (1.14.4: 2026-12-15; 1.14.10: 2026-12-20, API digest +
# реальное скачивание); при бампе — обновить sha256 (см. docs/admin/requirements.md)
SB_MIPSLE_VER := 1.14.10
SB_MIPSLE_SHA256 := fa6859911835c9217b12713ec9deaab94105cc9b1f444cff44052a7f8ce7d025
SB_MIPSLE_URL := https://github.com/SagerNet/sing-box/releases/download/v$(SB_MIPSLE_VER)/sing-box-$(SB_MIPSLE_VER)-linux-mipsle-softfloat.tar.gz
SB_SRC ?=

build/kgate-mipsle: ensure-empty
	@mkdir -p build
	GOTOOLCHAIN=go1.24.13 $(MIPSLE_ENV) go build -ldflags "$(LDFLAGS)" -o build/kgate-mipsle .

build/sing-box-mipsle:
	@mkdir -p build
	@if [ -f build/sing-box-mipsle.local ]; then cp -f build/sing-box-mipsle.local build/sing-box-mipsle; \
	  echo "WARN: sing-box-mipsle: активирован build/sing-box-mipsle.local — SB_MIPSLE_SHA256 НЕ проверен (сознательный offline-escape; сверь движок руками; INC-1712 ELF-гейт ниже не снимается)"; \
	  echo "sing-box-mipsle: sha256 локального файла (для сверки): $$(sha256sum build/sing-box-mipsle | cut -d' ' -f1)"; else \
	  if ! curl -sSL --retry 3 -o build/sb-mipsle.tgz "$(SB_MIPSLE_URL)"; then \
	    if [ -n "$(SB_SRC)" ] && [ -d "$(SB_SRC)" ]; then \
	      (cd "$(SB_SRC)" && GOTOOLCHAIN=go1.25.6 CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
	        go build -tags "with_utls,with_clash_api" -trimpath -ldflags "-s -w" -o "$(CURDIR)/build/sing-box-mipsle" ./cmd/sing-box) && \
	      echo "sing-box-mipsle: собран из $(SB_SRC) (offline-fallback, без QUIC — hysteria2/tuic недоступны на 32-bit mips)" && exit 0; \
	      echo "sing-box-mipsle: source-сборка из $(SB_SRC) не удалась"; exit 1; \
	    fi; \
	    echo "sing-box-mipsle: скачивание $(SB_MIPSLE_URL) не удалось и SB_SRC=$(SB_SRC) нет"; exit 1; \
	  fi; \
	  echo "$(SB_MIPSLE_SHA256)  build/sb-mipsle.tgz" | sha256sum -c - || { rm -f build/sb-mipsle.tgz build/sing-box-mipsle.tmp; exit 1; }; \
	  tar -xzf build/sb-mipsle.tgz -C build --strip-components=1 --wildcards '*/sing-box' -O > build/sing-box-mipsle.tmp && \
	  mv -f build/sing-box-mipsle.tmp build/sing-box-mipsle && rm -f build/sb-mipsle.tgz && \
	  echo "sing-box-mipsle: v$(SB_MIPSLE_VER) linux-mipsle-softfloat (sha256 ok)"; fi
	@chmod +x build/sing-box-mipsle
	@od -A n -t u1 -j 4 -N 2 build/sing-box-mipsle | awk '{exit !($$1==1 && $$2==1)}' \
	  && od -A n -t u1 -j 18 -N 2 build/sing-box-mipsle | awk '{exit !($$1==8 && $$2==0)}' \
	  || { echo "FATAL: build/sing-box-mipsle не mipsle-ELF (INC-1712-гейт)"; exit 1; }

payload-mipsel: build/kgate-mipsle build/sing-box-mipsle
	@$(MAKE) --no-print-directory payload-mipsel-common ETC_DIR=$(ETC_DIR)

# санитизированный mipsel-payload для релизных бинарей (L6, v1.19.8): тот же
# состав, ТОЛЬКО examples/etc — прецедент payload-release (v1.3.1 урок).
# Вшивка обеих веток в релизный бинарь = tags kgate_real_payload +
# kgate_real_payload_mipsel рядом с before-hook payload-mipsel-release —
# wiring .goreleaser.yaml остаётся за GWS (зона релиза, срез L6 его не трогает).
payload-mipsel-release: build/kgate-mipsle build/sing-box-mipsle
	@$(MAKE) --no-print-directory payload-mipsel-common ETC_DIR=examples/etc

payload-mipsel-common:
	@cp -f examples/ndm-commands.sh build/
	# KN-1810 (полевой отчёт 31.12, волна H L6): на MT7621 softfloat стек
	# стартует медленнее — в mipsel-ветку кладётся S99-копия с
	# START_TIMEOUT=90 (кандидат отчёта). Правится КОПИЯ в build/: источник
	# examples/S99kgate остаётся на 30 (aarch64-ветка; shell-тест
	# scripts/tests/s99-restart.test.sh перепинивает ту же форму
	# «^START_TIMEOUT=» — форма сохранена).
	@sed 's|^START_TIMEOUT=.*|START_TIMEOUT=90  # сек: mipsel (KN-1810, MT7621 softfloat) — старт стека медленнее; кандидат отчёта 31.12|' examples/S99kgate > build/S99kgate
	@grep -q '^START_TIMEOUT=90' build/S99kgate || { echo "FATAL: START_TIMEOUT=90 не проставлен в mipsel-копии S99 (форма «^START_TIMEOUT=» в examples/S99kgate изменилась?) — mipsel-ветка без кандидата не уходит"; exit 1; }
	@cp -f build/kgate-mipsle build/kgate-arm64
	@cp -f build/sing-box-mipsle build/sing-box
	# INC-1712-гигиена: mipsle-бинарь занимает СЛОТЫ build/kgate-arm64 и
	# build/sing-box (имена членов payload-тарa — НЕ переименовывать:
	# Files()/staging ждут эти имена, а гейт payload_arch.go читает ELF и
	# пинует поведение «mipsle в слоте kgate-arm64») — после упаковки слоты
	# немедленно возвращаются arm64, чтобы следующий `make ipk` не упаковал
	# mipsle в aarch64-пакет (инцидент 17.12)
	@mkdir -p build/root/opt/etc/sing-box/rulesets build/root/opt/etc/ssh
	@cp -f $(ETC_DIR)/sing-box/config.json build/root/opt/etc/sing-box/config.json
	@cp -f $(ETC_DIR)/sing-box/rulesets/*.srs build/root/opt/etc/sing-box/rulesets/ \
	  || { echo "FATAL: rulesets не собрались в payload (источник $(ETC_DIR)/sing-box/rulesets) — payload без .srs = молчаливая неверная маршрутизация на роутере (тикет eb5fe082)"; exit 1; }
	@cp -f $(ETC_DIR)/ssh/authorized_keys build/root/opt/etc/ssh/authorized_keys
	@cp -f $(ETC_DIR)/passwd build/root/opt/etc/passwd
	# L6 (v1.19.8): mipsel-тар едет в ОТДЕЛЬНЫЙ embed-слот payload-mipsel.tgz
	# (тег kgate_real_payload_mipsel, deploy_real_mipsel.go) — рабочий слот
	# payload.tgz (arm64) больше НЕ перетирается: селектор ветки по arch цели
	# — deployer/internal/deploy/payload_select.go
	@tar -czf deployer/internal/deploy/payload-mipsel.tgz -C build kgate-arm64 sing-box S99kgate ndm-commands.sh root
	@if [ -f build/sing-box.local ]; then cp -f build/sing-box.local build/sing-box; echo "payload-mipsel: слот build/sing-box восстановлен в arm64 (INC-1712-гигиена)"; else rm -f build/sing-box; echo "WARN: build/sing-box.local нет — слот build/sing-box удалён; \`make ipk\` перекачает arm64 заново"; fi
	@rm -f build/kgate-arm64 && echo "payload-mipsel: слот build/kgate-arm64 очищен (mipsle-бинарь не должен переживать до следующей arm64-сборки, P3 quality-ревью 17.12)"
	@ls -la deployer/internal/deploy/payload-mipsel.tgz | awk '{print "payload-mipsel: " $$5 " bytes (ETC_DIR=$(ETC_DIR))"}'

# деплойер для ноутбука (amd64) с ВШИТЫМ mipsle-payload: пушится в ветку,
# запускается в WSL против роутера. Хостовый бинарь — ядро 4.9-ndm-5 не
# касается его рантайма: глобальный GOTOOLCHAIN (go1.27.5), НЕ mipsle-пин.
# L6 (v1.19.8): тег kgate_real_payload_mipsel (mipsel-слот payload-mipsel.tgz)
# вместо kgate_real_payload — arm64-слот здесь не нужен (на aarch64-цель
# такой бинарь отказывает честно, payload_select.go); релизный двухветочный
# бинарь собирается обоими тегами (акт GWS в .goreleaser.yaml).
build-mipsel: payload-mipsel
	cd deployer && CGO_ENABLED=0 go build -tags kgate_real_payload_mipsel -ldflags "$(LDFLAGS)" -o ../kgate-deployer .

ipk-mipsel: build/kgate-mipsle build/sing-box-mipsle
	@mkdir -p $(DIST_DIR)
	@SB_DECL_VER=$(SB_MIPSLE_VER) IPK_DIR=$(DIST_DIR) scripts/build-ipk.sh $(VERSION)-mipsel build/kgate-mipsle build/sing-box-mipsle mipsel-3.4

# L6: mipsel-уборка трогает СВОЙ embed-слот (payload-mipsel.tgz), рабочий
# arm64-слот payload.tgz остаётся нетронутым (его сносит `make clean`)
clean-mipsel:
	rm -f build/kgate-mipsle build/sing-box-mipsle build/kgate-arm64 build/sing-box build/sing-box-mipsle.local build/sb-mipsle.tgz build/sing-box-mipsle.tmp kgate-deployer deployer/internal/deploy/payload-mipsel.tgz

.PHONY: ensure-empty build/sing-box payload payload-release payload-common build release-binaries ipk install-cli update-ca-bundle verify lint test test-scripts security clean build/kgate-mipsle build/sing-box-mipsle payload-mipsel payload-mipsel-release payload-mipsel-common build-mipsel ipk-mipsel clean-mipsel
