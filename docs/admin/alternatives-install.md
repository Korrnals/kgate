# Администрирование · Альтернативные пути установки

> Основной путь (CLI → `config create` → `deploy`) — в
> [install.md](install.md). Здесь — установка пакета `.ipk` из Releases
> (или голых бинарей) и из исходников, плюс нюансы каждого пути. База
> роутера: [preparation.md](preparation.md).

> [!IMPORTANT]
> Пакет (`.ipk`) ставит **файлы стека**: бинари `kgate` и `sing-box`,
> init-скрипт, ndm-скрипт, шаблоны конфигов, rulesets. ndm-конфигурацию
> (Proxy0, route-pins, DNS, политики) пакет **не применяет** — её делает
> деплойер (`kgate deploy`) либо ручной прогон ndm-скрипта (шаг в путях
> ниже).

## ⚙️ Настройка после установки пакета

1. **sing-box конфиг** — замените плейсхолдеры реальными параметрами вашего
   hysteria2-сервера:

   ```sh
   vi /opt/etc/sing-box/config.json
   ```

   В `outbounds[hy2-out]`: `server` (`hy2.example.com` → ваш хост),
   `server_port`, `password` (`HY2_PASSWORD` → ваш пароль), при obfs — пароль
   salamander, в `tls.server_name` — SNI.

2. **kgate.yaml** — IP exit-сервера вместо `203.0.113.10`:

   ```sh
   vi /opt/etc/kgate/kgate.yaml
   ```

3. **ndm-конфигурация** — Proxy0, route-pins, DNS, политики
   (идемпотентно, повторный прогон безопасен) — вместо `203.0.113.10`
   подставьте реальный IP exit-сервера:

   ```sh
   KGATE_SERVER_IP=203.0.113.10 sh /opt/etc/ndm-commands.sh
   ```

4. **старт**:

   ```sh
   /opt/etc/init.d/S99kgate start
   ```

   Туннель поднимется автоматически через ~25 с (`boot_autoup: true`,
   `autoup_delay: 25s` — демон ждёт готовности движка на `:1080`).

### Обновление пакета

Скачайте свежий `.ipk` из Releases и поставьте поверх установленной
версии (`opkg install ./kgate_<ver>-…ipk`), затем проверьте сервис
(`/opt/etc/init.d/S99kgate status`). Подробности — [releases.md](releases.md).

CLI на ноутбук (управление `kgate status/toggle/…` через mTLS) ставится
отдельно — тем же однострочником из [install.md](install.md); тумблер
доступен и из веб-интерфейса роутера, без CLI.

## 🅰 вручную из GitHub Releases

Репозиторий и релизы публичны — токены не нужны.

Пакет самодостаточен: внутри `kgate` + `sing-box` + init-скрипт +
`ndm-commands.sh` + rulesets. Зависимости (`iptables`, `openssh-server`)
opkg подтянет из репозиториев Entware. При первом запуске `postinst`
создаст живые конфиги из шаблонов `.example` и подскажет следующий шаг.

### 🅰1 · готовый `.ipk`

С роутера:

```sh
cd /tmp
wget https://github.com/Korrnals/kgate/releases/download/v1.5.0/kgate_1.5.0-1_aarch64-3.10.ipk
opkg install ./kgate_1.5.0-1_aarch64-3.10.ipk
```

или с ноутбука:

```bash
curl -sSLO https://github.com/Korrnals/kgate/releases/download/v1.5.0/kgate_1.5.0-1_aarch64-3.10.ipk
scp kgate_1.5.0-1_aarch64-3.10.ipk root@192.168.1.1:/tmp/
ssh root@192.168.1.1 'opkg install /tmp/kgate_1.5.0-1_aarch64-3.10.ipk'
```

После установки — шаги из раздела «Настройка после установки пакета»
(выше).

### 🅰2 · голые бинари

Когда пакет ставить нельзя — раскладка руками. `kgate` скачивается из
артефактов релиза, `sing-box` — изнутри того же `.ipk` (архив `data.tar.gz`):

```sh
cd /tmp
# движок: достаём sing-box из ipk
wget https://github.com/Korrnals/kgate/releases/download/v1.5.0/kgate_1.5.0-1_aarch64-3.10.ipk
mkdir /tmp/ipk && cd /tmp/ipk && tar -xzf /tmp/kgate_*.ipk && tar -xzf data.tar.gz
install -m 0755 opt/sbin/sing-box /opt/sbin/sing-box

# супервизор: релизный архив kgate
cd /tmp
wget https://github.com/Korrnals/kgate/releases/download/v1.5.0/kgate_1.5.0_linux_arm64.tar.gz
tar -xzf kgate_1.5.0_linux_arm64.tar.gz
install -m 0755 kgate /opt/sbin/kgate
```

Остальные файлы берутся из репозитория (`examples/` — вендоренные, включая
rulesets) и раскладываются так:

| Источник | Путь на роутере | Права |
|---|---|---|
| `kgate` (из `kgate_1.5.0_linux_arm64.tar.gz`) | `/opt/sbin/kgate` | 0755 |
| `sing-box` (из `data.tar.gz` ipk) | `/opt/sbin/sing-box` | 0755 |
| `examples/S99kgate` | `/opt/etc/init.d/S99kgate` | 0755 |
| `examples/ndm-commands.sh` | `/opt/etc/ndm-commands.sh` | 0755 |
| `examples/etc/sing-box/config.json` | `/opt/etc/sing-box/config.json` (копия из `.example`) | 0644 |
| `examples/kgate.yaml.example` | `/opt/etc/kgate/kgate.yaml` (копия) | 0644 |
| `examples/etc/sing-box/rulesets/*.srs` | `/opt/etc/sing-box/rulesets/` | 0644 |
| `assets/ca-bundle.crt` (репо) | `/opt/etc/kgate/ca-bundle.crt` | 0644 |

CA-файл — запасной пул корневых сертификатов (нужен только прошивкам без
`/etc/ssl/certs`: утилита подключает его через `SSL_CERT_FILE` автоматически).

Зависимости ставятся вручную:

```sh
opkg install wget-ssl libustream-ssl uclient-fetch iptables openssh-server
```

После раскладки — шаги из раздела «Настройка после установки пакета»
(выше).

## 🅱 из исходников (для разработчиков)

```bash
git clone https://github.com/Korrnals/kgate.git && cd kgate
cp examples/kgate.yaml.example kgate.yaml           # host / ssh-ключ
mkdir -p local/etc/sing-box/rulesets local/etc/ssh  # реальные конфиги и ключи
make build && ./kgate deploy -c kgate.yaml
./kgate verify                                      # всё зелёное — готово
```

## 🅲 mipsel legacy (KN-1810 и др. MT7621-поколение) — экспериментально

Официальная поддержка — только aarch64 (см. [requirements.md](requirements.md));
ниже — рабочий путь для старого mipsle-железа, обкатанный на KN-1810
(EAEU, KeeneticOS 5.01.C Archive). Условия поля — в
[requirements.md, раздел mipsel](requirements.md).

> ⚠️ **Исторично (закрыто срезом F3, коммит 0f96c83):** с ноги C6 поезда
> v1.19.6 и до среза F3 сборка mipsel на этом дереве была недоступна —
> go-директива общего модуля 1.26 (x/crypto v0.56, security-гейт) не
> собиралась на замороженном mipsle-тулчейне go1.24.13, и вердикт архкома
> 2026-12-29 (KGATE/P9, комбо В→А) выводил платформу из релизного цикла
> поезда. Со среза F3 (волна F, ADR-0006) — **возврат исполнен**:
> деплой-семья с x/crypto вынесена в модуль `./deployer`, root-модуль снова
> на go ≤1.24, `make ipk-mipsel` собирается (rc=0 на кластер-гейте f0a6b9a)
> и живой рецепт ниже работает на этом дереве. Платформа в составе v1.19.6;
> полевая приёмка KN-1810 (окно M1) не закрыта — **FIELD-TEST REQUIRED**,
> до закрытия KGATE/P9 mipsel-артефакты в поле не выпускать. До F3 готовые
> пре-C6 артефакты ставились через `scripts/deploy-keenetic.sh --skip-build`.

Сборка пакета (на ноутбуке с Go; движок скачивается автоматически —
запиненный `sing-box-1.14.10-linux-mipsle-softfloat`, sha256-пин в Makefile):

```bash
make ipk-mipsel          # → dist/kgate_<ver>-mipsel-1_mipsel-3.4.ipk
scp dist/kgate_*_mipsel-3.4.ipk root@192.168.1.1:/tmp/
ssh root@192.168.1.1 'opkg install /tmp/kgate_*_mipsel-3.4.ipk'
```

Настройка после установки — раздел «Настройка после установки пакета»
(шаги 1–4 выше); ndm-скрипт:

```sh
KGATE_SERVER_IP=203.0.113.10 sh /opt/etc/ndm-commands.sh
```

Варианты:

- **деплойер**: `scripts/deploy-keenetic.sh` — собирает mipsle-стек
  (kgate на go1.24.13 + движок) и прогоняет штатный CLI-deploy (полный путь,
  включая mTLS-серты и ndm-стадию с верификацией Proxy0). На v1.19.6-дереве
  сборка жива с среза F3 (см. оговорку выше); гард скрипта — трипвайр
  регресса (громкий отказ с причиной при повторной потере mipsel-сборки),
  а не блок платформы; для готовых пре-C6 артефактов остаётся
  `--skip-build`;
- **свой движок**: положи проверенный бинарь в `build/sing-box-mipsle.local`
  (приоритет над скачиванием) — способ для устройства с уже живым стеком.

Отличия от aarch64-пути: sing-box — официальный mipsle-softfloat-бинарь
(статический, полный набор тегов; QUIC-протоколы не считать рабочими —
`subscription.drop_protocols`), kgate — сборка go1.24.13 (go1.25+ замерзает
на ndm-ядре; 1.24 в поле не тестирована — field-test M1), ARCH-токен пакета `mipsel-3.4`. Пакет ставит те же пути
(`/opt/sbin`, `/opt/etc`), тот же `S99kgate` и тот же ndm-скрипт —
поле-уроки KN-1810 (route-pins через шлюз, Proxy0 до политик,
standby-дефолт) входят в общий ndm-commands.sh.

## 👉 См. также

- [install.md](install.md) — основной путь установки
- [uninstall.md](uninstall.md) — удаление ([альтернативные сценарии](alternatives-uninstall.md))
- [preparation.md](preparation.md) — подготовка роутера и носителя Entware
- [releases.md](releases.md) — артефакты, подписи, откат
