# Деплой на KN-1810 у родителей — one-shot internal-пакет

Приватная инструкция владельца. Пакет `kgate_1.15.0-internal-1_mipsel-3.4.ipk`
собран из v1.15.0 (main 5cbee21) с флагом `KGATE_INTERNAL_IPK=1` и несёт
**реальные** конфиги и учётные данные внутри — ставится одной командой и
работает без ручного заполнения конфигов. Публично (в фид/релизы) его
выкладывать **нельзя никогда**.

Артефакт: `dist/kgate_1.15.0-internal-1_mipsel-3.4.ipk`
sha256: `a46922d4338cd86a8d16bc06ba263bad3d6b678e84921d1f3b1eada720ac022b`

## Предусловия (на месте родителей)

1. На KN-1810 заведён Entware/opkg: USB-носитель + компонент «OPKG»
   (KeeneticOS) — стандартный путь из `docs/admin/preparation.md`.
2. Роутер имеет выход в интернет (обновление пакетов Entware должно работать:
   `opkg` при установке подтянет зависимости `iptables`, `openssh-server`).
3. LAN родителей — 192.168.1.0/24. Встроенный `kgate.yaml` настроен на эту
   подсеть (поле `host`). Если у родителей другая подсеть — перед первым
   стартом поправить `host:` в `/opt/etc/kgate/kgate.yaml` на их адрес роутера.

## Шаги владельца (всего два)

```bash
# 1. с ноутбука — залить пакет на роутер родителей (IP их роутера в их LAN)
scp dist/kgate_1.15.0-internal-1_mipsel-3.4.ipk root@192.168.1.1:/tmp/

# 2. на роутере — установить
ssh root@192.168.1.1 'opkg install /tmp/kgate_1.15.0-internal-1_mipsel-3.4.ipk'
```

Ожидаемый вывод установки (кратко):

```
Installing kgate (1.15.0-internal-1) to root...
Configuring kgate.
kgate: fill in the real server/password in /opt/etc/sing-box/config.json
kgate: (placeholders HY2_PASSWORD / hy2.example.com WILL NOT work),
kgate: then: /opt/etc/init.d/S99kgate start
```

Текст про «fill in the real server/password» — общий шаблон postinst, для
internal-пакета он **не актуален**: реальные конфиги уже разложены (см. ниже).
Строку можно игнорировать.

**Заметка о переносе пакета (поле KN-1810, 28.12).** ipk на ~27 МБ через
dropbear-ssh этого роутера обрывался посреди scp — канал рвёт длинную
передачу. Если `scp` падает на середине, грузите чанками и собирайте на
роутере с обязательной сверкой контрольной суммы до `opkg install`:

```bash
sha256sum dist/kgate_1.15.0-internal-1_mipsel-3.4.ipk          # база сверки
split -b 8m dist/kgate_1.15.0-internal-1_mipsel-3.4.ipk /tmp/kg-chunk-
for f in /tmp/kg-chunk-*; do scp "$f" root@192.168.1.1:/tmp/ || break; done
ssh root@192.168.1.1 'cat /tmp/kg-chunk-* > /tmp/kgate.ipk && sha256sum /tmp/kgate.ipk'
# sha256 на роутере == sha256 на ноутбуке — только затем:
ssh root@192.168.1.1 'opkg install /tmp/kgate.ipk'
rm -f /tmp/kg-chunk-*                                        # на ноутбуке
ssh root@192.168.1.1 'rm -f /tmp/kg-chunk-* /tmp/kgate.ipk'  # на роутере, после зелёной сверки
```

Чанк 8 МБ — эмпирика полевого канала (dropbear на mipsel); если обрывы
продолжаются — уменьшить чанк. Одиночный scp на стабильном канале остаётся
штатным путём. Чанки лежат в `/tmp` на обеих сторонах, а на KN-1810 `/tmp` —
tmpfs: ~27 МБ чанков и собранный `/tmp/kgate.ipk` едят оперативку роутера;
на ребуте всё умирает само, но убирать сразу после установки — правильная
гигиена.

## Первый старт и post-install чеклист

```sh
/opt/etc/init.d/S99kgate start     # поднять стек (и так же стартует при загрузке)
kgate status                       # состояние стека одним экраном
```

Что встроено и куда ложится при первой установке (postinst сеет из шаблонов,
только если живого файла ещё нет):

- `/opt/etc/sing-box/config.json` — РЕАЛЬНЫЙ конфиг туннеля (entry-сервер,
  пароль, obfs/TLS) — заполнять ничего не нужно;
- `/opt/etc/kgate/kgate.yaml` — РЕАЛЬНЫЙ операторский конфиг (host, server_ip,
  ssh, политики Home: VPN, DNS/DoT, tun, api, панель);
- `/opt/etc/kgate/{ca.crt,client.crt,client.key}` — mTLS-пара API (локально
  сгенерирована при сборке);
- `/opt/etc/sing-box/rulesets/*.srs` — rule-сеты (geoip-ru и др.);
- движок `sing-box` v1.14.4 (официальный mipsle-softfloat) + `kgate` (go1.24.13)
  в `/opt/sbin/`.

Чеклист «всё заработало»:

1. `kgate status` — стек поднят (`stack:proxy0` up, туннель up).
2. Проба egress через туннель с самого роутера (Entware curl):
   `curl -sS -o /dev/null -w '%{http_code}\n' http://www.google.com/generate_204`
   — ожидается `204`.
3. Проба с устройства в LAN родителей: открыть любой «западный» сайт — должен
   открываться (трафик идёт через туннель по политике).
4. Логи при сомнении: `/opt/var/log/kgate-boot.log`, `kgate status`.

Прозрачное заворачивание LAN-трафика делает ndm-стадия. Если после установки
проба 204 с устройства в LAN не проходит через туннель — применить ndm-скрипт:
`kgate apply` (или `KGATE_SERVER_IP=<ip-entry-сервера> sh /opt/etc/ndm-commands.sh`;
IP entry — тот же, что у вас дома, смотреть в своём config.json).

## Откат

```sh
/opt/etc/init.d/S99kgate stop    # вернёт LAN в прямой режим (Proxy0 down)
opkg remove kgate                # снять пакет
```

Засеянные postinst'ом живые конфиги (`/opt/etc/kgate/kgate.yaml`,
`/opt/etc/sing-box/config.json`, сертификаты) пакету НЕ принадлежат — opkg их
не удаляет. Полная очистка вручную: удалить указанные файлы и
`/opt/etc/sing-box/rulesets/`. Предыдущая версия ставится тем же способом из
сохранённого ipk (например, `kgate_1.13.1-mipsel-1_mipsel-3.4.ipk`).

## Отличия internal-варианта от публичного

| | internal (этот пакет) | публичный (фид/релиз) |
|---|---|---|
| sing-box конфиг | реальные entry/пароль/obfs | плейсхолдеры `HY2_PASSWORD`/`hy2.example.com` |
| kgate.yaml | реальный (подсеть, политики, DoT) | generic-пример, оператор заполняет сам |
| mTLS-сертификаты | реальные ca/client | нет — оператор генерит `kgate certs` |
| postinst-предупреждение | игнорировать | актуально |
| публикация | ЗАПРЕЩЕНА (креды внутри) | фид/релизы |
| санитарный assert | отключён по флагу | фейлит сборку при потере плейсхолдера |

Механика флага: `KGATE_INTERNAL_IPK=1` в `scripts/build-ipk.sh` подменяет
шаблоны из `examples/etc` на файлы из `local/etc/` (git-игнор, секреты не в
репо). Без флага локальные секреты в артефакт не попадают никогда (WARN +
санитизированный пример + post-build assert на плейсхолдер).

## Не проверено в поле (честные пометки)

- go1.24.13-рантайм на ядре 4.9-ndm-5 KN-1810 — FIELD-TEST REQUIRED (постура
  v1.14.0/1.15.0 в RELEASE_NOTES): mipsle-артефакты не публиковались именно
  поэтому; fallback при замерзании — known-limitation (LAN-only posture).
- LAN-подсеть родителей (предположение 192.168.1.0/24) и доступность entry с
  их ISP — проверка по чеклисту выше на месте.
- Обновление поверх ранее установленного one-shot (1.13.1): живые конфиги не
  перезаписываются — при совпадении параметров просто останутся старые;
  если нужны новые (tun.entry_failover, tun.mtu из 1.15.0) — удалить старые
  живые конфиги перед установкой.
- QUIC-протоколы на mips32 считаются нерабочими (`subscription.drop_protocols`
  в конфиге уже выставлен) — не включать.
