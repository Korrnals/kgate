# kgate — мануал ручного восстановления сети (Netcraze Ultra)

> Создан 2026-12-17 после инцидента 17.12 (побитый sing-box, сеть без интернета ~2 ч).
> Живёт в репо: `docs/recovery-manual.md`. Открывай локально — если связи нет, интернет не нужен.

## 0. Как устроена сеть (30 секунд)

- Роутер: **Netcraze Ultra** (Keenetic/NDMS + Entware), aarch64.
- Стек: `kgate serve` (демон-супервизор, mTLS API) + `sing-box 1.14.4` (hy2-туннель; с v1.16.0 — fallback vless+REALITY TCP).
- Сегменты: **br0 «Home» = 192.168.1.0/24** (Wi-Fi + основные порты, роутер `192.168.1.1`); **br1 = 192.168.2.0/24** (сервисные проводные порты, роутер `192.168.2.1`); br2 = 192.168.3.0/24.
- **kill_switch=strict: туннель мёртв → интернета нет у ВСЕЙ LAN.** Это НЕ «провайдер упал» — не паникуй раньше проверки.
- Запасной интернет ноутбука: раздача телефона (Wi-Fi 192.168.43.x).
- SSH по ключу (без пароля): `ssh -p 222 root@192.168.1.1` — из домашней сети; `ssh -p 222 root@192.168.2.1` — если ты в сервисном проводном сегменте.
- Панели: NDMS `http://192.168.1.1/`; панель kgate `https://192.168.1.1:8443/kgate/`.
- mTLS-клиент kgate с ноутбука требует `~/.kgate/` (config + сертификаты, права 600).

## 1. Экспресс-диагностика (5 минут, по порядку)

```bash
ping -c2 192.168.1.1                      # 1. роутер жив?
ssh -p 222 root@192.168.1.1               # 2. пускает по ключу?
export PATH=/opt/bin:/opt/sbin:$PATH      # ВАЖНО: в неинтерактивном ssh Entware не в PATH
kgate status                              # 3. смотри поля: singbox / tun / dns / proxy0 / kill_switch
kgate doctor                              # 4. самодиагностика (read-only)
tail -30 /opt/var/log/kgate.log           # 5. что говорит супервайзер
ps w | grep -E 'kgate|sing-box' | grep -v grep
```

Здоровый `kgate status`: `proxy0: up · singbox: running · tun: up · dns: healthy`.
Симптомы побитого бинаря: в логе `syntax error: unexpected "("` или `exec format error`, супервайзер в crash-loop («мёртв — спавн отложен»).

## 2. Сценарий A — sing-box побит (главный сценарий 17.12)

**Причина:** неатомарная запись поверх живого бинаря оборвалась → усечённый файл.
**Лечение — с ноутбука, из репо kgate (`/var/home/abyss/LABs/Projects/kgate`):**

```bash
cd /tmp && mkdir -p kgate-fix && cd kgate-fix
REPO=/var/home/abyss/LABs/Projects/kgate
# Версию пакета сверь с тем, что задеплоено (kgate status / version на роутере)!
IPK=$REPO/dist/kgate_1.15.0-1_aarch64-3.10.ipk
# 1. Верификация пакета против опубликованного релиза (обязательно):
sha256sum "$IPK"    # сравнить с checksums-sha256.txt релиза на github.com/Korrnals/kgate/releases
# 2. Распаковать (ipk = внешний tar.gz: debian-binary/control/data):
cp "$IPK" . && tar -xzf "$(basename "$IPK")" && tar -xzf data.tar.gz
md5sum opt/sbin/sing-box        # запомни этот MD5
# 2а. ПРОВЕРКА АРХИТЕКТУРЫ (урок 17.12: в релизе v1.16.0 aarch64-ipk нёс mipsle-бинарь):
od -A d -t x1 -N 20 opt/sbin/sing-box | head -2
#   Норма aarch64: байт[4] = 02 (ELFCLASS64), байты[18..19] = b7 00 (machine=183).
#   Чужая архитектура: байт[4] = 01 и байты[18..19] = 08 00 (ELFCLASS32, MIPS) — НЕ ставить!
#   Известный битый бинарь: md5 a408e2e34f97c69f5ad4cddabc99ff5e, 84 803 741 байт.
# 3. Залить рядом и заменить ТОЛЬКО после сверки md5 на роутере:
scp -P 222 opt/sbin/sing-box root@192.168.1.1:/opt/sbin/sing-box.new
ssh -p 222 root@192.168.1.1 'export PATH=/opt/bin:/opt/sbin:$PATH; R=$(md5sum /opt/sbin/sing-box.new | awk "{print \$1}"); [ "$R" = "MD5_ИЗ_ШАГА_2" ] || { echo GATE-FAIL; exit 1; }; mv /opt/sbin/sing-box /opt/sbin/sing-box.corrupt && mv /opt/sbin/sing-box.new /opt/sbin/sing-box && chmod 755 /opt/sbin/sing-box && /opt/sbin/sing-box version | head -1'
# 4. Рестарт стека + честная проверка recycle (PID обязан смениться — урок BUG-S99):
ssh -p 222 root@192.168.1.1 'export PATH=/opt/bin:/opt/sbin:$PATH; ps w | grep "kgate serve" | grep -v grep; /opt/etc/init.d/S99kgate restart; sleep 8; ps w | grep -E "kgate serve|sing-box" | grep -v grep; kgate status | head -15'
```

PID не сменился (проявление BUG-S99 до v1.16.0) → `kill <старый pid>` и `/opt/etc/init.d/S99kgate start`, затем снова `kgate status`.

## 3. Сценарий B — туннель умер (singbox running, но proxy0 down)

1. `kgate toggle` → `kgate verify` (с ноутбука, mTLS).
2. Лог `/opt/var/log/kgate.log`: смотри ошибки `dial` — до entry-сервера дозвон есть?
3. Провайдер (ИНТЕКС) с 05.12 блокирует UDP → hy2 может умирать «сам по себе». Лекарство — REALITY/TCP fallback в **v1.16.0+**. До деплоя — только согласованное вмешательство владельца, руками live-конфиг не трогать (см. §6).
4. Ошибка `route-pin: ndmc argument parse` — не фатальна, супервайзер повторяет на тике; чинится ring-wide route-pin в v1.16.0.

## 4. Сценарий C — роутер завис/ошибки, но панели живы

- `kgate reboot` (с ноутбука) или NDMS-панель → перезагрузка (2–3 мин).
- После ребута стек поднимается сам (init-скрипт); контроль: `tail /opt/var/log/kgate-boot.log` и `kgate status`.

## 5. Сценарий D — полный капут (ssh молчит, панелей нет)

1. Втыкай кабель в сервисный порт сегмента br1 → `ssh -p 222 root@192.168.2.1`.
2. Питание: выключить/включить. Ждать 3 минуты, потом §1.
3. NDMS жив, стек не поднялся → повторный деплой с ноутбука: `kgate deploy` (перезапишет стек; требует `~/.kgate`; делать по слову владельца).
4. NDMS тоже мёртв: Reset кнопкой (5+ сек) сбрасывает NDMS к заводским — дальше восстановление сегментов/Wi-Fi руками в панели и `kgate deploy` с нуля. Крайний случай — зовите владельца.

## 6. Сценарий E — белый экран веб-панели (браузер грузит, страница пустая)

Панель на роутере исправна, если с другого браузера/устройства она открывается
(проверка сервера: `curl -I http://192.168.1.1/` — ожидаем HTTP 200; роутер
не перезагружать). Белый экран почти всегда на стороне браузера:
расширения-блокировщики (NoScript, uBlock, AdGuard, Privacy Badger) или
усиленная защита Firefox (ETP). Порядок:

1. Открыть панель в **обычном окне** или чистом профиле (`about:profiles` →
   «Создать новый профиль» → «Запустить профиль в новом браузере»).
2. Щит в адресной строке → «Выключить защиту для этого сайта» → обновить.
3. `about:addons` → отключить блокировщики по одному, после каждого —
   обновление страницы.
4. F12 → Консоль → Ctrl+Shift+R → прислать/прочитать красные строки
   («Refused…CSP», «…заблокирован», SyntaxError) — там имя виновника.
5. Если в консоли `NS_ERROR_FAILURE` на `getItem`/`readSavedState` — Firefox
   потерял локальное хранилище именно этого сайта (рассинхрон LSNG, инцидент
   17.12). Фикс: Настройки → «Приватность и защита» → «Куки и данные сайтов»
   → «Управление данными…» → найти `router.abyss.lab` → «Удалить всё» →
   обновить страницу. Хранилище пересоздаётся чистым.

## 7. Что НЕ делать (цена этих ошибок — инцидент 17.12)

- ❌ Писать поверх живых бинарей «на месте» — только scp + mv (атомарно), с md5-гейтом.
- ❌ Править JSON конфигов на роутере awk/printf-цепочками через ssh — только файл-программа локально + `sing-box check` + бэкап + mv.
- ❌ Трогать ndm-сегменты/Wi-Fi без слова владельца (ломает всю LAN).
- ❌ Печатать секреты (uuid, private keys, пароли) в чаты/логи — только файлы 600.
- ❌ Деплоить непроверенные артефакты — sha256 против релиза обязателен.

## 8. Карта артефактов и логов

| Что | Где |
|---|---|
| Логи роутера | `/opt/var/log/{kgate,kgate-boot,singbox,routerctl}.log` |
| Конфиг ноутбука | `~/.kgate/{kgate.yaml,ca.crt,client.crt,client.key}` |
| Репо + артефакты | `/var/home/abyss/LABs/Projects/kgate` (`dist/`) |
| Релизы | `github.com/Korrnals/kgate/releases` + `checksums-sha256.txt` |
| Побитый бинарь 17.12 | `/opt/sbin/sing-box.corrupt-20261217` (для разбора, можно удалить) |
