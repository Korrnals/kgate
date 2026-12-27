# Администрирование · Удаление

> 🔴 Все операции необратимы без бэкапа. Снимите копию `/opt/etc/`
> перед началом: `ssh router 'tar -czf /tmp/opt-etc.tgz /opt/etc' && scp ...`

## Основной путь · `kgate destroy`

Одна команда на ноутбуке — зеркало `kgate deploy`:

```bash
kgate destroy
```

Утилита покажет план (что будет остановлено и удалено) и потребует
подтверждения — введите `y` (принимаются `y`/`yes`/`д`/`да`). Если stdin — не
терминал, без `--yes` команда откажется выполнять что-либо. Для скриптов:
`kgate destroy --yes`; план без изменений: `kgate destroy --dry-run`.

Что делает:

- останавливает `S99kgate` (Proxy0 опустится — дом пойдёт напрямую);
- снимает пакет `opkg remove kgate`, если стек ставился пакетом
  (снимет и sing-box);
- удаляет файлы стека: `/opt/sbin/{kgate,sing-box}`, `/opt/etc/{kgate,sing-box}`,
  init-скрипт, `ndm-commands.sh`, логи;
- чистит ndm полностью: route-pin'ы (`server_ip`, `77.88.8.8`),
  name-server `77.88.8.8`, **полное удаление интерфейса Proxy0** и
  политик (policy-v2: VPN, NO-VPN; legacy v1: VPN-TV, VPN-Laptops-Phones,
  DIRECT-NOVPN);
- контрольный шаг: счётчик следов kgate в running-config — ожидается 0,
  любые остатки помечаются ✗ и роняют команду (`exit 1`).

На роутере остаются только sshd и Entware — без rudimentов. Клиентская
часть на ноутбуке:

```bash
rm -f ~/.local/bin/kgate
rm -rf ~/.kgate           # конфиг + mTLS-сертификаты
```

Проверка:

```bash
ssh router 'pidof sing-box kgate || echo "процессов нет"'
```

## Полное удаление всех следов · `kgate purge`

`kgate destroy` снимает **стек** (файлы + ndm). Чтобы убрать с роутера
**все** следы kgate — включая kernel-артефакты демона (KILLSWITCH4/6,
KGEXITNAT, SBREDIRECT, ip rules, таблицы 5401–5404), ревизионные
поверхности (канал учётки `:2222`, учётка kgate, openssh-server) и логи —
используйте `purge` (алиас `uninstall`):

```bash
kgate purge
```

Порядок и гарантии:

- печатает полный план (единый инвентарный реестр, каждый объект с
  источником-установщиком), затем требует подтверждения
  (`y`/`yes`/`д`/`да`); без терминала — только `kgate purge --yes`;
  план без контакта с роутером: `kgate purge --dry-run`;
- бэкап-тар `/tmp/kgate-purge-backup-<ts>.tar.gz` ставится ДО любых
  удалений файлов/учётки; провал бэкапа отменяет удаления. Живёт в tmpfs —
  заберите его с роутера до ребута;
- пины/DNS снимаются только из data-driven множества kgate: NVRAM-статики
  владельца и его authorized_keys не трогаются (sha256-инвариант в
  финальном свипе), firmware ssh `:22` и dropbear `:222` остаются;
- openssh-server удаляется только если других живых ssh-демонов нет;
  iptables остаётся всегда (общая зависимость Entware);
- идемпотентно: на чистом роутере — «уже чисто» без подтверждения;
- финальный отчёт: «удалено / сохранено / НЕ тронуто (владельческое)».

Клиентская часть на ноутбуке не трогается purge — почистите сами (как
после destroy):

```bash
rm -f ~/.local/bin/kgate
rm -rf ~/.kgate
```

## 👉 См. также

- [alternatives-uninstall.md](alternatives-uninstall.md) — удаление без CLI
  (голый ssh), полное очищение с legacy, восстановление заводского DNS
- [install.md](install.md) — установить заново с нуля
- [releases.md](releases.md) — откат версии вместо удаления
- [glossary.md](../glossary.md) — route-pins, Proxy0, SBREDIRECT
