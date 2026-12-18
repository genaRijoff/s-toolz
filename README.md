# s-toolz — Ubuntu 24.04 Secure Bootstrap

Первичная защита свежего сервера Ubuntu 24.04 одним скриптом:

- пользователь с sudo, вход **только по SSH-ключу** (ed25519 / ecdsa / sk-\*), root и пароли по SSH выключены, `AllowUsers`;
- свой SSH-порт; проверка *эффективного* конфига через `sshd -T` (включая `Match`-блоки и `AllowUsers` из всех файлов);
- **автооткат SSH**, если вход по новому порту не подтверждён: таймаут, Ctrl+C, обрыв сессии;
- UFW (deny incoming, `limit` на SSH, опционально 80/443), fail2ban (`sshd` + `recidive`), sysctl-hardening, unattended-upgrades, тайм-аут сессии 15 мин, компактный MOTD;
- бэкап всех изменяемых файлов и `--restore`.

## Запуск

Только из файла: `curl … | bash` и `sudo bash <(curl …)` **не работают**, потому что скрипту нужен терминал для ввода пароля и подтверждения входа.

```bash
curl -fsSLo s_toolz.sh https://raw.githubusercontent.com/genaRijoff/s-toolz/<COMMIT_SHA>/s_toolz.sh
```
sha256sum s_toolz.sh                 # сверить с хэшем нужной версии
tmux new -s boot                     # без tmux обрыв SSH прервёт оставшиеся шаги
sudo bash s_toolz.sh --dry-run       # показать действия, ничего не меняя
sudo bash s_toolz.sh                 # логин, пароль sudo, порт и ключ спросит сам


Ссылку закрепляй на **commit SHA**, а не на `main`. Содержимое по SHA неизменно, а ветку можно переписать: кто контролирует аккаунт, тот получит root на каждом сервере, где скрипт запускают с `main`.

Логин и порт можно передать сразу: `--user NAME --port N` (или `BOOTSTRAP_USER` / `BOOTSTRAP_PORT`).

## Перед запуском

- Открой новый SSH-порт в firewall / security group провайдера. Иначе будет откат, а с `--yes` — lockout.
- Не закрывай текущую сессию, пока не проверишь вход в **новом** терминале и не введёшь `yes`.
- Много ключей в ssh-agent при `MaxAuthTries 3` дают `Too many authentication failures`. Подключайся так: `ssh -o IdentitiesOnly=yes -i ~/.ssh/<ключ> -p <порт> <логин>@<ip>`.
- UFW закроет всё входящее, кроме SSH и 80/443. Если на сервере уже работают другие сервисы (VPN и т.п.), открой их порты заранее или запускай с `--ssh-only`.

## Режимы

| Флаг | Что делает |
|---|---|
| *(без флагов)* | всё |
| `--ssh-only` | пользователь, ключ, SSH, UFW |
| `--hardening-only` | sysctl, fail2ban, MOTD, unattended-upgrades, тайм-аут |
| `--unattended-only` | только unattended-upgrades |
| `--check` | проверить окружение и ввод, выйти |
| `--dry-run` | показать действия без изменений |
| `--restore DIR` | откатить конфиги из бэкапа |

Остальные опции: `sudo bash s_toolz.sh --help`.

## Откат и логи

```bash
sudo bash s_toolz.sh --restore /var/backups/2tools-YYYYmmdd-HHMMSS
```

Путь к бэкапу и точная команда отката печатаются в конце работы. Логи: `/var/log/2tools-ssh.log`, `/var/log/2tools-apt.log`.

## Требования

Ubuntu 24.04 (на другой ОС скрипт попросит подтверждение), root или sudo, systemd, интерактивный терминал.

## ioc-check.sh — аудит по IOC инцидента AdminVPS (15–16.12.2026)

Отдельный **read-only** скрипт: ничего не меняет. Ищет IP атакующего (`45.128.206.69`, `192.159.101.185`) в auth.log*/journal/wtmp/btmp/соединениях/firewall, чужие и изменённые `authorized_keys`, UID 0, sudoers, изменённые конфиги ssh/pam/cron/systemd, `ld.so.preload`, процессы из удалённых бинарей, исполняемые файлы в /tmp, подмену бинарей (`dpkg --verify`/`rpm -Va`).

Терминал не нужен, поэтому можно через pipe (ссылку закрепляй на commit SHA):

```bash
curl -fsSL https://raw.githubusercontent.com/genaRijoff/s-toolz/<COMMIT_SHA>/ioc-check.sh | sudo bash
# по всем серверам с локальной машины:
for h in host1 host2; do ssh root@$h 'bash -s' < ioc-check.sh > "ioc_${h}_$(date +%F_%H%M).log" 2>&1; echo "$h exit=$?"; done
```

Код выхода: `0` — явных находок нет, `1` — есть `[!]`, `2` — не root. Своя дата отсечки: `SINCE=2026-12-10`.
