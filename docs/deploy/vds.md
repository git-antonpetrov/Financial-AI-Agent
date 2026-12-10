# Развёртывание на VDS

Настоящий документ описывает, как платформа ставится на один Linux-сервер с `apt`. Подготовка диска выполняется один раз и только человеком. Повторный выпуск кода выполняет `scripts/deploy_vds_prod.sh` или GitHub Action. Пароли и ключи в журнал и в git не попадают.

---

## 1. Два шага

```mermaid
flowchart TD
    Operator["Оператор, интерактивный SSH"]
    Bootstrap["sudo bash scripts/host_bootstrap.sh"]
    Volume["LUKS2 aes-xts, ключ 512 бит<br/>/mnt/fin_agent_encrypted_volumes"]
    Link["/opt/financial-ai-agent"]
    Deploy["bash scripts/deploy_vds_prod.sh"]
    Action["GitHub Action: Deploy to VDS"]
    Stack["docker compose up --build"]

    Operator --> Bootstrap --> Volume --> Link
    Link --> Deploy --> Stack
    Action --> Link
```

`host_bootstrap.sh` спрашивает парольную фразу LUKS и не сохраняет её. Action эту фразу не знает и скрипт подготовки не запускает. Если том закрыт, выпуск останавливается.

---

## 2. Что где лежит

| Путь | Содержимое | Кто создаёт |
| --- | --- | --- |
| `/var/lib/secure_volumes/fin_agent_secure_data.img` | Файл-контейнер LUKS2 | `setup_encrypted_volumes.sh` |
| `/dev/mapper/dm_fin_agent_secure_data` | Открытое блочное устройство | `unlock_volumes.sh` или первичная подготовка |
| `/mnt/fin_agent_encrypted_volumes` | Точка монтирования, режим `750`, группа `finagent` | подготовка |
| `/mnt/fin_agent_encrypted_volumes/docker` | `data-root` Docker: базы, объекты, сертификаты | подготовка |
| `/mnt/fin_agent_encrypted_volumes/app` | Клон репозитория | подготовка |
| `/opt/financial-ai-agent` | Ссылка на клон | подготовка |
| `.env` | Секреты приложения, режим `0600` | `setup_vds_security_env.py` |
| `.secrets/initial_admin_password` | Первичный пароль администратора, режим `0600` | тот же скрипт |
| `data/gcp-service-account.json` | Ключ учётной записи GCP, владелец `10001:10001` и режим `0400` (или группа `10001`, режим `0640`) | оператор |

Каталоги `.env`, `.secrets/`, `data/` и файл `admin_2fa_qr.html` перечислены в `.gitignore`. `git reset --hard` их не удаляет и не отправляет в репозиторий.

Парольная фраза LUKS в `crypttab` не записывается. Строка тома стоит с флагом `noauto`, служба Docker выключена из автозапуска. Иначе при загрузке Docker создал бы пустой каталог поверх ещё закрытого тома.

---

## 3. Первая подготовка

Команды выполняются на сервере из уже склонированного репозитория. Пользователь, под которым потом ходит Action, должен быть тем же `SUDO_USER`: скрипт добавит его в группы `docker` и `finagent`.

```bash
sudo bash scripts/host_bootstrap.sh
```

Скрипт ставит Docker, Compose, Python 3, `cryptsetup` и `rsync`, останавливает Docker и вызывает `scripts/setup_encrypted_volumes.sh`. Если `/opt/financial-ai-agent` уже является обычным каталогом, ссылка не подменяется. Тогда каталог нужно убрать вручную и создать ссылку командой, которую скрипт печатает.

После подготовки нужна новая SSH-сессия, чтобы группы применились. Затем на том кладётся ключ GCP с правами чтения для контейнеров `vector-worker` и `agent-runtime` (`uid/gid 10001`, без прав для `other` и без записи группы; каталог `data/` должен допускать проход для `10001`):

```bash
sudo install -D -o 10001 -g 10001 -m 0400 /path/to/gcp-service-account.json \
  /opt/financial-ai-agent/data/gcp-service-account.json
```

Без этого файла выпуск не стартует контейнеры.

---

## 4. Каждый выпуск

Из клона на открытом томе:

```bash
bash scripts/deploy_vds_prod.sh
```

`deploy_vds_prod.sh` создаёт `.venv`, ставит только `cryptography` и `bcrypt` из `scripts/host-requirements.txt` и передаёт управление `scripts/deploy_vds_prod.py`. Оркестратор делает четыре шага.

1. Проверяет, что каталог Docker и каталог проекта смонтированы на одном открытом LUKS `aes-xts` с ключом не короче 512 бит. Если `cryptsetup status` запущен не от `root` (например, пользователем в группах `docker` и `finagent` без `sudo`), оркестратор подтверждает открытый LUKS-маппер через `sysfs` (`CRYPT-LUKS1/2`) и точку монтирования, выводя предупреждение.
2. Удаляет устаревший хостовый `certs/`, если режим ключей позволяет, и заполняет `.env` (включая `GATEWAY_SECRET`, значения `AGENT_RUNTIME_*` по умолчанию и отпечаток `RAG_CLIENT_CERT_SHA256`, если файл `rag_runtime.sha256` уже доступен). Первичный пароль администратора пишется в `.secrets/initial_admin_password`. В стандартный вывод попадает только путь к файлу.
3. Проверяет владельца/режим ключа GCP для `10001:10001`, валидирует `docker compose config -q` и запускает `docker compose up -d --build --remove-orphans`.
4. Ждёт до 180 секунд готовности всех критических сервисов, включая `agent-runtime` и `admin-device-renewal`, и `/health` внутри контейнера Caddy по `http://127.0.0.1/health`. После прогрева автоматически сверяет `RAG_CLIENT_CERT_SHA256` в `.env` с `/certs/rag_runtime.sha256` от `root-ca` и при изменении непустого значения пересоздаёт `admin-server` с повторным ожиданием готовности. Если контур не готов, процесс завершается с кодом 1.

Профили Compose `seed` и `tools` не запускаются. Наполнение учебных баз и pgAdmin остаются отдельными командами. Шлюзы Cloudflare этим сценарием не выкладываются.

Повторный запуск не пересоздаёт уже случайные секреты в `.env`. Перед первым боевым выпуском рекомендуется зафиксировать digest MinIO в `.env` (`MINIO_IMAGE=elestio/minio@sha256:...` через `docker manifest inspect elestio/minio:latest`), так как по умолчанию Compose использует `elestio/minio:latest`.

### GitHub Action

Файл `.github/workflows/deploy.yml` запускается только вручную. На runner секрет не создаётся. По SSH выполняется:

```bash
cd /opt/financial-ai-agent
git fetch origin main
git reset --hard origin/main
bash scripts/deploy_vds_prod.sh
```

Нужны секреты репозитория `VDS_HOST`, `VDS_USER` и `VDS_SSH_KEY`. Ожидание удалённой команды — 60 минут. Доступ `git fetch` к приватному репозиторию должен быть настроен на самом сервере: токен в Action не передаётся.

### Подключение административной рабочей станции Windows

Для соединения с клиентским сертификатом нужен системный `curl.exe` версии 8.3 или новее с Schannel. Версию и поддержку Schannel покажет команда PowerShell `& "$env:SystemRoot\System32\curl.exe" --version`.

После первого выпуска PKI вручную установи открытый `ca.crt` в «Доверенные корневые центры сертификации» текущего пользователя Windows. Перед установкой сравни SHA-256 файла из `Get-FileHash .\ca.crt -Algorithm SHA256` с `sha256sum ca.crt`, полученным от оператора VDS по доверенному SSH. При выпусках поверх того же корневого центра этот шаг повторять не требуется.

1. В административном клиенте создай запрос на сертификат Windows и сохрани `admin-device.req`. Приложение покажет SHA-256 DER-запроса. Закрытый ключ создаётся в хранилище Windows как неэкспортируемый.
2. Передай `admin-device.req` на VDS через настроенный SSH. В доверенной сессии из `/opt/financial-ai-agent` выполни команду, указав отпечаток, который показало приложение. Оператор сверяет отпечаток с ноутбуком до запуска выпуска.

   ```bash
   bash scripts/issue_admin_device_cert.sh SHA256_DER_CSR < admin-device.req > admin-device.cer
   ```

3. Передай открытый ответ `admin-device.cer` на ноутбук и выбери его в приложении. Windows связывает сертификат с созданным ключом, после чего приложение использует сертификат для mTLS. Войди с обычным паролем и 2FA.

В последние 15 дней срока приложение продлевает сертификат после входа с 2FA. Оно создаёт новый ключ Windows, передаёт запрос через действующее mTLS-соединение и устанавливает полученный сертификат. SSH-подтверждение и ручной импорт нужны при первом подключении устройства. Если сертификат успел истечь, был отозван или ключ утрачен, рабочее место подключают заново по шагам выше. [PKI административного клиента](../security/pki.md#подключение-административного-клиента-windows)

---

## 5. После перезагрузки

Том закрыт, Docker не запущен. Оператор открывает его в интерактивной сессии:

```bash
sudo bash scripts/unlock_volumes.sh
```

Скрипт читает парольную фразу, открывает mapper, монтирует том и запускает Docker. После этого обычный выпуск можно повторить.

Двухфакторная аутентификация настраивается отдельно и тоже не из Action:

```bash
.venv/bin/python scripts/setup_2fa.py
```

HTML с QR-кодом создаётся только при явном `--html`. Путь внутри репозитория, кроме каталога `.secrets`, скрипт отклоняет.

---

## 6. Когда выпуск останавливается

| Условие | Что сделать |
| --- | --- |
| Каталог Docker не на открытом LUKS | `sudo bash scripts/host_bootstrap.sh` или `sudo bash scripts/unlock_volumes.sh` |
| Клон лежит не на том же томе | Работать из `/opt/financial-ai-agent` |
| Нет `data/gcp-service-account.json`, права слишком широкие или нет чтения для `10001:10001` | Положить ключ с `sudo install -D -o 10001 -g 10001 -m 0400 ...` (или `gid=10001` и `0640`) и проходным каталогом `data/` |
| Хостовый `*.key` в `certs/` имеет режим не `0600` | Исправить режим. Каталог после проверки удаляется: боевые сертификаты живут в томах Docker |
| Контейнер не стал `healthy` за 180 секунд | `docker compose logs`. Код выхода выпуска — 1 |
