# Операционные скрипты

В каталоге собраны служебные и эксплуатационные скрипты проекта. Зависимости хостового `.venv` зафиксированы в [requirements.txt](requirements.txt).

## `deploy/` — подготовка VPS, LUKS и выпуск

| Файл | Назначение |
| --- | --- |
| [bootstrap_host.sh](deploy/bootstrap_host.sh) | Первичная настройка хоста, установка пакетов, LUKS и перенос репозитория |
| [setup_volumes.sh](deploy/setup_volumes.sh) | Создание зашифрованного тома LUKS2 и перенос data-root Docker |
| [unlock_volumes.sh](deploy/unlock_volumes.sh) | Разблокировка LUKS2 после перезагрузки и запуск Docker |
| [setup_env.py](deploy/setup_env.py) | Подготовка и проверка обязательных переменных `.env` |
| [deploy_prod.sh](deploy/deploy_prod.sh) | Обёртка создания `.venv` и запуска боевого выпуска |
| [deploy_prod.py](deploy/deploy_prod.py) | Оркестратор боевого выпуска, проверок LUKS и healthcheck |
| [deploy_github.sh](deploy/deploy_github.sh) | Обработчик `ForceCommand` для ограниченного SSH-ключа `CD Pipeline` |
| [lib/paths.sh](deploy/lib/paths.sh) | Общие пути хоста для bash-скриптов выпуска |

## `monitoring/` — мониторинг хоста

| Файл | Назначение |
| --- | --- |
| [collect_metrics.py](monitoring/collect_metrics.py) | Сбор обезличенных метрик Compose-проекта в `.monitoring` |
| [systemd/](monitoring/systemd) | Юниты `financial-monitoring@.service` и `financial-monitoring@.timer` |

## `security/` — сертификаты, 2FA и подпись каталогов

| Файл | Назначение |
| --- | --- |
| [issue_admin_device_cert.sh](security/issue_admin_device_cert.sh) | Выпуск клиентского сертификата рабочей станции по CSR через Root CA |
| [setup_2fa.py](security/setup_2fa.py) | Генерация и настройка TOTP 2FA для администратора |
| [build_knowledge_catalog.py](security/build_knowledge_catalog.py) | Вывод неподписанных объявлений драйверов знаний для проверки |
| [sign_connector_catalog.py](security/sign_connector_catalog.py) | Подпись утверждённого каталога коннекторов ключом Ed25519 |

## `workstation/` — обработчик документов, POI и пакеты моделей

| Файл | Назначение |
| --- | --- |
| [build_processor.py](workstation/build_processor.py) | Сборка Windows-обработчика и индекса `processor.json` для установщика |
| [processor.py](workstation/processor.py) | Точка входа переносимого обработчика документов |
| [build_signed_package.py](workstation/build_signed_package.py) | Сборка подписанного автономного пакета рабочей станции |
| [prepare_ocr.py](workstation/prepare_ocr.py) | Подготовка автономного каталога весов OCR PaddlePaddle |
| [prepare_correction.py](workstation/prepare_correction.py) | Подготовка весов выбранной модели Qwen и общих весов DeepSeek-OCR-2 |
| [prepare_llama.py](workstation/prepare_llama.py) | Подготовка `llama-mtmd-cli` для поставки обработчика без весов моделей |
| [benchmark_rag.py](workstation/benchmark_rag.py) | Сравнение ранжировщиков RRF на контрольных парах |
| [poi/](workstation/poi) | Сборка автономного компонента Apache POI (`build.py`, `OfficeReader.java`, `pom.xml`) |

## `maintenance/` — разовые миграции

| Файл | Назначение |
| --- | --- |
| [migrate_runtime_sqlite.py](maintenance/migrate_runtime_sqlite.py) | Однократный перенос остановленной SQLite рантайма в PostgreSQL |
