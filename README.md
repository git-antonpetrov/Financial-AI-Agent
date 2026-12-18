# Financial AI Agent

Financial AI Agent объединяет рантайм на LangGraph, обработку персональных данных, поиск по базе знаний и административное приложение WPF. Supervisor получает доступные инструменты из подписанных каталогов API, Browser и MCP. Подключение к конкретному поставщику требует внешнего драйвера.

## Запуск и устройство

- [Документация](docs/README.md): [локальная среда](docs/deploy/local.md) и [переменные окружения](docs/deploy/env.md)
- [Ядро и CLI](docs/architecture/runtime.md), [подписанный API](docs/architecture/runtime-api.md) и [защита данных](docs/security/privacy.md)
- [RAG и обработка документов](docs/rag/rag.md)
- [Подключение инструментов без пересборки ядра](docs/architecture/connectors.md)
- [Хранилища и резервное копирование](docs/architecture/storage.md)
- [Сеть](docs/security/network.md), [PKI](docs/security/pki.md) и [выпуск на VPS](docs/deploy/vps.md)

В текущей поставке отсутствуют банковские симуляторы, реальные банковские драйверы, пользовательский сервер и Wallet. Ядро запускается в [Gramine Direct](docs/architecture/gramine.md) на Linux x86-64. Аппаратная изоляция SGX и аттестация пока не подключены.
