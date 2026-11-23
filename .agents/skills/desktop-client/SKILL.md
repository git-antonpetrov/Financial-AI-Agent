---
name: desktop-client
description: Работа с рабочей станцией Financial-AI-Agent. Применять при изменении React, Tauri, IPC, локального Python sidecar и границы между ними.
---

# Рабочая станция администратора

UI находится в src/admin_client/frontend, Rust-оболочка Tauri — в src/admin_client/frontend/src-tauri, локальный Python API — в src/admin_client/backend. В браузерном режиме Vite доступна только проверка интерфейса, не требующего API Tauri.

Для вызовов sidecar используй существующий localFetch из frontend/src/api.ts. Адрес и секрет выдаёт Tauri через IPC, а запрос передаёт X-Local-Secret. Сохраняй loopback и проверку секрета на стороне Python. При ошибках запуска или недоступном IPC показывай пригодную для пользователя ошибку и не выводи секрет.

Изменение команды IPC сверяй с её регистрацией в src-tauri/src/lib.rs и с областью разрешений в src-tauri/capabilities. Сохраняй работу пользователя при изменениях экранов и проверяй состояния ожидания, успеха и отказа. Из каталога frontend запускай npm run lint и npm run build. При изменениях Rust или sidecar проверь затронутый контракт отдельно от сборки Vite.
