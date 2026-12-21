---
name: desktop-client
description: Изменения клиента WPF, локального Python sidecar и IPC рабочей станции Financial-AI-Agent.
---

# Рабочая станция администратора

Клиент Windows находится в src/admin/client/frontend/wpf, локальный Python API в src/admin/client/backend. Сборку и проверку описывает src/admin/client/README.md.

Выполняй операции через существующий локальный транспорт. Сохраняй привязку к 127.0.0.1, передачу порта из дочернего процесса и проверку X-Local-Secret на стороне Python. Секрет действует только в пределах запуска. Токены и настройки OCR остаются в sidecar. Проверяй завершение процессов при закрытии окна, загрузку, успешный ответ и отказ. Не выводи секреты в сообщениях и журналах.

Для клиента Windows запускай `dotnet build src/admin/client/frontend/wpf -c Release` и `dotnet run --project tests/native -c Release`. Изменения транспорта проверяй также с собранным Python sidecar.
