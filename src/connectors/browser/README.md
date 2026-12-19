# Браузерные драйверы (`src/connectors/browser`)

Каталог для локальных драйверов коннектора `connector-browser`.

## Контракт взаимодействия

`connector-browser` ([`service.py`](../service.py), [`drivers.py`](../drivers.py)) обращается к локальному драйверу по Unix-сокету `/app/drivers/<provider_id>.sock` (права `0600`, владелец совпадает с процессом коннектора):

- **Ограничение origin:** провайдер должен присутствовать в JSON-словаре переменной окружения `CONNECTOR_BROWSER_ORIGINS` (только `https://<host>` без путей, параметров и учётных данных).
- **Метод и путь:** `POST http://localhost/v1/scenario`, заголовок `Accept-Encoding: identity`.
- **Формат запроса:**
  ```json
  {
    "origin": "https://provider.example",
    "scenario": "<tool_id>",
    "method": "execute | status | cancel",
    "request": {}
  }
  ```
- **Формат ответа:** JSON-объект `WireResult` из `src/common/wire/connector.py` с совпадающим `operation_id`.

Подробное описание публикации подписанных каталогов и подключения провайдеров см. в [docs/architecture/connectors.md](../../../docs/architecture/connectors.md).
