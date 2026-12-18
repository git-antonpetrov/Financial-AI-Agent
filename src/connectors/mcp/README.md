# MCP-драйверы (`src/connectors/mcp`)

Каталог для локальных драйверов коннектора `connector-mcp`.

## Контракт взаимодействия

`connector-mcp` ([`service.py`](../service.py), [`drivers.py`](../drivers.py)) обращается к локальному драйверу по Unix-сокету `/app/drivers/<provider_id>.sock` (права `0600`, владелец совпадает с процессом коннектора):

- **Метод и путь:** `POST http://localhost/mcp`, заголовок `Accept-Encoding: identity`.
- **Формат запроса (JSON-RPC 2.0):**
  ```json
  {
    "jsonrpc": "2.0",
    "id": "<operation_id>",
    "method": "tools/call",
    "params": {
      "name": "<tool_id>",
      "arguments": {},
      "_meta": {
        "method": "execute | status | cancel",
        "request": {}
      }
    }
  }
  ```
- **Формат ответа:** JSON-RPC 2.0 с тем же `id`, без поля `error`, `result.isError: false` и объектом `result.structuredContent`, соответствующим схеме `WireResult` из `src/common/connector_wire.py`.

Подробное описание публикации подписанных каталогов и подключения провайдеров см. в [docs/architecture/connectors.md](../../../docs/architecture/connectors.md).
