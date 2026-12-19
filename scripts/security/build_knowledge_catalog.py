"""Печатает неподписанные объявления драйверов знаний для проверки оператором."""

import argparse
import json

from src.common.wire.connector import DeclaredTool, KnowledgeAction, knowledge_schemas


_ACTIONS: dict[KnowledgeAction, str] = {
    "rag_search": "Найти опубликованные фрагменты по запросу",
    "rag_read": "Прочитать часть указанной редакции",
    "rag_history": "Получить редакции документа",
    "rag_relations": "Получить связи документа",
    "web_search": "Найти внешние источники",
    "web_extract": "Извлечь текст внешней страницы",
}


def declarations(owner: str) -> list[dict]:
    """Готовит только чтение для одного явно указанного владельца подключения."""
    tools = []
    for action, description in _ACTIONS.items():
        group, method = action.split("_", 1)
        provider = "rag" if group == "rag" else "tavily"
        prefix = "knowledge" if group == "rag" else "web"
        inputs, outputs = knowledge_schemas(action)
        tool = DeclaredTool(
            tool_id=f"{prefix}.{method}", domain="knowledge", knowledge_action=action,
            effect="read", description=description, version=1, owners=[owner],
            provider_id=provider, connection_id=provider, input_schema=inputs, output_schema=outputs,
        )
        tools.append(tool.model_dump(exclude_defaults=True))
    return tools


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("owner")
    print(json.dumps(declarations(parser.parse_args().owner), indent=2))
