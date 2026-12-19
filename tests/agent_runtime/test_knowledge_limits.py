"""Проверяет сохранение условий при ограничении размера запросов и выдержек."""

import json

import pytest

from src.agent_runtime.agents.knowledge.graph import KnowledgeAgent
from src.agent_runtime.agents.knowledge.routing import valid_question
from tests.agent_runtime.test_agent_runtime_knowledge import OfflineGateway


class ClaimModel:
    """Предлагает вывод независимо от того, разрешено ли его публиковать."""

    def __init__(self, answer: str, source: int = 1) -> None:
        self.source = source
        self.answer = answer
        self.sources = []

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict) -> str:
        """Запоминает выдержки, переданные на оценку."""
        if "reading" in response_schema["properties"]:
            return json.dumps({"reading": "rag_read", "refinement": ""})
        self.sources = json.loads(message)["sources"]
        return json.dumps({"answer": self.answer, "selected": [self.source], "conflict": [], "supported": True})


@pytest.mark.parametrize("tail", [" только с согласия владельца.", " Только с согласия владельца.", " далее" * 500])
def test_abbreviation_preserves_condition(tail: str) -> None:
    """Не принимает точку в обозначении рублей за конец условия перевода."""
    gateway = OfflineGateway()
    claim = "Переводы разрешены до 100 руб."
    gateway.rag_quote = claim + tail
    report = KnowledgeAgent(gateway, "owner", model=ClaimModel(claim)).run("Какие условия?", "RAG_ONLY")
    assert not report["sufficient"] and "summary" not in report


def test_continued_page_preserves_negation() -> None:
    """Не публикует вывод, у которого отрицание осталось на предыдущей странице."""
    class Pages(OfflineGateway):
        """Возвращает две части одного запрета."""

        def call(self, tool, **kwargs):
            """Разрывает предложение между отрицанием и глаголом."""
            reply = super().call(tool, **kwargs)
            if tool.knowledge_action == "rag_read":
                reply.data["hits"][0]["snippet"] = " разрешены." if kwargs["arguments"].get("offset") else "Переводы не"
            return reply

    gateway = Pages()
    gateway.pages = 2
    model = ClaimModel("Разрешены.", source=2)
    report = KnowledgeAgent(gateway, "owner", model=model).run("Какие условия?", "RAG_ONLY")
    assert gateway.offsets == [0, 100]
    assert len(model.sources) == 1 and "_continued" not in report["facts"][-1]
    assert not report["sufficient"] and "summary" not in report


def test_question_preserves_order_and_negation() -> None:
    """Не позволяет удалить отрицание, переставить слова или выделить часть слова."""
    message = "Проверь перевод не разрешён"
    assert valid_question("перевод не разрешён", message)
    for invalid in ("перевод разрешён", "разрешён перевод", "вод не разрешён"):
        assert not valid_question(invalid, message)


def test_question_filters_orders_but_keeps_regulatory_limits() -> None:
    """Отделяет поручение и его сумму от самостоятельного вопроса о лимитах."""
    order = "Переведи 5000 рублей"
    message = f"Проверь лимиты и {order}"
    for query in (order, message, "5000 рублей", "5000"):
        assert not valid_question(query, message)
    for question in ("Какой лимит для переводов до 5000 рублей?", "Можно перевести 5000 рублей без комиссии?"):
        assert valid_question(question, question)


def test_cut_claim_is_not_evidence() -> None:
    """Разрешает предыдущее предложение, но исключает вывод без обязательного согласия."""
    gateway = OfflineGateway()
    claim = "Переводы разрешены"
    prefix = "Срок составляет неделю."
    partial = prefix + " " * (2048 - len(prefix) - len(claim)) + claim
    gateway.rag_quote = partial + " только при наличии согласия."
    for answer in (claim + ".", prefix):
        model = ClaimModel(answer)
        report = KnowledgeAgent(gateway, "owner", model=model).run("Какие условия?", "RAG_ONLY")
        assert report["facts"][0]["quote"] == partial and "_cut" not in report["facts"][0]
        assert model.sources[0]["quote"] == prefix
        if answer == prefix:
            assert report["summary"] == prefix and report["sufficient"]
        else:
            assert not report["sufficient"] and report["gaps"] == ["knowledge.unverified"]
            assert "summary" not in report and "citations" not in report


@pytest.mark.parametrize("length", [2048, 8192])
def test_no_complete_claim(length: int) -> None:
    """Не принимает незавершённую порцию даже после удаления концевых пробелов."""
    gateway = OfflineGateway()
    claim = "Переводы разрешены"
    gateway.rag_quote = claim.ljust(length) if length == 8192 else "Текст " + "а" * length
    model = ClaimModel(claim + ".")
    report = KnowledgeAgent(gateway, "owner", model=model).run("Какие условия?", "RAG_ONLY")
    assert report["facts"] and not model.sources
    assert not report["sufficient"] and report["gaps"] == ["knowledge.unverified"]
    assert "summary" not in report


def test_web_query_preserves_tail() -> None:
    """Не передаёт запрос с потерянной оговоркой при ограничении в 400 символов."""
    gateway = OfflineGateway()
    question = "условия " * 51 + "только для пенсионеров"
    report = KnowledgeAgent(gateway, "owner").run(question, "WEB_ONLY")
    assert not gateway.calls and report["gaps"] == ["web.query_too_long"] and not report["sufficient"]
    short = "условия " * 47 + "только для пенсионеров"
    assert len(short) <= 400 < len("Найди " + short)
    KnowledgeAgent(gateway, "owner").run("Найди " + short, "WEB_ONLY")
    assert gateway.queries == [short]
