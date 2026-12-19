import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

from datetime import UTC, datetime
from decimal import Decimal

import pytest

from src.agent_runtime.agents.digital_ruble.catalog import TemplateCatalog
from src.agent_runtime.agents.digital_ruble.compiler import compile_and_simulate
from src.agent_runtime.agents.digital_ruble.models import DigitalAdapterCapabilities, StructuredDealConditions
from src.agent_runtime.agents.digital_ruble.smart_contracts.context import ContractContext
from src.agent_runtime.agents.digital_ruble.smart_contracts.sandbox import SandboxExecutionError, SmartContractSandbox


def test_valid_smart_contract_execution():
    """Тест штатного исполнения валидного смарт-контракта."""
    code = """
def execute(ctx):
    if ctx.get_condition_status() == 'fulfilled':
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
        return True
    return False
"""
    ctx = ContractContext(
        contract_id="c-1",
        creator_id="w-1",
        receiver_id="w-2",
        amount=100.0,
        condition_status="fulfilled"
    )
    success, is_completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is True
    assert is_completed is True
    assert error is None
    assert len(transfers) == 1
    assert transfers[0] == {"from": "w-1", "to": "w-2", "amount": 100.0}


def test_rce_via_subclasses_blocked():
    """Тест блокировки попытки RCE через обход классов dunder-атрибутов."""
    code = """
def execute(ctx):
    subclasses = ().__class__.__base__.__subclasses__()
    return True
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, is_completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is False
    assert is_completed is False
    assert "Запрещен доступ к приватным и специальным атрибутам" in error


def test_import_statement_blocked():
    """Тест блокировки оператора import."""
    code = """
import os
def execute(ctx):
    return True
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, is_completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is False
    assert "Импорт модулей" in error


def test_from_import_statement_blocked():
    """Тест блокировки оператора from ... import."""
    code = """
from sys import exit
def execute(ctx):
    return True
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, is_completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is False
    assert "Импорт модулей" in error


def test_forbidden_builtins_blocked():
    """Тест блокировки вызова запрещенных встроенных функций (open, eval, exec)."""
    code = """
def execute(ctx):
    f = open('/etc/passwd', 'r')
    return True
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, is_completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is False
    assert "Запрещено обращение к небезопасной функции или объекту 'open'" in error


def test_private_attribute_access_blocked():
    """Тест блокировки доступа к внутренним приватным полям контекста."""
    code = """
def execute(ctx):
    ctx._is_completed = True
    return True
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, is_completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is False
    assert "Запрещен доступ к приватным и специальным атрибутам ('_is_completed')" in error


def test_missing_execute_function():
    """Тест обнаружения отсутствия функции execute(ctx)."""
    code = """
def run(ctx):
    return True
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, is_completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is False
    assert "В смарт-контракте не найдена обязательная функция 'execute(ctx)'" in error


def test_execution_timeout_and_ops_limit():
    """Проверяет прерывание нерекурсивного выполнения по динамическому лимиту шагов и таймауту."""
    code = """
def execute(ctx):
    def f1(n):
        return n + 1
    def f2(n):
        return f1(n) + f1(n + 1)
    def f3(n):
        return f2(n) + f2(n + 1)
    def f4(n):
        return f3(n) + f3(n + 1)
    return f4(0) > 0
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, is_completed, transfers, error = SmartContractSandbox.execute_contract(
        code, ctx, timeout_seconds=1.0, max_operations=5
    )
    assert success is False
    assert is_completed is False
    assert transfers == []
    assert "Превышен лимит вычислительной сложности" in error

    success_t, _, _, error_t = SmartContractSandbox.execute_contract(
        code, ctx, timeout_seconds=-1.0, max_operations=50000
    )
    assert success_t is False
    assert "Превышено максимальное время выполнения" in error_t


def test_direct_recursion_rejected():
    """Тест статического запрета прямой рекурсии в смарт-контрактах."""
    code = """
def execute(ctx):
    def loop(n):
        return loop(n + 1)
    return loop(0)
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, _, _, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is False
    assert "Рекурсивный вызов функции 'loop' категорически запрещен" in error


def test_while_and_for_loops_rejected():
    """Тест блокировки циклов while и for в коде смарт-контракта (SEC-04)."""
    code_while = """
def execute(ctx):
    while True:
        pass
    return True
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, _, _, error = SmartContractSandbox.execute_contract(code_while, ctx)
    assert success is False
    assert "Использование циклов (while)" in error

    code_for = """
def execute(ctx):
    for i in [1, 2, 3]:
        pass
    return True
"""
    success, _, _, error = SmartContractSandbox.execute_contract(code_for, ctx)
    assert success is False
    assert "Использование циклов (for)" in error


def test_top_level_expressions_rejected():
    """Тест блокировки выражений и логики на верхнем уровне модуля вне функций (SEC-04)."""
    code = """
x = 10
def execute(ctx):
    return True
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, _, _, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is False
    assert "На верхнем уровне смарт-контракта разрешены только определения функций" in error


def test_str_format_methods_blocked():
    """Тест блокировки вызовов методов format и format_map (SEC-05)."""
    code = """
def execute(ctx):
    s = "{0}".format(ctx)
    return True
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, _, _, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is False
    assert "Вызов метода 'format' категорически запрещен" in error


def test_context_dunder_isolation():
    """Тест изоляции dunder-атрибутов (__class__, __init__, __globals__) объекта контекста (SEC-05)."""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    with pytest.raises(AttributeError, match="категорически запрещен"):
        _ = ctx.__class__

    with pytest.raises(AttributeError, match="категорически запрещен"):
        _ = ctx.__init__

    with pytest.raises(AttributeError, match="категорически запрещен"):
        _ = ctx.__globals__


def test_augassign_string_multiplication_hits_limit():
    """Составное умножение строки на короткое число не обходит лимит песочницы."""
    code = """
def execute(ctx):
    text = "a"
    factor = int("100") * int("100")
    text *= factor
    return False
"""
    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    success, _, _, error = SmartContractSandbox.execute_contract(code, ctx)
    assert success is False
    assert error
    assert "лимит" in error or "Размножение" in error


def test_str_format_attribute_and_builtin_wrapper_isolated() -> None:
    """Блокирует получение str.format/format_map как атрибутов и через builtin str."""
    assert not hasattr(SmartContractSandbox.SAFE_BUILTINS["str"], "format")
    assert not hasattr(SmartContractSandbox.SAFE_BUILTINS["str"], "format_map")

    ctx = ContractContext("c-1", "w-1", "w-2", 100.0, "fulfilled")
    for code in (
        "def execute(ctx):\n    f = str.format\n    return f('{0._creator_id}', ctx)\n",
        "def execute(ctx):\n    f = str.format_map\n    return f('{0}', ctx)\n",
        "def execute(ctx):\n    f = 'a'.format\n    return True\n",
        "def execute(ctx):\n    f = 'a'.format_map\n    return True\n",
    ):
        with pytest.raises(SandboxExecutionError):
            SmartContractSandbox.validate_code(code)
        success, _, _, error = SmartContractSandbox.execute_contract(code, ctx)
        assert success is False
        assert error


def test_fstring_format_spec_limits_and_allows_safe_formatting() -> None:
    """Отклоняет широкие/динамические format_spec в f-строках, сохраняя безопасное форматирование."""
    ctx = ContractContext("c-1", "w-1", "w-2", Decimal("100.00"), "fulfilled")
    for bad_code in (
        "def execute(ctx):\n    s = f\"{'a':>1005}\"\n    return True\n",
        "def execute(ctx):\n    s = f\"{'a':1005}\"\n    return True\n",
        "def execute(ctx):\n    s = f\"{'a':a>1005}\"\n    return True\n",
        "def execute(ctx):\n    w = 1005\n    s = f\"{'a':>{w}}\"\n    return True\n",
        "def execute(ctx):\n    s = f\"{ctx._creator_id}\"\n    return True\n",
        "def execute(ctx):\n    class Evil:\n        def __format__(self, spec):\n            return 'x'\n    s = f\"{Evil()}\"\n    return True\n",
    ):
        success, _, _, error = SmartContractSandbox.execute_contract(bad_code, ctx)
        assert success is False
        assert error

    ok_code = """
def execute(ctx):
    label = f"{str(ctx.amount)}:{ctx.amount:.2f}:{'a':>4}"
    return len(label) > 0
"""
    success, is_completed, _, error = SmartContractSandbox.execute_contract(ok_code, ctx)
    assert success is True
    assert is_completed is True
    assert error is None


def test_sandbox_int_rejects_huge_decimal_float_and_non_finite() -> None:
    """Отклоняет огромные и нечисловые значения Decimal/float в int()."""
    ctx = ContractContext("c-1", "w-1", "w-2", Decimal("100.00"), "fulfilled")
    for bad_code in (
        "def execute(ctx):\n    return int(Decimal('1e50')) > 0\n",
        "def execute(ctx):\n    return int(1e50) > 0\n",
        "def execute(ctx):\n    return int(Decimal('NaN')) > 0\n",
        "def execute(ctx):\n    return int(Decimal('Infinity')) > 0\n",
        "def execute(ctx):\n    return int(float('inf')) > 0\n",
        "def execute(ctx):\n    return int('1000000000') > 0\n",
    ):
        success, _, _, error = SmartContractSandbox.execute_contract(bad_code, ctx)
        assert success is False
        assert error

    ok_code = """
def execute(ctx):
    return int(Decimal("123.90")) + int(45.6) + int("-10") == 158
"""
    success, is_completed, _, error = SmartContractSandbox.execute_contract(ok_code, ctx)
    assert success is True
    assert is_completed is True
    assert error is None


def test_augassign_subscript_attribute_and_sequence_multiplication() -> None:
    """Проверяет x[0] *= 2, obj.attr *= 2 и блокировку размножения строк через *=."""
    ctx = ContractContext("c-1", "w-1", "w-2", Decimal("100.00"), "fulfilled")

    ok_subscript = """
def execute(ctx):
    x = [10]
    x[0] *= 2
    ctx.bonus = 5
    ctx.bonus *= 3
    amount = 10
    amount *= 2000
    calc = (1 + 2) * (3 + 4)
    return x[0] == 20 and ctx.bonus == 15 and amount == 20000 and calc == 21
"""
    success, is_completed, _, error = SmartContractSandbox.execute_contract(ok_subscript, ctx)
    assert success is True, error
    assert is_completed is True

    for bad_code in (
        "def execute(ctx):\n    x = 'a'\n    x *= 1005\n    return False\n",
        "def execute(ctx):\n    x = 'a'\n    x *= 'a' * 1005\n    return False\n",
        "def execute(ctx):\n    n = 1005\n    n *= 'a'\n    return False\n",
        "def execute(ctx):\n    x = ['a']\n    x[0] *= 1005\n    return False\n",
    ):
        success_bad, _, _, err_bad = SmartContractSandbox.execute_contract(bad_code, ctx)
        assert success_bad is False
        assert err_bad


def test_mutual_recursion_rejected_and_acyclic_helpers_allowed() -> None:
    """Статически отклоняет взаимную рекурсию функций и допускает ациклические вызовы."""
    ctx = ContractContext("c-1", "w-1", "w-2", Decimal("100.00"), "fulfilled")

    mutual_top = """
def a(n):
    return b(n)
def b(n):
    return a(n)
def execute(ctx):
    return a(1)
"""
    mutual_nested = """
def execute(ctx):
    def step_a(n):
        return step_b(n + 1)
    def step_b(n):
        return step_a(n + 1)
    return step_a(0)
"""
    mutual_alias = """
def execute(ctx):
    def step_a(n):
        fn = step_b
        return fn(n + 1)
    def step_b(n):
        return step_a(n + 1)
    return step_a(0)
"""
    for code in (mutual_top, mutual_nested, mutual_alias):
        with pytest.raises(SandboxExecutionError, match="Взаимная рекурсия"):
            SmartContractSandbox.validate_code(code)

    acyclic = """
def helper(x):
    return x + 1
def execute(ctx):
    def step_1(v):
        return helper(v)
    def step_2(v):
        return step_1(v) + step_1(v)
    return step_2(2) == 6
"""
    success, is_completed, _, error = SmartContractSandbox.execute_contract(acyclic, ctx)
    assert success is True, error
    assert is_completed is True


def test_catalog_compiled_contracts_remain_valid_in_sandbox() -> None:
    """Подтверждает совместимость скомпилированных шаблонов catalog.json с усиленной песочницей."""
    catalog = TemplateCatalog().load()
    caps = DigitalAdapterCapabilities()
    for tmpl in catalog.templates:
        if tmpl.trigger_kind == "schedule":
            cond = StructuredDealConditions(
                amount="500.00",
                timezone="Europe/Moscow",
                scheduled_at="2026-12-20T12:00:00+03:00",
                expires_at="2026-12-21T12:00:00+03:00",
            )
        else:
            cond = StructuredDealConditions(
                amount="500.00",
                timezone="Europe/Moscow",
                expires_at="2026-12-21T12:00:00+03:00",
                required_events=list(tmpl.supported_events[:1]),
                trusted_oracles=list(tmpl.trusted_oracles[:1]),
            )
        match = TemplateCatalog().search(cond, receiver_wallet_id="wallet-bob")
        assert match.spec is not None
        artifact = compile_and_simulate(
            match.spec,
            creator_wallet_id="wallet-alice",
            receiver_wallet_id="wallet-bob",
            capabilities=caps,
            now=datetime(2026, 12, 19, 9, tzinfo=UTC),
        )
        SmartContractSandbox.validate_code(artifact.contract_code)
        assert artifact.simulation.passed is True


@pytest.mark.parametrize(
    "code",
    [
        "def execute(ctx):\n    try:\n        return False\n    finally:\n        pass",
        "def execute(ctx):\n    amount: int = 10\n    return amount > 0",
        "def execute(ctx):\n    def execute(value):\n        return value\n    return True",
        "def execute(ctx):\n    return ctx.amount.real >= 0",
    ],
)
def test_dsl_requires_declared_syntax(code: str) -> None:
    """Отклоняет неподдерживаемый синтаксис на этапе проверки исходного кода."""
    with pytest.raises(SandboxExecutionError):
        SmartContractSandbox.validate_code(code)


def test_dsl_accepts_bounded_legacy_calculation_with_local_fields() -> None:
    """Исполняет допустимую арифметику и сохраняет временные поля только внутри расчёта."""
    ctx = ContractContext("c-1", "w-1", "w-2", Decimal("50.00"), "fulfilled")
    code = """
def execute(ctx):
    amounts = [Decimal('12.50')]
    amounts[0] *= 2
    ctx.discounted = round(amounts[0], 2)
    if f'{ctx.discounted:.2f}' == '25.00':
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.discounted)
        ctx.complete()
"""
    success, completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)

    assert (success, completed, error) == (True, True, None)
    assert transfers == [{"from": "w-1", "to": "w-2", "amount": Decimal("25.00")}]
    assert not hasattr(ctx, "discounted")


def test_dsl_list_augmented_addition_preserves_local_alias() -> None:
    """Видит пополнение общего списка по обеим локальным ссылкам."""
    ctx = ContractContext("c-1", "w-1", "w-2", Decimal("50.00"), "fulfilled")
    code = """
def execute(ctx):
    amounts = [Decimal('10.00')]
    alias = amounts
    copied = amounts + [Decimal('5.00')]
    amounts += [Decimal('20.00')]
    if alias is amounts and sum(copied) == Decimal('15.00'):
        ctx.transfer(ctx.creator_id, ctx.receiver_id, sum(alias))
        return True
    return False
"""
    success, completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)

    assert (success, completed, error) == (True, True, None)
    assert transfers == [{"from": "w-1", "to": "w-2", "amount": Decimal("30.00")}]


def test_dsl_list_augmented_addition_preserves_collection_limit() -> None:
    """Прекращает расчёт при суммарном объёме выше допустимого для списка."""
    ctx = ContractContext("c-1", "w-1", "w-2", Decimal("50.00"), "fulfilled")
    code = """
def execute(ctx):
    amounts = [1] * 500
    amounts += [1] * 500
    return True
"""
    success, completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)

    assert (success, completed, transfers) == (False, False, [])
    assert error and "лимит песочницы" in error


def test_dsl_invalid_value_discards_partial_payment_and_flags() -> None:
    """Откатывает намерение и флаги, когда следующий расчёт выходит за денежный диапазон DSL."""
    ctx = ContractContext("c-1", "w-1", "w-2", Decimal("50.00"), "fulfilled")
    code = """
def execute(ctx):
    ctx.transfer(ctx.creator_id, ctx.receiver_id, Decimal('25.00'))
    ctx.complete()
    ctx.expire()
    return Decimal('1E+33') > 0
"""
    success, completed, transfers, error = SmartContractSandbox.execute_contract(code, ctx)

    assert (success, completed, transfers) == (False, False, [])
    assert error
    assert ctx._requested_transfers == []
    assert ctx._is_completed is False
    assert ctx._is_expired is False

    replay = SmartContractSandbox.execute_contract("def execute(ctx): return False", ctx)
    assert replay == (True, False, [], None)
