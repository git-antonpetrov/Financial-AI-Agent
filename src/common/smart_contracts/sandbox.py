"""Реализует изолированную AST-песочницу выполнения DSL смарт-контрактов."""

from __future__ import annotations

import ast
import copy
import math
import operator
import re
import sys
import time
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Context, Decimal, localcontext
from typing import Any, Callable

from .context import ContractContext

_MAX_SEQUENCE_REPEAT = 1000
_MAX_INT_LITERAL_DIGITS = 9
_INT_CONVERSION_LIMIT = 10**_MAX_INT_LITERAL_DIGITS
_MAX_FORMAT_WIDTH = 64
_MAX_VALUE_NODES = 1000
_MAX_AST_NODES = 4096
_MAX_AST_DEPTH = 64
_MAX_FUNCTIONS = 64
_MAX_NUMBER = 10**24
_MAX_OPERATIONS = 50_000
_MAX_EXECUTION_SECONDS = 3.0
_SCALAR_TYPES = (type(None), bool, int, float, str, Decimal, date, datetime)
_NUMBER_TYPES = (int, float, Decimal)
_COLLECTION_TYPES = (list, tuple, dict, set)
_SAFE_FORMAT_SPEC_RE = re.compile(
    r"^(?:[<>^=])?(?:[+-])?#?0?(?P<width>\d+)?(?:[_,])?(?:\.(?P<precision>\d+))?(?:[bcdeEfFgGnosxX%])?$"
)


def _constant_int(node: ast.AST) -> int | None:
    """Возвращает целое значение константы либо None, если узел не является целым литералом."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


def _sequence_like(node: ast.AST) -> bool:
    """Проверяет, порождает ли узел строку или коллекцию на уровне синтаксиса."""
    if isinstance(node, (ast.List, ast.Tuple, ast.JoinedStr)):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("str", "list", "tuple"):
        return True
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, (ast.Add, ast.Mult)):
            return _sequence_like(node.left) or _sequence_like(node.right)
        if isinstance(node.op, ast.Mod):
            return _sequence_like(node.left)
    return False


def _reject_sequence_multiplication(left: ast.AST, right: ast.AST) -> None:
    """Запрещает размножение строк и коллекций, включая обход через int(\"...\")."""
    for seq_node, factor_node in ((left, right), (right, left)):
        if not _sequence_like(seq_node):
            continue
        factor = _constant_int(factor_node)
        if factor is None or factor < 0 or factor > _MAX_SEQUENCE_REPEAT:
            raise SandboxExecutionError(
                "Размножение последовательности разрешено только на целый литерал от 0 до 1000"
            )
        if isinstance(seq_node, ast.Constant) and isinstance(seq_node.value, str):
            if len(seq_node.value) * factor > _MAX_SEQUENCE_REPEAT:
                raise SandboxExecutionError("Размножение строки превышает допустимый размер")


def _sandbox_str(value: Any = "") -> str:
    """Преобразует значение в строку без открытия методов форматирования класса str."""
    if type(value) not in _SCALAR_TYPES:
        raise SandboxExecutionError("str() принимает только скалярные значения")
    return _bounded_value(str(_bounded_value(value)))


def _sandbox_int(value: Any = 0, base: int | None = None) -> int:
    """Преобразует значение в int и отклоняет длинные строки, нечисловые значения и переполнение."""
    if isinstance(value, str):
        token = value.strip()
        digits = token[1:] if token.startswith(("+", "-")) else token
        if len(digits) > _MAX_INT_LITERAL_DIGITS:
            raise SandboxExecutionError("Слишком длинный аргумент int()")
        try:
            parsed = int(token, 10 if base is None else base)
        except ValueError:
            raise
        except TypeError as exc:
            raise SandboxExecutionError("Недопустимое основание системы счисления в int()") from exc
        if abs(parsed) >= _INT_CONVERSION_LIMIT:
            raise SandboxExecutionError("Результат int() превышает допустимый лимит песочницы")
        return parsed
    if base is not None:
        raise SandboxExecutionError("Основание системы счисления для int() допустимо только со строкой")
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise SandboxExecutionError("int() принимает только число или короткую строку")
    if isinstance(value, float):
        if not math.isfinite(value) or abs(value) >= _INT_CONVERSION_LIMIT:
            raise SandboxExecutionError("Аргумент int() должен быть конечным числом в пределах лимита")
        try:
            return int(value)
        except (OverflowError, ValueError) as exc:
            raise SandboxExecutionError("Аргумент int() не может быть преобразован в целое число") from exc
    if isinstance(value, Decimal):
        if not value.is_finite() or abs(value) >= Decimal(_INT_CONVERSION_LIMIT):
            raise SandboxExecutionError("Аргумент int() должен быть конечным Decimal в пределах лимита")
        try:
            return int(value)
        except (OverflowError, ValueError) as exc:
            raise SandboxExecutionError("Аргумент int() не может быть преобразован в целое число") from exc
    if abs(value) >= _INT_CONVERSION_LIMIT:
        raise SandboxExecutionError("Аргумент int() превышает допустимый лимит песочницы")
    return int(value)


def _sandbox_mul(left: Any, right: Any) -> Any:
    """Умножает числа и ограничивает размножение строк и коллекций."""
    sequence = None
    factor = None
    if isinstance(left, (str, list, tuple, bytes)) and isinstance(right, int) and not isinstance(right, bool):
        sequence, factor = left, right
    elif isinstance(right, (str, list, tuple, bytes)) and isinstance(left, int) and not isinstance(left, bool):
        sequence, factor = right, left
    if sequence is not None and factor is not None:
        if factor < 0 or factor > _MAX_SEQUENCE_REPEAT or len(sequence) * factor > _MAX_SEQUENCE_REPEAT:
            raise SandboxExecutionError("Размножение последовательности превышает лимит песочницы")
        return sequence * factor
    if isinstance(left, (int, float, Decimal)) and isinstance(right, (int, float, Decimal)):
        if isinstance(left, bool) or isinstance(right, bool):
            raise SandboxExecutionError("Недопустимое умножение")
        return left * right
    raise SandboxExecutionError("Недопустимое умножение")


class _MultiplicationRewriter(ast.NodeTransformer):
    """Направляет операции допустимого DSL к ограниченным обработчикам."""

    @staticmethod
    def _call(name: str, *args: ast.expr) -> ast.Call:
        """Создаёт внутренний вызов, недоступный из исходного текста."""
        return ast.Call(func=ast.Name(id=name, ctx=ast.Load()), args=list(args), keywords=[])

    def visit_BinOp(self, node: ast.BinOp) -> ast.Call:
        """Проверяет размер и тип обоих операндов перед вычислением."""
        return self._call("_dsl_binary", ast.Constant(type(node.op).__name__),
                          self.visit(node.left), self.visit(node.right))

    def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.expr:
        """Ограничивает размер и тип операнда при применении знака."""
        if isinstance(node.op, ast.Not):
            return self.generic_visit(node)
        return self._call("_dsl_unary", ast.Constant(type(node.op).__name__), self.visit(node.operand))

    def visit_Compare(self, node: ast.Compare) -> ast.Compare:
        """Проверяет изменяемые значения перед сравнениями без смены порядка вычисления."""
        node.left = self._call("_dsl_value", self.visit(node.left))
        node.comparators = [self._call("_dsl_value", self.visit(item)) for item in node.comparators]
        return node

    def visit_Call(self, node: ast.Call) -> ast.Call:
        """Проверяет входы и выходы всех прямых вызовов DSL."""
        for keyword in node.keywords:
            keyword.value = self.visit(keyword.value)
        call = self._call("_dsl_call", node.func, *(self.visit(arg) for arg in node.args))
        call.keywords = node.keywords
        return call

    def visit_Attribute(self, node: ast.Attribute) -> ast.expr:
        """Отделяет пользовательские временные поля от объекта контекста."""
        if node.attr in _CONTEXT_PROPERTIES:
            return self._call("_dsl_value", node)
        slot = ast.Subscript(value=ast.Name(id="_dsl_slots", ctx=ast.Load()),
                             slice=ast.Constant(node.attr), ctx=node.ctx)
        return slot

    def visit_FormattedValue(self, node: ast.FormattedValue) -> ast.Call:
        """Вызывает безопасный форматировщик вместо Python FORMAT_VALUE."""
        return self._call("_dsl_format", self.visit(node.value), ast.Constant(_format_spec(node)),
                          ast.Constant(node.conversion))

    def visit_JoinedStr(self, node: ast.JoinedStr) -> ast.Call:
        """Ограничивает итоговый размер строки."""
        return self._call("_dsl_join", *(self.visit(part) for part in node.values))

    def _collection(self, node: ast.expr) -> ast.Call:
        """Ограничивает суммарный размер вложенных значений литерала."""
        return self._call("_dsl_value", self.generic_visit(node))

    visit_List = _collection
    visit_Tuple = _collection
    visit_Dict = _collection
    visit_Set = _collection

    def _assign(self, targets: list[ast.expr], value: ast.expr) -> ast.stmt:
        """Записывает значение, а элементы коллекции обновляет через проверку типов."""
        if len(targets) == 1 and isinstance(targets[0], ast.Subscript):
            target = targets[0]
            return ast.Expr(value=self._call("_dsl_store", target.value, self.visit(target.slice), value))
        return ast.Assign(targets=[self.visit(target) for target in targets], value=value)

    def visit_Assign(self, node: ast.Assign) -> ast.stmt:
        """Ограничивает присваивание элемента и изолирует временные поля."""
        return self._assign(node.targets, self.visit(node.value))

    def visit_AugAssign(self, node: ast.AugAssign) -> ast.stmt:
        """Выполняет составное присваивание через ограниченный обработчик."""
        loaded = copy.deepcopy(node.target)
        loaded.ctx = ast.Load()
        value = self._call("_dsl_augmented", ast.Constant(type(node.op).__name__),
                           self.visit(loaded), self.visit(node.value))
        return self._assign([node.target], value)


@dataclass
class _LexicalScope:
    """Хранит локальные определения функций и переменных одной области видимости AST."""

    funcs: dict[str, list[ast.FunctionDef]]
    local_vars: set[str]
    parent: _LexicalScope | None = None


def _function_param_names(fn: ast.FunctionDef) -> set[str]:
    """Возвращает множество имён параметров функции AST."""
    names: set[str] = set()
    for arg in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs):
        names.add(arg.arg)
    if fn.args.vararg is not None:
        names.add(fn.args.vararg.arg)
    if fn.args.kwarg is not None:
        names.add(fn.args.kwarg.arg)
    return names


def _iter_scope_nodes(stmts: list[ast.stmt]) -> list[ast.AST]:
    """Обходит узлы текущего блока без спуска в тела вложенных функций и классов."""
    collected: list[ast.AST] = []
    stack: list[ast.AST] = list(reversed(stmts))
    while stack:
        current = stack.pop()
        collected.append(current)
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for child in reversed(list(ast.iter_child_nodes(current))):
            stack.append(child)
    return collected


def _resolve_func_targets(name: str, scope: _LexicalScope) -> list[ast.FunctionDef]:
    """Разрешает имя функции по лексическим областям видимости с учётом затенения переменными."""
    cur: _LexicalScope | None = scope
    while cur is not None:
        if name in cur.funcs:
            return cur.funcs[name]
        if name in cur.local_vars:
            return []
        cur = cur.parent
    return []


def _check_call_graph_recursion(module: ast.Module) -> None:
    """Строит граф вызовов локальных FunctionDef и запрещает прямую и взаимную рекурсию."""
    fn_scopes: dict[int, _LexicalScope] = {}
    fn_by_id: dict[int, ast.FunctionDef] = {}
    all_funcs: list[ast.FunctionDef] = []

    def build_scope(stmts: list[ast.stmt], parent: _LexicalScope | None, params: set[str]) -> _LexicalScope:
        scope = _LexicalScope(funcs={}, local_vars=set(params), parent=parent)
        found_funcs: list[ast.FunctionDef] = []
        for node in _iter_scope_nodes(stmts):
            if isinstance(node, ast.FunctionDef):
                scope.funcs.setdefault(node.name, []).append(node)
                found_funcs.append(node)
                all_funcs.append(node)
                fn_by_id[id(node)] = node
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                scope.local_vars.add(node.id)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                scope.local_vars.add(node.name)
        for fn in found_funcs:
            scope.local_vars.discard(fn.name)
        for fn in found_funcs:
            fn_scopes[id(fn)] = build_scope(fn.body, scope, _function_param_names(fn))
        return scope

    build_scope(module.body, None, set())

    edges: dict[int, list[int]] = {id(fn): [] for fn in all_funcs}
    for fn in all_funcs:
        fn_scope = fn_scopes[id(fn)]
        seen_targets: set[int] = set()
        for node in _iter_scope_nodes(fn.body):
            ref_name: str | None = None
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                ref_name = node.func.id
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                ref_name = node.id
            if ref_name is None:
                continue
            for target_fn in _resolve_func_targets(ref_name, fn_scope):
                target_id = id(target_fn)
                if target_id not in seen_targets:
                    seen_targets.add(target_id)
                    edges[id(fn)].append(target_id)

    state: dict[int, int] = {}
    path: list[int] = []

    def dfs(node_id: int) -> None:
        state[node_id] = 1
        path.append(node_id)
        for nxt in edges.get(node_id, ()):
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                if nxt == node_id:
                    fn_name = fn_by_id[node_id].name
                    raise SandboxExecutionError(
                        f"Рекурсивный вызов функции '{fn_name}' категорически запрещен в смарт-контрактах"
                    )
                cycle_start = path.index(nxt)
                cycle_names = [fn_by_id[item].name for item in path[cycle_start:]] + [fn_by_id[nxt].name]
                raise SandboxExecutionError(
                    f"Взаимная рекурсия функций ({' -> '.join(cycle_names)}) категорически запрещена в смарт-контрактах"
                )
            if nxt_state == 0:
                dfs(nxt)
        path.pop()
        state[node_id] = 2

    for fn in all_funcs:
        fn_id = id(fn)
        if state.get(fn_id, 0) == 0:
            dfs(fn_id)


class SandboxExecutionError(Exception):
    """Исключение, возникающее при нарушении правил безопасности или ошибке выполнения песочницы."""


def _bounded_value(value: Any) -> Any:
    """Принимает только значения известных типов и ограничивает суммарный размер коллекций."""
    pending = [value]
    remaining = _MAX_VALUE_NODES
    while pending:
        item = pending.pop()
        item_type = type(item)
        remaining -= 1
        if item_type is str:
            if len(item) > _MAX_SEQUENCE_REPEAT:
                raise SandboxExecutionError("Длина строки превышает допустимый лимит песочницы")
        elif item_type in _NUMBER_TYPES:
            if item_type is Decimal and (
                not item.is_finite()
                or abs(item.as_tuple().exponent) > 32
                or len(item.as_tuple().digits) > 32
            ):
                raise SandboxExecutionError("Значение Decimal выходит за допустимые пределы песочницы")
            if item_type is float and not math.isfinite(item):
                raise SandboxExecutionError("Число должно быть конечным")
            if abs(item) > _MAX_NUMBER:
                raise SandboxExecutionError("Число превышает допустимый лимит песочницы")
        elif item_type in _COLLECTION_TYPES:
            children = len(item) * (2 if item_type is dict else 1)
            if children + len(pending) > remaining:
                raise SandboxExecutionError("Размер коллекции превышает допустимый лимит песочницы")
            if item_type is dict:
                pending.extend(item.keys())
                pending.extend(item.values())
            else:
                pending.extend(item)
        elif item_type not in _SCALAR_TYPES:
            raise SandboxExecutionError("Неподдерживаемый тип значения DSL")
        if remaining < 0:
            raise SandboxExecutionError("Размер коллекции превышает допустимый лимит песочницы")
    return value


_NUMERIC_OPERATIONS = {
    "Add": operator.add,
    "Sub": operator.sub,
    "Mult": operator.mul,
    "Div": operator.truediv,
    "FloorDiv": operator.floordiv,
    "Mod": operator.mod,
}


def _bounded_binary(kind: str, left: Any, right: Any) -> Any:
    """Проверяет типы и размер операндов до вызова ограниченной операции."""
    _bounded_value(left)
    _bounded_value(right)
    left_type, right_type = type(left), type(right)
    if left_type in _NUMBER_TYPES and right_type in _NUMBER_TYPES:
        return _bounded_value(_NUMERIC_OPERATIONS[kind](left, right))
    if kind == "Mult":
        return _bounded_value(_sandbox_mul(left, right))
    if kind == "Add" and left_type is right_type and left_type in (str, list, tuple):
        if len(left) + len(right) > _MAX_SEQUENCE_REPEAT:
            raise SandboxExecutionError("Длина последовательности превышает допустимый лимит песочницы")
        return _bounded_value(left + right)
    raise SandboxExecutionError("Недопустимые операнды арифметической операции DSL")


def _bounded_augmented(kind: str, left: Any, right: Any) -> Any:
    """Сохраняет ссылки на изменяемый список при сложении в пределах лимитов DSL."""
    result = _bounded_binary(kind, left, right)
    if kind != "Add" or type(left) is not list or type(right) is not list:
        return result

    previous = left.copy()
    left[:] = result
    try:
        return _bounded_value(left)
    except SandboxExecutionError:
        # Повторная проверка учитывает ссылки, которые замкнулись после изменения списка.
        left[:] = previous
        raise


def _bounded_unary(kind: str, value: Any) -> Any:
    """Применяет знак только к ограниченному числовому операнду."""
    if type(value) not in _NUMBER_TYPES:
        raise SandboxExecutionError("Знак применим только к числу")
    _bounded_value(value)
    return _bounded_value(-value if kind == "USub" else +value)


def _bounded_store(container: Any, index: Any, value: Any) -> None:
    """Обновляет скалярный элемент локальной коллекции без создания циклов."""
    if type(value) not in _SCALAR_TYPES or type(container) not in (list, dict):
        raise SandboxExecutionError("Присваивание допускает только скалярный элемент списка или словаря")
    _bounded_value(container)
    _bounded_value(index)
    container[index] = _bounded_value(value)
    _bounded_value(container)


def _format_spec(node: ast.FormattedValue) -> str:
    """Извлекает постоянную спецификацию с ограниченной шириной и точностью."""
    if node.format_spec is None:
        return ""
    if not isinstance(node.format_spec, ast.JoinedStr) or any(
        not isinstance(part, ast.Constant) or not isinstance(part.value, str) for part in node.format_spec.values
    ):
        raise SandboxExecutionError("Динамические выражения в спецификации форматирования f-строки запрещены")
    spec = "".join(part.value for part in node.format_spec.values)
    match = _SAFE_FORMAT_SPEC_RE.fullmatch(spec) if len(spec) <= 24 else None
    if match is None:
        raise SandboxExecutionError("Недопустимая спецификация форматирования f-строки")
    for size in (match.group("width"), match.group("precision")):
        if size is not None and int(size) > _MAX_FORMAT_WIDTH:
            raise SandboxExecutionError("Ширина или точность форматирования превышает лимит песочницы")
    return spec


def _bounded_format(value: Any, spec: str, conversion: int) -> str:
    """Форматирует проверенный скаляр и ограничивает полученную строку."""
    if type(value) not in _SCALAR_TYPES:
        raise SandboxExecutionError("Форматирование допускает только скалярные значения")
    _bounded_value(value)
    if conversion != -1:
        value = {ord("s"): str, ord("r"): repr, ord("a"): ascii}[conversion](value)
    return _bounded_value(format(value, spec))


def _bounded_join(*parts: str) -> str:
    """Собирает f-строку только в пределах общего лимита длины."""
    if sum(map(len, parts)) > _MAX_SEQUENCE_REPEAT:
        raise SandboxExecutionError("Длина f-строки превышает допустимый лимит песочницы")
    return "".join(parts)


def _bounded_round(value: Any, ndigits: int | None = None) -> Any:
    """Округляет число с ограниченной точностью."""
    if ndigits is not None and (type(ndigits) is not int or abs(ndigits) > _MAX_FORMAT_WIDTH):
        raise SandboxExecutionError("Точность округления превышает допустимый лимит песочницы")
    return round(value) if ndigits is None else round(value, ndigits)


def _bounded_call(func: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
    """Проверяет ограниченные значения до прямого вызова и после него."""
    for value in (*args, *kwargs.values()):
        _bounded_value(value)
    return _bounded_value(func(*args, **kwargs))


_CONTEXT_PROPERTIES = frozenset({
    "contract_id", "creator_id", "receiver_id", "amount", "condition_status",
    "current_date", "current_datetime", "scheduled_at", "expires_at", "allow_cancel",
})
_CONTEXT_METHODS = frozenset({
    "get_condition_status", "get_event_status", "has_event", "all_events_fulfilled",
    "any_event_failed", "is_schedule_due", "is_expired", "expire", "transfer", "complete",
})
_BINARY_NODES = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod)
_ALLOWED_AST_NODES = frozenset({
    ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.If, ast.Return, ast.Pass,
    ast.Expr, ast.Assign, ast.AugAssign, ast.Name, ast.Load, ast.Store, ast.Attribute,
    ast.Constant, ast.Call, ast.keyword, ast.BoolOp, ast.And, ast.Or, ast.UnaryOp,
    ast.Not, ast.UAdd, ast.USub, ast.BinOp, *_BINARY_NODES, ast.Compare, ast.Eq, ast.NotEq,
    ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn, ast.Is, ast.IsNot, ast.IfExp,
    ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Subscript, ast.Slice, ast.JoinedStr, ast.FormattedValue,
})
_UNSUPPORTED_DIAGNOSTICS = {
    ast.Import: "Импорт модулей запрещён в смарт-контрактах",
    ast.ImportFrom: "Импорт модулей запрещён в смарт-контрактах",
    ast.While: "Использование циклов (while) запрещено в смарт-контрактах",
    ast.For: "Использование циклов (for) запрещено в смарт-контрактах",
    ast.ListComp: "Использование списковых включений (list comprehensions) запрещено",
    ast.SetComp: "Использование set comprehensions запрещено",
    ast.DictComp: "Использование dict comprehensions запрещено",
    ast.GeneratorExp: "Использование генераторных выражений (generator expressions) запрещено",
}
_FORMAT_ATTRIBUTES = frozenset({"format", "format_map"})


def _limited_ast(module: ast.Module) -> list[ast.AST]:
    """Ограничивает размер и глубину дерева до рекурсивных обходов."""
    pending: list[tuple[ast.AST, int]] = [(module, 0)]
    nodes = []
    while pending:
        node, depth = pending.pop()
        nodes.append(node)
        if len(nodes) > _MAX_AST_NODES or depth > _MAX_AST_DEPTH:
            raise SandboxExecutionError("Сложность AST превышает допустимый лимит песочницы")
        pending.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
    return nodes


class SecurityASTVisitor(ast.NodeVisitor):
    """Разрешает только явно описанную грамматику смарт-контрактов."""

    def __init__(self) -> None:
        """Создаёт состояние для проверки отдельного модуля DSL."""
        super().__init__()
        self.has_execute_function = False
        self._functions: set[str] = set()
        self._context_arg: str | None = None
        self._slots: set[str] = set()

    def visit(self, node: ast.AST) -> Any:
        """Отклоняет незнакомый тип узла, включая добавленный будущей версией Python."""
        if type(node) not in _ALLOWED_AST_NODES:
            raise SandboxExecutionError(_UNSUPPORTED_DIAGNOSTICS.get(
                type(node), f"Конструкция {type(node).__name__} не поддерживается DSL"
            ))
        return super().visit(node)

    def visit_Module(self, node: ast.Module) -> None:
        """Разрешает определения функций и ровно одну верхнеуровневую точку входа."""
        for stmt in node.body:
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                self.visit(stmt)
            if not isinstance(stmt, ast.FunctionDef):
                raise SandboxExecutionError("На верхнем уровне смарт-контракта разрешены только определения функций")
        nodes = _limited_ast(node)
        functions = [item for item in nodes if isinstance(item, ast.FunctionDef)]
        if len(functions) > _MAX_FUNCTIONS:
            raise SandboxExecutionError("Число функций превышает допустимый лимит песочницы")
        self._functions = {item.name for item in functions}
        entry = [item for item in node.body if item.name == "execute"]
        if len(entry) != 1 or len(entry[0].args.args) != 1 or sum(fn.name == "execute" for fn in functions) != 1:
            raise SandboxExecutionError("В смарт-контракте не найдена обязательная функция 'execute(ctx)'")
        self._context_arg = entry[0].args.args[0].arg
        self._slots = {
            item.attr for item in nodes
            if isinstance(item, ast.Attribute) and isinstance(item.ctx, ast.Store)
            and isinstance(item.value, ast.Name) and item.value.id == self._context_arg
        }
        _check_call_graph_recursion(node)
        self.generic_visit(node)
        self.has_execute_function = True

    def _check_name(self, name: str) -> None:
        """Отклоняет слишком длинные и внутренние идентификаторы."""
        if name.startswith("_") or len(name) > 128:
            raise SandboxExecutionError("Идентификатор DSL недопустим")

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Разрешает функции только с простыми позиционными параметрами."""
        self._check_name(node.name)
        args = node.args
        if (
            node.name in SmartContractSandbox.SAFE_BUILTINS or node.name == self._context_arg
            or node.decorator_list or node.returns is not None or node.type_comment is not None
            or args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg or args.defaults
        ):
            raise SandboxExecutionError("Функция DSL допускает только простые параметры без значений по умолчанию")
        for param in args.args:
            self._check_name(param.arg)
            if (
                param.annotation is not None or param.arg in self._functions
                or param.arg in SmartContractSandbox.SAFE_BUILTINS
            ):
                raise SandboxExecutionError("Недопустимый параметр функции DSL")
            if param.arg == self._context_arg and node.name != "execute":
                raise SandboxExecutionError("Имя контекста зарезервировано для точки входа DSL")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        """Разрешает локальные значения и запрещает чтение функций как объектов."""
        self._check_name(node.id)
        if node.id == self._context_arg or node.id in self._functions or node.id in SmartContractSandbox.SAFE_BUILTINS:
            raise SandboxExecutionError("Контекст и функции DSL нельзя передавать как значения")

    def visit_Constant(self, node: ast.Constant) -> None:
        """Ограничивает размеры литералов до их попадания в исполняемый код."""
        _bounded_value(node.value)

    def _context_attribute(self, node: ast.Attribute) -> None:
        """Ограничивает обращение к атрибутам прямым доступом к контексту."""
        if node.attr.startswith("_"):
            raise SandboxExecutionError(f"Запрещен доступ к приватным и специальным атрибутам ('{node.attr}')")
        if node.attr in _FORMAT_ATTRIBUTES:
            raise SandboxExecutionError(f"Вызов метода '{node.attr}' категорически запрещен в смарт-контрактах")
        self._check_name(node.attr)
        if not isinstance(node.value, ast.Name) or node.value.id != self._context_arg:
            raise SandboxExecutionError("Доступ к атрибутам вне контекста DSL запрещен")

    def visit_Attribute(self, node: ast.Attribute) -> None:
        """Разрешает чтение свойств контекста и временные поля текущего расчёта."""
        self._context_attribute(node)
        if node.attr in _CONTEXT_PROPERTIES and isinstance(node.ctx, ast.Load):
            return
        if node.attr not in _CONTEXT_PROPERTIES | _CONTEXT_METHODS and node.attr in self._slots:
            return
        raise SandboxExecutionError("Свойство не входит в доступный интерфейс контекста DSL")

    def visit_Call(self, node: ast.Call) -> None:
        """Разрешает только прямые вызовы встроенных функций, помощников и методов контекста."""
        if isinstance(node.func, ast.Name):
            func = node.func.id
            if func not in SmartContractSandbox.SAFE_BUILTINS and func not in self._functions:
                raise SandboxExecutionError(f"Запрещено обращение к небезопасной функции или объекту '{func}'")
        elif isinstance(node.func, ast.Attribute):
            self._context_attribute(node.func)
            if node.func.attr not in _CONTEXT_METHODS:
                raise SandboxExecutionError("Метод не входит в доступный интерфейс контекста DSL")
        else:
            raise SandboxExecutionError("Допускаются только прямые вызовы функций DSL")
        for arg in node.args:
            self.visit(arg)
        for keyword in node.keywords:
            if keyword.arg is None:
                raise SandboxExecutionError("Распаковка аргументов не поддерживается DSL")
            self._check_name(keyword.arg)
            self.visit(keyword.value)

    def visit_Dict(self, node: ast.Dict) -> None:
        """Проверяет обычные элементы словаря и отклоняет распаковку."""
        if any(key is None for key in node.keys):
            raise SandboxExecutionError("Распаковка словаря не поддерживается DSL")
        self.generic_visit(node)

    def _visit_target(self, target: ast.expr) -> None:
        """Разрешает простые цели присваивания без повторно вычисляемых выражений."""
        if isinstance(target, ast.Subscript):
            if not isinstance(target.value, ast.Name) or not isinstance(target.slice, (ast.Constant, ast.Name)):
                raise SandboxExecutionError("Элемент присваивания требует простого индекса и локальной коллекции")
        elif not isinstance(target, (ast.Name, ast.Attribute)):
            raise SandboxExecutionError("Недопустимая цель присваивания DSL")
        self.visit(target)

    def visit_Assign(self, node: ast.Assign) -> None:
        """Проверяет присваивание значений, включая простой элемент коллекции."""
        if len(node.targets) > 1 and any(not isinstance(target, ast.Name) for target in node.targets):
            raise SandboxExecutionError("В цепочке присваивания допустимы только локальные переменные")
        self.visit(node.value)
        for target in node.targets:
            self._visit_target(target)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        """Проверяет арифметическую операцию и цель составного присваивания."""
        self.visit(node.op)
        self.visit(node.value)
        self._visit_target(node.target)

    def visit_FormattedValue(self, node: ast.FormattedValue) -> None:
        """Проверяет выражение и ограничивает постоянную спецификацию f-строки."""
        _format_spec(node)
        if node.conversion not in (-1, ord("s"), ord("r"), ord("a")):
            raise SandboxExecutionError("Недопустимое преобразование f-строки")
        self.visit(node.value)


class SmartContractSandbox:
    """Изолированная песочница для выполнения DSL-кода смарт-контрактов цифрового рубля."""

    SAFE_BUILTINS: dict[str, Any] = {
        "len": len,
        "round": _bounded_round,
        "int": _sandbox_int,
        "float": float,
        "str": _sandbox_str,
        "bool": bool,
        "list": list,
        "dict": dict,
        "set": set,
        "tuple": tuple,
        "min": min,
        "max": max,
        "abs": abs,
        "sum": sum,
        "Decimal": Decimal,
    }

    MAX_CODE_SIZE: int = 65536  # Максимальный размер исходного кода смарт-контракта (64 КБ)

    @classmethod
    def validate_code(cls, code: str) -> None:
        """Проверяет код той же грамматикой и компилятором, что и расчёт."""
        cls._compile_dsl(code)

    @classmethod
    def _compile_dsl(cls, code: str) -> Any:
        """Разбирает, проверяет и переписывает AST смарт-контракта перед компиляцией."""
        if type(code) is not str or len(code) > cls.MAX_CODE_SIZE:
            raise SandboxExecutionError(
                f"Размер исходного кода смарт-контракта превышает лимит {cls.MAX_CODE_SIZE} байт"
            )

        try:
            if len(code.encode("utf-8")) > cls.MAX_CODE_SIZE:
                raise SandboxExecutionError(
                    f"Размер исходного кода смарт-контракта превышает лимит {cls.MAX_CODE_SIZE} байт"
                )
            tree = ast.parse(code)
            SecurityASTVisitor().visit(tree)
            transformed = _MultiplicationRewriter().visit(tree)
            return compile(ast.fix_missing_locations(transformed), filename="<smart_contract>", mode="exec")
        except (SyntaxError, UnicodeError, ValueError, RecursionError) as error:
            raise SandboxExecutionError("Некорректный синтаксис смарт-контракта") from error

    @classmethod
    def execute_contract(
        cls,
        code: str,
        ctx: ContractContext,
        timeout_seconds: float = _MAX_EXECUTION_SECONDS,
        max_operations: int = _MAX_OPERATIONS,
    ) -> tuple[bool, bool, list[dict[str, Any]], str | None]:
        """Исполняет проверенный код смарт-контракта в изолированном контексте с лимитами.

        Аргументы:
            code: Исходный код смарт-контракта на Python.
            ctx: Контекст исполнения смарт-контракта.
            timeout_seconds: Лимит времени выполнения в секундах.
            max_operations: Максимальное число выполняемых шагов.

        Возвращает:
            Кортеж из признака успеха, признака завершения, списка переводов и текста ошибки.
        """
        if type(ctx) is not ContractContext:
            return False, False, [], "Требуется штатный контекст смарт-контракта"
        if (
            type(timeout_seconds) not in (int, float) or timeout_seconds <= 0
            or (type(timeout_seconds) is float and not math.isfinite(timeout_seconds))
        ):
            return False, False, [], "Превышено максимальное время выполнения смарт-контракта"
        if type(max_operations) is not int or max_operations <= 0:
            return False, False, [], "Превышен лимит вычислительной сложности смарт-контракта"
        timeout_seconds = min(timeout_seconds, _MAX_EXECUTION_SECONDS)
        max_operations = min(max_operations, _MAX_OPERATIONS)
        transfers_before = len(ctx._requested_transfers)
        completed_before = ctx._is_completed
        expired_before = ctx._is_expired
        try:
            compiled_code = cls._compile_dsl(code)

            restricted_globals: dict[str, Any] = {
                "__builtins__": dict(cls.SAFE_BUILTINS),
                "_dsl_binary": _bounded_binary,
                "_dsl_augmented": _bounded_augmented,
                "_dsl_unary": _bounded_unary,
                "_dsl_value": _bounded_value,
                "_dsl_format": _bounded_format,
                "_dsl_join": _bounded_join,
                "_dsl_store": _bounded_store,
                "_dsl_call": _bounded_call,
                "_dsl_slots": {},
            }

            deadline = time.monotonic() + timeout_seconds
            ops_count = 0
            previous_trace = sys.gettrace()

            def trace_limits(frame: Any, event: str, _arg: Any) -> Any:
                """Прерывает интерпретацию DSL при превышении времени или числа инструкций."""
                nonlocal ops_count
                if frame.f_code.co_filename != "<smart_contract>":
                    return None
                if event == "call":
                    frame.f_trace_opcodes = True
                ops_count += 1
                if ops_count > max_operations:
                    raise SandboxExecutionError(
                        f"Превышен лимит вычислительной сложности смарт-контракта ({max_operations} операций)"
                    )
                if time.monotonic() > deadline:
                    raise SandboxExecutionError(
                        f"Превышено максимальное время выполнения смарт-контракта ({timeout_seconds} сек)"
                    )
                return trace_limits

            with localcontext(Context(prec=28, Emin=-32, Emax=32)):
                sys.settrace(trace_limits)
                try:
                    exec(compiled_code, restricted_globals)
                    result = restricted_globals["execute"](ctx)
                finally:
                    sys.settrace(previous_trace)

            is_completed = bool(_bounded_value(result)) or ctx._is_completed
            return True, is_completed, list(ctx._requested_transfers), None

        except Exception as error:
            del ctx._requested_transfers[transfers_before:]
            object.__setattr__(ctx, "_is_completed", completed_before)
            object.__setattr__(ctx, "_is_expired", expired_before)
            message = str(error) if isinstance(error, SandboxExecutionError) else f"{type(error).__name__}: {error}"
            return False, False, [], message


__all__ = [
    "ContractContext",
    "SandboxExecutionError",
    "SecurityASTVisitor",
    "SmartContractSandbox",
]
