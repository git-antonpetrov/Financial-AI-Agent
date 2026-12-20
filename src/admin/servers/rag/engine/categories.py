"""Классифицирует общий корпус до передачи фрагментов на векторизацию."""

from dataclasses import asdict, dataclass
import json
import re

from psycopg2.extensions import cursor

from src.admin.servers.shared.documents.registry import Registry
from src.admin.servers.shared.legal.extract import Legal

_TOPICS = {
    "cbr": r"банк(?:а|ом|у)? россии|цб рф|центральн\w+ банк\w* российской федерации",
    "fms": r"росфинмониторинг\w*",
    "fts": r"фнс|федеральн\w+ налогов\w+ служб\w*",
    "banking": r"банковск\w*|вклад\w*|кредит\w*|открыти\w+ счет\w*|перевод\w+ денежн\w+ средств",
    "investment": r"инвестици\w*|брокерск\w*|ценн\w+ бумаг\w*|иис",
    "digital_ruble": r"цифров\w+ рубл\w*",
    "tax": r"налог\w*|ндфл|ндс",
    "banks": r"банк(?:и|а|ов|ом|у|е|ами|ах)?(?! россии)|кредитн\w+ организаци\w*",
    "brokers": r"брокер\w*",
    "exchanges": r"бирж\w*",
}
_PUBLISHERS = {"cbr": "Банк России", "fms": "Росфинмониторинг", "fts": "ФНС"}
_KINDS = {
    "codes": ("Кодекс", r"кодекс"),
    "laws": ("Федеральный закон", r"федеральный (?:конституционный )?закон"),
    "bylaws": ("Подзаконный акт", r"указание|положение|приказ|постановление|указ"),
    "memos": ("Памятка", r"памятка"),
    "answers": ("Ответы", r"ответ(?:ы)? на вопрос\w*|вопросы и ответы"),
    "guidance": ("Методические рекомендации", r"методические рекомендации"),
    "forms": ("Форма", r"форма|бланк"),
    "samples": ("Образец", r"образец"),
    "instructions": ("Инструкция", r"инструкция"),
    "methods": ("Методика", r"методика"),
}
_NORMATIVE = {"codes", "laws", "bylaws"}
_PROCEDURES = r"(?:банковские|налоговые|инвестиционные) процедуры|процедуры (?:банка|брокера|цифрового рубля)"
_PRIVATE = re.compile(
    r"\b(?:выписка (?:по|из|со?) (?:банковского |лицевого |брокерского |моего )?(?:счет\w*|карт\w*|банк\w*)"
    r"|банковская выписка|отчет брокера|брокерский отчет|выписка (?:клиента|владельца)"
    r"|личн\w+ (?:кабинет|документ\w*)|пользовательск\w+ документ\w*|документ\w* пользователя"
    r"|(?:мои|моя|мой) (?:счет\w*|портфель|карт\w*|выписка|баланс|документ\w*)"
    r"|(?:фио|ф\.и\.о\.|паспорт|снилс|номер счета|номер карты|держатель карты|владелец счета)\s*[:№]\s*\w"
    r"|(?:паспорт|снилс|номер карты|номер счета)\s+\d"
    r"|(?:текущ\w+|актуальн\w+|доступн\w+|ваш\w*) (?:баланс\w*|остат\w*|котировк\w*|курс\w*)"
    r"|(?:остаток|баланс|котировк\w*|курс валют\w*|цена акции)\b.{0,60}?\d"
    r"|[a-z]{3}[/\-][a-z]{3}\s*[:=]?\s*\d|(?:курс|цена)\s+[a-z]{3,6}\b.{0,20}\d"
    r"|(?:[a-z]{3,6})\s*[:=]?\s*\d+(?:[,.]\d+)?\s*(?:руб|₽|rub)"
    r"|\d{20}\b)"
)
_FIELDS = re.compile(r"^(издатель|организация|продукт|категория клиента|область применения)\s*:\s*(.{1,200})$", re.I)


@dataclass(frozen=True)
class Profile:
    """Сохраняет независимые признаки источника и множество рубрик поколения."""

    title: str
    authority: str
    publisher: str | None
    organization: str | None
    product: str | None
    client_category: str | None
    scope: str | None
    categories: tuple[str, ...]
    informational: bool


def _header(lines: list[tuple[str, str]]) -> str:
    """Берёт заголовок без разметки и отдельного имени регулятора."""
    for _, line in lines[:2]:
        title = line[:300].strip("# \t").casefold()
        if title not in {name.casefold() for name in _PUBLISHERS.values()}:
            return title
    return ""


def is_reference(lines: list[tuple[str, str]]) -> bool:
    """Выделяет явный справочный заголовок до извлечения реквизитов цитируемых законов."""
    header = _header(lines)
    if re.match(r"инструкция (?:банка россии|цб рф|фнс|росфинмониторинга)\b", header):
        return False
    return bool(re.match(rf"(?:{_PROCEDURES})\b", header)) or any(
        re.match(rf"(?:{pattern})\b", header) for code, (_, pattern) in _KINDS.items() if code not in _NORMATIVE
    )


def validate_public(text: str) -> None:
    """Отклоняет явные приватные и рыночные данные до построения индекса."""
    if _PRIVATE.search(" ".join(text.casefold().replace("ё", "е").split())):
        raise ValueError("Материал не допускается в общий корпус.")


def classify(lines: list[tuple[str, str]], law: Legal) -> Profile:
    """Различает тип и тематику материала, не повышает статус спорного акта."""
    text = " ".join(value for _, value in lines)
    validate_public(text)
    text = " ".join(text.casefold().replace("ё", "е").split())
    fields = {match[1].casefold(): match[2] for _, value in lines[:20] if (match := _FIELDS.fullmatch(value))}
    header = _header(lines)
    topics = {code for code, pattern in _TOPICS.items() if re.search(rf"\b(?:{pattern})\b", text)}
    reference = is_reference(lines)
    kinds = [
        code
        for code, (_, pattern) in _KINDS.items()
        if (not reference or code not in _NORMATIVE) and re.search(rf"\b(?:{pattern})\b", header)
    ]
    publisher = fields.get("издатель") or next(
        (
            name
            for code, name in _PUBLISHERS.items()
            if lines and re.search(rf"\b(?:{_TOPICS[code]})\b", lines[0][1][:300], re.I)
        ),
        None,
    )
    title = _KINDS[kinds[0]][0] if kinds else ("Процедуры" if reference else "Материал")
    authority = "не определена"
    informational = False
    if law.key:
        title = law.key.kind
        publisher = law.key.issuer
        if title == "Письмо":
            authority = "разъяснение"
        else:
            authority = "нормативный акт"
            topics.add("laws" if title.startswith("Федеральный") else "bylaws")
    elif reference and law.issues == ("unknown_identity",):
        informational = True
        authority = "справочный материал"
    client = fields.get("категория клиента")
    if not client:
        client = next(
            (
                name
                for name in ("физических лиц", "юридических лиц", "индивидуальных предпринимателей")
                if f"для {name}" in text
            ),
            None,
        )
    return Profile(
        title,
        authority,
        publisher,
        fields.get("организация"),
        fields.get("продукт") or ("Цифровой рубль" if "digital_ruble" in topics else None),
        client,
        fields.get("область применения"),
        tuple(sorted(topics.union(kinds))),
        informational,
    )


def save(cur: cursor, registry: Registry, generation: str, profile: Profile) -> None:
    """Связывает профиль и категории с поколением в транзакции индексатора."""
    sealed = registry._seal(json.dumps(asdict(profile), ensure_ascii=False), f"profile:{generation}")
    cur.execute(
        """INSERT INTO document_registry.source_profiles(generation_id,informational,encrypted_profile)
           VALUES (%s,%s,%s)""",
        (generation, profile.informational, sealed),
    )
    cur.executemany(
        """INSERT INTO document_registry.source_categories(generation_id,category_id)
           VALUES (%s,(SELECT category_id FROM document_registry.categories WHERE code=%s))""",
        [(generation, code) for code in profile.categories],
    )
