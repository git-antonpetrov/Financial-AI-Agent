"""Извлекает явно записанные реквизиты и основания изменений из потока блоков."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, timedelta
import re


@dataclass(frozen=True)
class Key:
    """Определяет акт независимо от его редакции и короткого названия."""

    jurisdiction: str
    kind: str
    issuer: str
    number: str
    act_date: date


@dataclass(frozen=True)
class Change:
    """Связывает изменение с первичным фрагментом и полуоткрытым интервалом."""

    kind: str
    block_id: str
    fragment: str
    target: Key | None
    provision: str | None
    start: date | None
    end: date | None
    ambiguous: bool


@dataclass(frozen=True)
class Legal:
    """Отделяет календарные даты от времени технической обработки."""

    key: Key | None
    alias: str
    adopted: date | None
    published: date | None
    edition: date | None
    start: date | None
    end: date | None
    repealed: date | None
    consolidated: bool
    provisions: dict[str, str]
    changes: tuple[Change, ...]
    issues: tuple[str, ...]


_MONTHS = "января февраля марта апреля мая июня июля августа сентября октября ноября декабря".split()
_DATE = (
    r"(?:\d{4}-\d{2}-\d{2}|\d{1,2}[./]\d{1,2}[./]\d{4}|"
    rf"\d{{1,2}}\s+(?:{'|'.join(_MONTHS)})\s+\d{{4}})(?!\d)"
)
_YEAR = r"(?:\s+г(?:ода|\.)?)?"
_NUMBER = r"(?:№|N)\s*([А-ЯЁA-Z0-9]+(?:\s*[-/]\s*[А-ЯЁA-Z0-9]+)*)"
_PAIR = re.compile(rf"({_DATE}){_YEAR}\s*,?\s*{_NUMBER}|{_NUMBER}\s+от\s+({_DATE})", re.I)
_LAW = r"федеральн\w*\s+(?:конституционн\w*\s+)?закон\w*"
_BANK = r"(?:банка россии|центрального банка российской федерации|цб рф)"
_TYPE = re.compile(
    rf"\b({_LAW}|указани\w*|положени\w*|письм\w*|приказ\w*|постановлени\w*|указ)\b"
    rf"(?:\s+({_BANK}|правительства (?:рф|российской федерации)|"
    r"президента (?:рф|российской федерации)|росфинмониторинга))?",
    re.I,
)
_ARTICLE = re.compile(r"\b(?:стать[еяию]\w*|ст\.)\s*(\d+(?:\.\d+)*)", re.I)
_POINT = re.compile(r"\b(?:пункт\w*|п\.)\s*(\d+(?:\.\d+)*)", re.I)
_EFFECT = re.compile(
    r"(?:вступ\w* в силу|введ[её]н\w* в действие|действует|применяется|начало действия(?: редакции)?)"
    r"\s*[:—-]?\s*(?:со?\s+)?",
    re.I,
)
_END = re.compile(rf"\b(до|по|окончание действия)\s*:?\s*({_DATE}){_YEAR}(\s+включительно)?", re.I)
_REPEAL = r"(?:признать утративш\w* силу|утра(?:тил|чивает|тит)\w* силу|отменить|отмен[её]н\w*)"
_ACTIONS = {
    "suspend": r"приостанов\w*",
    "extend": r"продлить|продл[её]н\w*",
    "replace": r"заменить|взамен",
    "amend": r"внести\b.{0,300}\bизменени\w*|изложить в новой редакции|изменить|дополнить",
    "repeal": _REPEAL,
    "explain": r"разъясн\w*",
    "execute": r"во исполнение|порядок исполнения",
}
_START = re.compile(rf"\bсо?\s+({_DATE})", re.I)
_DOUBT = re.compile(
    r"\b(?:глав\w*|приложени\w*|раздел\w*|параграф\w*|подраздел\w*|таблиц\w*|строк\w*|подп\.|абз\.)\b|"
    r"\b(?:не|проект\w*|может|предлага\w*|если|при условии|за исключением|част\w*|подпункт\w*|абзац\w*)\b|"
    r"\d+\s*[-,]\s*\d+|\d+\s+и\s+\d+",
    re.I,
)


def _date(value: str) -> date | None:
    """Проверяет дату по календарю, не исправляя ошибочные цифры."""
    try:
        if "-" in value:
            return date.fromisoformat(value)
        d, m, y = re.split(r"[./ ]", value.lower())
        return date(int(y), int(m) if m.isdigit() else _MONTHS.index(m) + 1, int(d))
    except ValueError:
        return None


def _next(day: date | None, days: int = 1) -> date | None:
    """Контролирует переполнение при пересчёте включительной границы."""
    if day and day.toordinal() + days <= date.max.toordinal():
        return day + timedelta(days=days)
    return None


def _key(text: str, pair: re.Match) -> Key | None:
    """Нормализует номер с суффиксом и орган только при известном виде акта."""
    before, number, reverse, after = pair.groups()
    day = _date(before or after)
    if not day:
        return None
    code = re.sub(r"\s+", "", number or reverse).upper()
    prefix = text[: pair.start()]
    types = list(_TYPE.finditer(prefix))
    if not types:
        return None
    match = types[-1]
    kind, issuer = match.groups()
    if re.fullmatch(_LAW, kind, re.I):
        name = "Федеральный конституционный закон" if "конституцион" in kind.lower() else "Федеральный закон"
        return Key("РФ", name, "Российская Федерация", code, day)
    if not issuer and re.search(_BANK, prefix, re.I):
        issuer = "банка россии"
    if not issuer:
        return None
    owner = next(
        label
        for term, label in (
            ("правительства", "Правительство РФ"),
            ("президента", "Президент РФ"),
            ("росфинмониторинга", "Росфинмониторинг"),
            ("", "Банк России"),
        )
        if issuer.lower().startswith(term)
    )
    name = next(
        label
        for label in ("Указание", "Положение", "Письмо", "Приказ", "Постановление", "Указ")
        if kind.lower().startswith(label.lower()[:-1])
    )
    return Key("РФ", name, owner, code, day)


def _provision(text: str) -> str | None:
    """Сохраняет вложенность пункта даже при обратном порядке слов."""
    article = _ARTICLE.search(text)
    point = _POINT.search(text)
    parts = []
    if article:
        parts.append("статья " + article[1])
    if point:
        parts.append("пункт " + point[1])
    return " ".join(parts) or None


def _until(text: str) -> date | None:
    """Приводит дату окончания к исключительной правой границе."""
    match = _END.search(text)
    if not match:
        return None
    day = _date(match[2])
    return _next(day) if match[1].lower() == "по" or match[3] else day


def _effective(text: str, published: date | None) -> date | None:
    """Учитывает точную дату и явную привязку к официальной публикации."""
    literal = re.match(_DATE, text, re.I)
    if literal:
        return _date(literal[0])
    if re.match(r"дня (?:его )?официального опубликования", text, re.I):
        return published
    days = re.match(
        r"(?:по истечении|через) (\d{1,4}) (?:календарных )?дн\w* (?:со дня|после дня) "
        r"(?:его )?официального опубликования",
        text,
        re.I,
    )
    if days:
        return _next(published, int(days[1]) + int(days[0].lower().startswith("по истечении")))
    return None


def _field(header: str, label: str) -> date | None:
    """Извлекает значение только рядом с названием поля."""
    value = re.search(rf"\b(?:{label})\s*[:—-]?\s*({_DATE})", header, re.I)
    return _date(value[1]) if value else None


def _header(header: str) -> Key | None:
    """Не принимает реквизиты целевого закона за реквизиты изменяющего."""
    pair = _PAIR.search(header)
    if not pair:
        return None
    prefix = header[: pair.start()]
    if re.search(r"внесении изменений|признать|приостановить|проект\b|в соответствии", prefix, re.I):
        return None
    return _key(header, pair)


def _change(block: str, text: str, key: Key | None, start: date | None, published: date | None) -> Change | None:
    """Требует единственности цели и периода перед автоматическим применением."""
    pairs = list(_PAIR.finditer(text))
    target = _key(text, pairs[0]) if pairs else None
    if target and target == key and _TYPE.search(text) and text.lower().startswith(key.kind.lower()):
        text = text[pairs[0].end() :].strip()
        pairs = list(_PAIR.finditer(text))
        target = _key(text, pairs[0]) if pairs else None
    actions = [kind for kind, pattern in _ACTIONS.items() if re.search(rf"\b(?:{pattern})\b", text, re.I)]
    effect = _EFFECT.search(text)
    provision = _provision(text)
    if actions:
        kind = actions[0]
    elif provision and (effect or _END.search(text)):
        kind = "commence"
    elif pairs:
        kind = "reference"
    else:
        return None

    demonstrative = re.search(r"\bнастоящ\w+\s+", text, re.I)
    own = False
    if demonstrative and key:
        noun = key.kind.lower().split()[-1]
        if noun == "закон":
            adjective = r"(?:конституционн\w+ )?" if "конституцион" in key.kind.lower() else ""
            pattern = rf"(?:федеральн\w+ {adjective})?закон(?:а|у|ом|е)?"
        elif noun.endswith("е"):
            pattern = noun[:-1] + r"(?:е|я|ю|ем|и)"
        elif noun == "письмо":
            pattern = r"письм(?:о|а|у|ом|е)"
        else:
            pattern = re.escape(noun) + r"(?:а|у|ом|е)?"
        own = bool(re.match(rf"(?:{pattern}|акт(?:а|у|ом|е)?)\b", text[demonstrative.end() :], re.I))
    if not pairs and not re.search(_NUMBER, text, re.I) and (own or (provision and not demonstrative)):
        target = key
    if kind == "repeal" and provision:
        kind = "partial_repeal"
    dates = _START.findall(text)
    when = _date(dates[0]) if dates else start
    end = _until(text)
    if kind == "commence" and effect:
        tail = text[effect.end() :]
        when = start if end and _END.match(tail) else _effective(tail, published)
    ambiguous = bool(
        not target
        or not when
        or len(actions) > 1
        or len(pairs) > 1
        or len(dates) > 1
        or len(_ARTICLE.findall(text)) > 1
        or len(_POINT.findall(text)) > 1
        or _DOUBT.search(_DATE_CLEAN.sub("", text))
        or (end and when and end <= when)
        or (kind == "extend" and not end)
        or (_END.search(text) and not end)
        or (
            kind in {"repeal", "partial_repeal", "suspend", "amend", "replace", "extend"}
            and re.search(r"\bс\s+\d", text, re.I)
            and not dates
        )
    )
    return Change(kind, block, text, target, provision, when, end, ambiguous)


_DATE_CLEAN = re.compile(_DATE, re.I)
_SIGNAL = re.compile(rf"{_EFFECT.pattern}|{_END.pattern}|{_NUMBER}|{'|'.join(_ACTIONS.values())}", re.I)


def _act_period(text: str, effect: re.Match | None, end: re.Match | None) -> bool:
    """Отличает срок самого акта от срока договора или другого упомянутого документа."""
    marker = effect or end
    if not marker:
        return False
    subject = text[: marker.start()].strip(" :—-")
    header = _PAIR.search(subject)
    if header:
        subject = subject[header.end() :].strip(" .:—-")
    subject = re.sub(r"^срок действия\b", "", subject, flags=re.I).strip()
    return not subject or bool(
        re.fullmatch(
            r"(?:настоящ\w* )?(?:федеральн\w* (?:конституционн\w* )?)?"
            r"(?:закон[а]?|акт[а]?|редакци[яи]|указани[ея]|положени[ея]|письм[оа]|приказ[а]?|постановлени[ея]|указ[а]?)"
            r"(?: банка россии| правительства рф| президента рф| росфинмониторинга)?",
            subject,
            re.I,
        )
    )


def extract(blocks: Iterable[tuple[str, str]]) -> Legal | None:
    """Читает весь поток, удерживая только заголовок, адреса норм и значимые фрагменты."""
    header = ""
    provisions = {}
    clauses = []
    continuation = False
    article = ""
    current = ""
    for block, raw in blocks:
        text = " ".join(raw.translate(str.maketrans("‑–−", "---")).split())
        if not text:
            continue
        if len(header) < 8192:
            header = (header + " " + text[:8192]).strip()[:8192]
        heading = _ARTICLE.match(text)
        point = re.match(r"^(?:пункт\s+)?(\d+(?:\.\d+)*)[.)]\s+", text, re.I)
        if heading:
            article = current = "статья " + heading[1]
        elif point and article:
            current = f"{article} пункт {point[1]}"
        if current:
            provisions[block] = current
        for part in re.split(r";\s*|(?<!ред)(?<!ст)(?<!г)(?<!\bп)\.\s+(?=[А-ЯЁ])", text):
            if continuation and _TYPE.match(part) and _PAIR.search(part):
                previous, prefix = clauses.pop()
                clauses.append((previous, f"{prefix} {part}"))
                continuation = False
                continue
            continuation = False
            if _SIGNAL.search(part):
                clauses.append((block, part))
                continuation = bool(
                    _provision(part)
                    and not _PAIR.search(part)
                    and not part.endswith(".")
                    and any(re.search(pattern, part, re.I) for pattern in _ACTIONS.values())
                )
    if not re.search(
        r"\b(?:федеральный (?:конституционный )?закон|указание|положение|письмо|приказ|постановление|указ)\b",
        header,
        re.I,
    ):
        return None
    key = _header(header)
    if not key and not re.search(rf"{_NUMBER}|вступает в силу", header, re.I):
        return None
    issues = []
    if not key:
        issues.append("Не определены реквизиты акта")
    adopted = _field(header, r"принят[оа]?(?: государственной думой)?|дата принятия")
    published = _field(
        header, r"(?:официально )?опубликован[оа]?|(?:дата )?официального опубликования|официальное опубликование"
    )
    own_header = _ARTICLE.split(header, maxsplit=1)[0]
    pairs = list(_PAIR.finditer(own_header))
    if len(pairs) > 1:
        own_header = own_header[: pairs[1].start()]
    edition = _field(own_header, r"ред(?:акци[яи])?\.? от|дата редакции|редакция")
    starts = set()
    ends = set()
    editorial = set()
    repeals = set()
    for _, text in clauses:
        pair = _PAIR.search(text)
        if pair and _key(text, pair) != key:
            continue
        if _provision(text) or re.search(r"приостанов|продлить", text, re.I):
            continue
        effect = _EFFECT.search(text)
        limit = _END.search(text)
        own_period = _act_period(text, effect, limit)
        if own_period and effect:
            value = _effective(text[effect.end() :], published)
            if value or "в силу" in effect[0].lower():
                (editorial if "редакци" in text.lower() else starts).add(value)
        if own_period and limit and re.search(r"действует|окончание действия|срок действия", text, re.I):
            ends.add(_until(text))
        own = (pair is not None and _key(text, pair) == key and len(_PAIR.findall(text)) == 1) or (
            not re.search(_NUMBER, text, re.I)
            and re.match(
                r"^(?:настоящ\w*\s+(?:федеральный закон|акт|указание|положение)\s+)?(?:утра\w* силу|отмен[её]н\w*)",
                text,
                re.I,
            )
        )
        if (
            own
            and re.search(_REPEAL, text, re.I)
            and not _DOUBT.search(_DATE_CLEAN.sub("", text))
            and _START.search(text)
            and len(_START.findall(text)) == 1
        ):
            repeals.add(_date(_START.search(text)[1]))

    periods = editorial or starts
    start = next(iter(periods)) if len(periods) == 1 else None
    end = next(iter(ends)) if len(ends) == 1 else None
    repealed = next(iter(repeals)) if len(repeals) == 1 else None
    if (
        len(ends) > 1
        or len(repeals) > 1
        or None in ends
        or (end and start and end <= start)
        or (edition and start and start < edition)
    ):
        start = None
    if not start:
        issues.append("Не определена однозначная дата начала действия")
    changes = []
    for block, text in clauses:
        change = _change(block, text, key, start, published)
        if change:
            changes.append(change)
            if change.ambiguous:
                issues.append("Неоднозначное изменение: " + block)
    return Legal(
        key,
        key.number if key else "",
        adopted,
        published,
        edition,
        start,
        end,
        repealed,
        bool(edition),
        provisions,
        tuple(changes),
        tuple(issues),
    )
