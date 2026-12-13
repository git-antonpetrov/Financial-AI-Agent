"""Проверяет контрольные суммы и форматные эвристики финансовых и государственных идентификаторов."""

from __future__ import annotations

import ipaddress
import re

RU_BANK_ACCOUNT_PREFIXES = frozenset(
    {
        "30101",
        "30102",
        "30232",
        "40701",
        "40702",
        "40703",
        "40704",
        "40802",
        "40807",
        "40813",
        "40817",
        "40820",
        "40911",
        "42301",
        "42302",
        "42303",
        "42304",
        "42305",
        "42306",
        "42307",
        "42601",
        "47422",
    }
)

_IBAN_COUNTRY_LENGTHS: dict[str, int] = {
    "AD": 24,
    "AE": 23,
    "AL": 28,
    "AT": 20,
    "AZ": 28,
    "BA": 20,
    "BE": 16,
    "BG": 22,
    "BH": 22,
    "BR": 29,
    "BY": 28,
    "CH": 21,
    "CR": 22,
    "CY": 28,
    "CZ": 24,
    "DE": 22,
    "DK": 18,
    "DO": 28,
    "EE": 20,
    "EG": 29,
    "ES": 24,
    "FI": 18,
    "FO": 18,
    "FR": 27,
    "GB": 22,
    "GE": 22,
    "GI": 23,
    "GL": 18,
    "GR": 27,
    "GT": 28,
    "HR": 21,
    "HU": 28,
    "IE": 22,
    "IL": 23,
    "IQ": 23,
    "IS": 26,
    "IT": 27,
    "JO": 30,
    "KW": 30,
    "KZ": 20,
    "LB": 28,
    "LC": 32,
    "LI": 21,
    "LT": 20,
    "LU": 20,
    "LV": 21,
    "MC": 27,
    "MD": 24,
    "ME": 22,
    "MK": 19,
    "MR": 27,
    "MT": 31,
    "MU": 30,
    "NL": 18,
    "NO": 15,
    "PK": 24,
    "PL": 28,
    "PS": 29,
    "PT": 25,
    "QA": 29,
    "RO": 24,
    "RS": 22,
    "RU": 33,
    "SA": 24,
    "SE": 24,
    "SI": 19,
    "SK": 24,
    "SM": 27,
    "TN": 24,
    "TR": 26,
    "UA": 29,
    "VA": 22,
    "VG": 24,
    "XK": 20,
}

_INN_WEIGHTS_10 = (2, 4, 10, 3, 5, 9, 4, 6, 8)
_INN_WEIGHTS_11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
_INN_WEIGHTS_12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
_CBR_WEIGHTS = (7, 1, 3)

_IBAN_SHAPE_RE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$")
_DATE_SPAN_RE = re.compile(
    r"^(?:\d{1,2}[./-]\d{1,2}[./-]\d{2,4}|\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?)$"
)
_TIME_SPAN_RE = re.compile(r"^\d{1,2}:\d{2}(?::\d{2})?$")
_MONEY_DECIMAL_RE = re.compile(r"^\d{1,12}(?:[ \t]\d{3})*(?:[.,]\d{1,2})?$")
_RIGHT_MONEY_RE = re.compile(
    r"^\s*(?:₽|\$|€|£|¥|%|руб(?:\.|ля|лей)?|р\.|rub|rur|usd|eur|cny|gbp|chf|jpy|kzt|byn|aed|"
    r"коп(?:\.|еек|ейки)?|тыс\.?|млн\.?|млрд\.?|процент(?:а|ов)?)(?=\b|[\s.,;:!?)]|$)",
    re.IGNORECASE,
)
_LEFT_MONEY_RE = re.compile(
    r"(?:₽|\$|€|£|¥|сумма|на\s+сумму|в\s+сумме|в\s+размере|баланс|остаток|"
    r"стоимость|цена|доход|расход|комиссия|к\s+оплате)\s*[:=]?\s*$",
    re.IGNORECASE,
)
_RIGHT_QUANTITY_RE = re.compile(
    r"^\s*(?:шт\.?|штук|ед\.?|дн\.?|день|дня|дней|мес\.?|месяц(?:а|ев)?|год(?:а|ов)?|лет|"
    r"час(?:а|ов)?|мин\.?|минут[аы]?|сек\.?|секунд[аы]?|кг|мг|км|мм|см|байт|кб|мб|гб|тб|bps|hz|"
    r"января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря|"
    r"г\.(?=\s|$))\b",
    re.IGNORECASE,
)
_LEFT_VERSION_RE = re.compile(r"(?:\b(?:ver(?:sion)?|версия|релиз|release|build|сборка)\s*[:=#]?\s*|\bv\.?\s*)$", re.I)
_RIGHT_TIMESTAMP_RE = re.compile(r"^[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?")
_LEFT_ISO_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]$")


def is_valid_luhn(digits: str) -> bool:
    """Проверяет номер банковской карты длиной от 13 до 19 цифр по алгоритму Луна.

    Аргументы:
        digits: Строка цифр без разделителей.

    Возвращает:
        ``True``, если строка состоит из 13–19 ASCII-цифр и проходит контрольную сумму Луна.
    """
    if not isinstance(digits, str) or not digits.isascii() or not digits.isdigit():
        return False
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        val = int(ch)
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def is_valid_inn(digits: str) -> bool:
    """Проверяет 10-значный и 12-значный ИНН по контрольным разрядам ФНС РФ.

    Аргументы:
        digits: Строка цифр ИНН без пробелов.

    Возвращает:
        ``True``, если контрольные цифры соответствуют алгоритму ФНС и код региона отличен от ``00``.
    """
    if not isinstance(digits, str) or not digits.isascii() or not digits.isdigit():
        return False
    if len(digits) not in (10, 12) or digits[:2] == "00":
        return False
    if len(digits) == 10:
        checksum = sum(w * int(d) for w, d in zip(_INN_WEIGHTS_10, digits[:9])) % 11 % 10
        return checksum == int(digits[9])
    c11 = sum(w * int(d) for w, d in zip(_INN_WEIGHTS_11, digits[:10])) % 11 % 10
    c12 = sum(w * int(d) for w, d in zip(_INN_WEIGHTS_12, digits[:11])) % 11 % 10
    return c11 == int(digits[10]) and c12 == int(digits[11])


def is_valid_snils(digits: str) -> bool:
    """Проверяет 11-значный СНИЛС по контрольному числу ПФР/СФР.

    Аргументы:
        digits: Строка из 11 цифр СНИЛС без дефисов и пробелов.

    Возвращает:
        ``True``, если номер больше ``001001998`` и проходит проверку контрольного числа.
    """
    if not isinstance(digits, str) or not digits.isascii() or not digits.isdigit():
        return False
    if len(digits) != 11 or int(digits[:9]) <= 1001998:
        return False
    total = sum(int(digits[idx]) * (9 - idx) for idx in range(9))
    if total < 100:
        expected = total
    elif total in (100, 101):
        expected = 0
    else:
        remainder = total % 101
        expected = 0 if remainder == 100 else remainder
    return int(digits[9:11]) == expected


def is_valid_ogrn(digits: str) -> bool:
    """Проверяет 13-значный ОГРН и 15-значный ОГРНИП по контрольной цифре.

    Аргументы:
        digits: Строка цифр ОГРН или ОГРНИП.

    Возвращает:
        ``True``, если строка имеет длину 13 или 15 цифр с корректным признаком и остатком деления.
    """
    if not isinstance(digits, str) or not digits.isascii() or not digits.isdigit():
        return False
    if len(digits) == 13 and digits[0] in ("1", "2", "5"):
        return (int(digits[:12]) % 11) % 10 == int(digits[12])
    if len(digits) == 15 and digits[0] in ("3", "4"):
        return (int(digits[:14]) % 13) % 10 == int(digits[14])
    return False


def is_valid_bik(digits: str) -> bool:
    """Проверяет 9-значный российский БИК формата ``04xxxxxxx``.

    Аргументы:
        digits: Строка цифр БИК.

    Возвращает:
        ``True``, если строка состоит из 9 ASCII-цифр и начинается с ``04``.
    """
    return isinstance(digits, str) and digits.isascii() and digits.isdigit() and len(digits) == 9 and digits.startswith(
        "04"
    )


def looks_like_ru_bank_account(digits: str) -> bool:
    """Определяет 20-значный российский банковский счёт по балансовому префиксу первого порядка.

    Аргументы:
        digits: Строка цифр счёта без разделителей.

    Возвращает:
        ``True``, если строка содержит ровно 20 цифр и начинается с характерного балансового счёта ЦБ РФ.
    """
    if not isinstance(digits, str) or not digits.isascii() or not digits.isdigit():
        return False
    return len(digits) == 20 and digits[:5] in RU_BANK_ACCOUNT_PREFIXES


def is_valid_ru_bik_and_account(bik: str | None, account: str) -> bool:
    """Проверяет пару российского БИК и 20-значного счёта по ключу ЦБ РФ с весами ``7, 1, 3``.

    Аргументы:
        bik: 9-значный БИК банка либо ``None``.
        account: 20-значный номер банковского счёта.

    Возвращает:
        ``True``, если БИК задан, корректен и контрольная сумма 23-значной последовательности кратна 10.
    """
    if bik is None or not isinstance(account, str):
        return False
    bik_clean = bik.strip()
    acc_clean = account.strip()
    if not is_valid_bik(bik_clean):
        return False
    if not acc_clean.isascii() or not acc_clean.isdigit() or len(acc_clean) != 20:
        return False

    if bik_clean[6:9] in ("000", "001", "002") or acc_clean.startswith(("30101", "30102")):
        prefix = f"0{bik_clean[4:6]}"
    else:
        prefix = bik_clean[6:9]
    sequence = f"{prefix}{acc_clean}"
    checksum = sum(int(ch) * _CBR_WEIGHTS[idx % 3] for idx, ch in enumerate(sequence))
    return checksum % 10 == 0


def is_valid_iban(value: str) -> bool:
    """Проверяет международный номер счёта IBAN по стандарту ISO 13616 (``mod 97 == 1``).

    Аргументы:
        value: Исходная строка IBAN с возможными пробелами и дефисами.

    Возвращает:
        ``True``, если длина и контрольная сумма соответствуют ISO 13616.
    """
    if not isinstance(value, str):
        return False
    cleaned = re.sub(r"[\s-]+", "", value).upper()
    if not cleaned.isascii() or _IBAN_SHAPE_RE.fullmatch(cleaned) is None:
        return False
    expected_len = _IBAN_COUNTRY_LENGTHS.get(cleaned[:2])
    if expected_len is not None and len(cleaned) != expected_len:
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric_parts = [ch if ch.isdigit() else str(ord(ch) - 55) for ch in rearranged]
    return int("".join(numeric_parts)) % 97 == 1


def is_valid_ip(value: str) -> bool:
    """Проверяет, является ли строка корректным адресом IPv4 или IPv6.

    Аргументы:
        value: Кандидат IP-адреса.

    Возвращает:
        ``True``, если строка успешно разбирается стандартным модулем ``ipaddress``.
    """
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned or ("." not in cleaned and ":" not in cleaned):
        return False
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return True


def is_likely_money_or_date_or_quantity(left_context: str, span_text: str, right_context: str) -> bool:
    """Определяет по тексту и окружению, что фрагмент является суммой, датой, временем, версией или количеством.

    Аргументы:
        left_context: Небольшой фрагмент текста слева от кандидата.
        span_text: Сам проверяемый текстовый фрагмент.
        right_context: Небольшой фрагмент текста справа от кандидата.

    Возвращает:
        ``True``, если числовой фрагмент вероятнее всего обозначает сумму, дату, версию или измерение.
    """
    stripped = span_text.strip()
    if not stripped:
        return False

    if _DATE_SPAN_RE.fullmatch(stripped) is not None or _TIME_SPAN_RE.fullmatch(stripped) is not None:
        return True
    if _RIGHT_TIMESTAMP_RE.match(right_context) is not None or _LEFT_ISO_DATE_RE.search(left_context) is not None:
        return True
    if _LEFT_VERSION_RE.search(left_context) is not None:
        return True

    digits = "".join(ch for ch in stripped if "0" <= ch <= "9")
    if 13 <= len(digits) <= 19 and "." not in stripped and "," not in stripped:
        if is_valid_luhn(digits):
            return False
        if len(digits) == 16 and not digits.endswith("0000000"):
            return False

    if _RIGHT_MONEY_RE.match(right_context) is not None:
        return True
    if _RIGHT_QUANTITY_RE.match(right_context) is not None and len(digits) <= 12:
        return True
    if _LEFT_MONEY_RE.search(left_context) is not None and _MONEY_DECIMAL_RE.fullmatch(stripped) is not None:
        return True
    return False
