"""Обнаруживает персональные данные, платёжные реквизиты и секреты в нормализованном тексте."""

from __future__ import annotations

import json
import re

from .context import DetectionContext
from .lexicons import (
    ADDRESS_TRIGGERS,
    EN_COMMON_SURNAMES,
    EN_FIRST_NAMES,
    FIO_TRIGGERS,
    NON_NAME_EN_WORDS,
    NON_NAME_RU_WORDS,
    NON_SECRET_CODE_TRIGGERS,
    RU_ADJECTIVAL_SURNAME_SUFFIXES,
    RU_FIRST_NAMES,
    RU_PATRONYMIC_SUFFIXES,
    RU_SURNAME_SUFFIXES,
    is_public_bank_name,
    is_public_ticker,
    is_synthetic_identifier,
    resolve_field_path_hint,
)
from .models import SAFE_PLACEHOLDERS, TOKEN_REGEX, DetectedSpan, EntityCategory, EntityHandling
from .normalizer import NormalizedText, canonicalize_digits, normalize_preserving_spans
from .identifiers import (
    is_likely_money_or_date_or_quantity,
    is_valid_bik,
    is_valid_iban,
    is_valid_inn,
    is_valid_ip,
    is_valid_luhn,
    is_valid_ogrn,
    is_valid_snils,
    looks_like_ru_bank_account,
)

_CARD_BIN_RE = re.compile(
    r"^(?:4\d{12,18}|5[1-5]\d{14}|220[0-4]\d{12}|222[1-9]\d{12}|22[3-9]\d{13}|"
    r"2[3-6]\d{14}|27[01]\d{13}|2720\d{12}|3[47]\d{13}|6(?:011|5\d\d)\d{12})$"
)
_DIGIT_GROUP_RE = re.compile(r"\d+")
_HEX_HASH_RE = re.compile(r"(?<![A-Za-z0-9_])[0-9a-fA-F]{32,128}(?![A-Za-z0-9_])")
_HASH_CONTEXT_RE = re.compile(
    r"(?:draft_hash|contract_hash|tx_hash|block_hash|body_sha256|sha256|digest|checksum)\s*[:=]?\s*$",
    re.IGNORECASE,
)

_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,512}\.[A-Za-z0-9_-]{6,4096}\.[A-Za-z0-9_-]{8,1024}(?![A-Za-z0-9_-])"
)
_API_KEY_PREFIXES_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"AIza[0-9A-Za-z_-]{20,64}|"
    r"sk-(?:proj-|ant-|live_|test_|svcacct-)?[A-Za-z0-9_-]{16,128}|"
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,100}|"
    r"github_pat_[A-Za-z0-9_]{22,128}|"
    r"(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,100}|"
    r"glpat-[A-Za-z0-9_-]{16,64}|"
    r"hf_[A-Za-z0-9]{20,64}|"
    r"pypi-[A-Za-z0-9_-]{20,128}|"
    r"rk_(?:live|test)_[A-Za-z0-9]{16,64}|"
    r"\d{8,12}:AA[A-Za-z0-9_-]{25,50}"
    r")(?![A-Za-z0-9_-])"
)
_URI_CREDS_RE = re.compile(
    r"\b(?:https?|ftp|ftps|postgres(?:ql)?|redis|rediss|amqp|amqps|mongodb|mysql|mssql)://"
    r"([^\s/@:]{1,64}:[^\s/@]{1,128})@[^\s/]{1,128}",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(?<![A-Za-z0-9_])Bearer[ \t]+([A-Za-z0-9._~+/=-]{8,2048})", re.IGNORECASE)
_BASIC_AUTH_RE = re.compile(r"(?<![A-Za-z0-9_])Basic[ \t]+([A-Za-z0-9+/]{8,512}={0,2})", re.IGNORECASE)
_AUTH_HEADER_RE = re.compile(
    r"\b(?:X-Proxy-Secret|X-Api-Key|Api-Key|Authorization)\b[ \t]*[:=][ \t]*([^\s,;\"'\r\n]{6,512})",
    re.IGNORECASE,
)
_COOKIE_PAIR_RE = re.compile(
    r"\b(?:sessionid|session_id|jsessionid|phpsessid|csrftoken|auth_session|refresh_token|"
    r"access_token|__Secure-[A-Za-z0-9_-]{1,32}|sid)\b[ \t]*[=:][ \t]*[\"']?([^\s;,\"'\r\n]{6,512})",
    re.IGNORECASE,
)
_COOKIE_HEADER_RE = re.compile(r"\b(?:Set-Cookie|Cookie)\b[ \t]*:[ \t]*([^\r\n;]{6,512})", re.IGNORECASE)

_SECRET_BRIDGE = (
    r"(?:[ \t]+(?:от|для|к|из|по|при|на|у|from|for|of|to))?"
    r"(?:[ \t]+(?:моей|моего|мое|моё|твоей|твоего|нашей|нашего|вашей|вашего|"
    r"этой|этого|данной|данного|личного|личной|my|your|our|the|this))?"
    r"(?:[ \t]+(?:карты|карт|карта|карточки|карточке|счета|счёта|кошелька|аккаунта|"
    r"учетки|учётки|кабинета|профиля|приложения|сервиса|сайта|банка|входа|"
    r"авторизации|подтверждения|доступа|пользователя|клиента|"
    r"card|account|wallet|login|entry|access|app|bank|profile|user|session|sms))?"
    r"(?:[ \t]+(?:\*{1,8}\d{4}|\d{4}\*{4,11}\d{4}))?"
)

_CVV_LAT_RE = re.compile(
    rf"(?<![A-Za-zА-ЯЁа-яё0-9_])(?:cvv2?|cvc2?|csc)(?:[ \t-]*(?:code|код(?:а|у|ом|е)?))?"
    rf"{_SECRET_BRIDGE}[ \t]*[:=—\-]?[ \t]*(\d{{3,4}})(?!\d)",
    re.IGNORECASE,
)
_CVV_HOMOGLYPH_RE = re.compile(
    rf"(?<![A-Za-zА-ЯЁа-яё0-9_])([CС][BВV][VВ]|[CС][VВ][CС])(?:[ \t-]*(?:code|код(?:а|у|ом|е)?))?"
    rf"{_SECRET_BRIDGE}[ \t]*[:=—\-]?[ \t]*(\d{{3,4}})(?!\d)",
    re.IGNORECASE,
)
_PIN_RE = re.compile(
    rf"(?<![A-Za-zА-ЯЁа-яё0-9_])(?:pin(?:\s*[-_]?\s*code)?|пин(?:\s*[-_]?\s*код(?:а|у|ом|е)?)?)"
    rf"{_SECRET_BRIDGE}[ \t]*[:=—\-]?[ \t]*(\d{{4,8}})(?!\d)",
    re.IGNORECASE,
)
_OTP_RE = re.compile(
    rf"(?<![A-Za-zА-ЯЁа-яё0-9_])("
    r"otp|totp|2fa|mfa|sms[ \t_-]?code|verification[ \t_-]?code|backup[ \t_-]?codes?|recovery[ \t_-]?codes?|"
    r"одноразов(?:ый|ого)[ \t]+код|код[ \t]+(?:подтверждения|"
    r"(?:(?:из|от)[ \t]+)?(?:смс|sms|банка|сообщения|письма)|доступа|2fa|безопасности)|"
    r"(?:смс|sms)(?:[- _]?код)?|резервн(?:ый|ые)[ \t]+код(?:ы|ов)?"
    rf"){_SECRET_BRIDGE}[ \t]*[:=—\-]?[ \t]*(\d{{4,8}}|[A-Za-z0-9]{{4,8}}-[A-Za-z0-9]{{4,8}})(?![A-Za-z0-9-])",
    re.IGNORECASE,
)
_BACKUP_LIST_PREFIX_RE = re.compile(
    r"(?<![A-Za-zА-ЯЁа-яё0-9_])(?:backup[ \t_-]?codes?|recovery[ \t_-]?codes?|"
    r"резервн(?:ый|ые)[ \t]+код(?:ы|ов)?)[ \t]*[:=—-][ \t]*([^\r\n]{4,240})",
    re.IGNORECASE,
)
_BACKUP_ITEM_RE = re.compile(r"[A-Za-z0-9]{3,10}(?:-[A-Za-z0-9]{3,10})?")
_JSON_FIELD_RE = re.compile(r'"([\w.-]{1,64})"\s*:\s*')
_SECRET_ASSIGN_RE = re.compile(
    r"(?<![A-Za-zА-ЯЁа-яё0-9_])("
    r"passw[o0]rd|passwd|pwd|passphrase|passcode|client_secret|secret_key|api_key|apikey|"
    r"access_token|refresh_token|id_token|auth_token|private_key|seed_phrase|mnemonic|"
    r"кодовое[ \t]+слово|секретное[ \t]+слово|секретный[ \t]+ключ|секретный[ \t]+код|"
    r"токен[ \t]+доступа|приватный[ \t]+ключ|закрытый[ \t]+ключ|парол(?:ь|я|ю|ем)|secret|token"
    rf"){_SECRET_BRIDGE}[ \t]*(?:[:=—-]+|[ \t]+(?:is|это)[ \t]+)[ \t]*"
    r"(?:\"([^\"\r\n]{2,128})\"|'([^'\r\n]{2,128})'|([^\s,;\"'\r\n]{2,128}))",
    re.IGNORECASE,
)
_SECRET_SPACE_RE = re.compile(
    r"(?<![A-Za-zА-ЯЁа-яё0-9_])("
    r"passw[o0]rd|passwd|passphrase|client_secret|secret_key|api_key|apikey|"
    r"кодовое[ \t]+слово|секретное[ \t]+слово|секретный[ \t]+ключ|парол(?:ь|я|ю|ем)|"
    r"токен[ \t]+доступа|access[ \t_]+token|refresh[ \t_]+token"
    rf"){_SECRET_BRIDGE}[ \t]+"
    r"(?:\"([^\"\r\n]{3,128})\"|'([^'\r\n]{3,128})'|([^\s,;\"'\r\n]{4,128}))",
    re.IGNORECASE,
)

_PARTIAL_BIN_LAST4_RE = re.compile(
    r"(?<!\d)(?:\d{4}[ \t-]{0,2}(?:[*•xXхХ]{4}[ \t-]{0,2}){1,3}\d{4}|\d{4,6}[*•xXхХ]{4,11}\d{4})(?!\d)"
)
_PARTIAL_STARS_4PLUS_RE = re.compile(r"(?<![\d*•])[*•]{4,16}[ \t]?\d{4}(?![\d*•])")
_PARTIAL_STARS_SHORT_RE = re.compile(r"(?<![\d*•])[*•]{1,3}\d{4}(?![\d*•])")

_EMAIL_RE = re.compile(
    r"(?<![\w.%+-])[\w.%+-]{1,64}@"
    r"(?:[\w-]{1,63}\.){1,8}(?:[^\W\d_]{2,63}|xn--[\w-]{1,59})(?![\w%+-]|\.\w)",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?!(?:\d|\.\d))"
)
_IPV6_RE = re.compile(r"(?<![A-Fa-f0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Fa-f0-9:])")
_IBAN_COMPACT_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}[A-Z0-9]{11,30}(?![A-Z0-9])")
_IBAN_SPACED_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}(?:[ -][A-Z0-9]{2,4}){3,9}(?![A-Z0-9])")
_IBAN_LOWER_RE = re.compile(r"(?<![A-Za-z0-9])[a-z]{2}\d{2}(?:[ -][a-z0-9]{2,4}){3,9}(?![A-Za-z0-9])")

_PHONE_FORMATTED_RE = re.compile(
    r"(?<![\dA-Za-zА-ЯЁа-яё])(?:\+\d{1,3}[ \t.-]?|8[ \t.-]+)(?:\(\d{2,5}\)|\d{2,5})"
    r"[ \t.-]?\d{2,4}[ \t.-]?\d{2,4}(?:[ \t.-]?\d{2,4})?(?![\dA-Za-zА-ЯЁа-яё])"
)
_PHONE_COMPACT_RE = re.compile(r"(?<![\dA-Za-zА-ЯЁа-яё])(?:\+\d{10,15}|89\d{9}|79\d{9})(?![\dA-Za-zА-ЯЁа-яё])")
_PHONE_LOCAL_MOBILE_RE = re.compile(
    r"(?<![\dA-Za-zА-ЯЁа-яё])(?:\(9\d{2}\)[ \t.-]?\d{3}[ \t.-]?\d{2}[ \t.-]?\d{2}|9\d{9})(?![\dA-Za-zА-ЯЁа-яё])"
)

_SNILS_DASHED_RE = re.compile(r"(?<![\d.])\d{3}-\d{3}-\d{3}[ \t-]\d{2}(?!(?:\d|\.\d))")
_DIGITS_11_RE = re.compile(r"(?<![\d.])\d{11}(?!(?:\d|\.\d))")
_DIGITS_10_12_RE = re.compile(r"(?<![\d.])(?:\d{10}|\d{12})(?!(?:\d|\.\d))")
_DIGITS_13_15_RE = re.compile(r"(?<![\d.])(?:\d{13}|\d{15})(?!(?:\d|\.\d))")
_BIK_RU_RE = re.compile(r"(?<!\d)04\d{7}(?!\d)")
_SWIFT_RU_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{4}RU[A-Z0-9]{2}(?:[A-Z0-9]{3})?(?![A-Z0-9])")

_PASSPORT_CONTEXT_RE = re.compile(
    r"(?<!\d)(?:\d{2}[ \t-]?\d{2}(?:[ \t№#-]{1,3}|[ \t]+номер[ \t]+)\d{6}|"
    r"\d{4}[ \t-]?\d{6}|\d{2}[ \t№#-]{1,3}\d{7})(?!\d)",
    re.IGNORECASE,
)
_PASSPORT_STRICT_RE = re.compile(r"(?<!\d)\d{2}[ \t]\d{2}[ \t№#-]{1,3}\d{6}(?!\d)")
_GOV_ID_NUMBER_RE = re.compile(
    r"(?<![A-Za-zА-ЯЁа-яё0-9])(?:\d{2}[ \t]?[А-ЯЁA-Z0-9]{2}[ \t]?\d{6}|"
    r"[IVXLC]{1,5}-[А-ЯЁ]{2}[ \t№]*\d{6}|\d{16})(?![A-Za-zА-ЯЁа-яё0-9])"
)

_ADDR_POSTAL_RE = re.compile(r"(?<!\d)\d{6}(?!\d)")
_ADDR_LOCALITY_RE = re.compile(
    r"(?<![А-ЯЁа-яё0-9])(?:г\.?|город|пос\.?|пгт|с\.?|дер\.?|деревня|станица|хутор|"
    r"обл\.?|область|край|респ\.?|республика|р-н|район)[ \t]+"
    r"([А-ЯЁ][А-ЯЁа-яё0-9-]{1,35}(?:[ \t]+[А-ЯЁ][А-ЯЁа-яё0-9-]{1,25})?)"
)
_ADDR_STREET_RE = re.compile(
    r"(?<![А-ЯЁа-яё0-9])(?:ул\.?|улица|пр-т|просп\.?|проспект|пер\.?|переулок|б-р|бульвар|"
    r"ш\.?|шоссе|наб\.?|набережная|пл\.?|площадь|аллея|проезд|тупик|мкр\.?|микрорайон)"
    r"[ \t]+(?:[А-ЯЁа-яё0-9«»\"-]{1,35}(?:[ \t]+[А-ЯЁа-яё0-9«»\"-]{1,25}){0,2})"
)
_ADDR_BUILDING_RE = re.compile(
    r"(?<![А-ЯЁа-яё0-9])(?:д\.?|дом|корп\.?|корпус|к\.|стр\.?|строение|лит\.?|литера)"
    r"[ \t]*№?[ \t]*\d{1,5}(?:[ \t/-]?[А-ЯЁа-яёA-Za-z0-9]{1,5})?(?![А-ЯЁа-яё0-9])",
    re.IGNORECASE,
)
_ADDR_APT_RE = re.compile(
    r"(?<![А-ЯЁа-яё0-9])(?:кв\.?|квартира|оф\.?|офис|пом\.?|помещение|подъезд|эт\.?|этаж)"
    r"[ \t]*№?[ \t]*\d{1,5}[А-ЯЁа-яёA-Za-z0-9/-]{0,4}(?![А-ЯЁа-яё0-9])",
    re.IGNORECASE,
)
_ADDR_EN_RE = re.compile(
    r"\b\d{1,6}[ \t]+[A-Z][a-z]{1,25}(?:[ \t]+[A-Z][a-z]{1,25}){0,2}[ \t]+"
    r"(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Lane|Ln\.?|Drive|Dr\.?)"
    r"(?:,[ \t]*(?:Apt\.?|Suite|Ste\.?|Unit)[ \t]*[A-Za-z0-9-]{1,10})?\b"
)

_ORG_QUOTED_RE = re.compile(
    r"(?<![А-ЯЁа-яёA-Za-z0-9_])(?:ООО|ЗАО|ОАО|ПАО|АО|НКО|ФГУП|МУП|АНО|ТСЖ|ГСК|СНТ)"
    r"[ \t]+(?:«[^»\r\n]{2,80}»|\"[^\"\r\n]{2,80}\")"
)
_ORG_UNQUOTED_RE = re.compile(
    r"(?<![А-ЯЁа-яёA-Za-z0-9_])(?:ООО|ЗАО|ОАО|ПАО|АО|НКО|ФГУП|МУП|АНО)"
    r"[ \t]+([А-ЯЁA-Z][А-ЯЁа-яёA-Za-z0-9-]{1,35}(?:[ \t]+[А-ЯЁA-Z][А-ЯЁа-яёA-Za-z0-9-]{1,35}){0,2})"
)
_ORG_IP_RE = re.compile(
    r"(?<![А-ЯЁа-яёA-Za-z0-9_])ИП[ \t]+(?:[А-ЯЁ][а-яё-]{1,30}[ \t]+(?:[А-ЯЁ]\.[ \t]?[А-ЯЁ]\.|"
    r"[А-ЯЁ][а-яё-]{1,30}(?:[ \t]+[А-ЯЁ][а-яё-]{1,30})?))"
)
_ORG_EN_RE = re.compile(
    r"\b[A-Z][A-Za-z0-9&-]{1,35}(?:[ \t]+[A-Z][A-Za-z0-9&-]{1,35}){0,2}[ \t]+(?:LLC|Ltd\.?|Inc\.?|Corp\.?|GmbH)\b"
)

_RU_CAP_WORD_RE = re.compile(
    r"(?<![А-ЯЁа-яёA-Za-z0-9_-])[А-ЯЁ][а-яё]{1,35}(?:-[А-ЯЁ][а-яё]{1,35})?(?![А-ЯЁа-яёA-Za-z0-9_])"
)
_RU_NAME_PAIR_RE = re.compile(_RU_CAP_WORD_RE.pattern, re.IGNORECASE)
_RU_SURNAME_INIT_RE = re.compile(
    r"(?<![А-ЯЁа-яёA-Za-z0-9_])([А-ЯЁ][а-яё-]{1,35})[ \t]+([А-ЯЁ]\.[ \t]?[А-ЯЁ]\.)(?![А-ЯЁа-яё0-9])"
)
_RU_INIT_SURNAME_RE = re.compile(
    r"(?<![А-ЯЁа-яёA-Za-z0-9_])([А-ЯЁ]\.[ \t]?[А-ЯЁ]\.)[ \t]+([А-ЯЁ][а-яё-]{1,35})(?![А-ЯЁа-яёA-Za-z0-9_])"
)
_EN_WORD_RE = re.compile(r"(?<![A-Za-z0-9_-])[A-Z][a-z]{1,30}(?![A-Za-z0-9_])")

_NON_SECRET_STOPWORDS = frozenset(
    {
        "none",
        "null",
        "true",
        "false",
        "ok",
        "invalid",
        "missing",
        "required",
        "expired",
        "unknown",
        "placeholder",
        "example",
        "reset",
        "не",
        "нет",
        "от",
        "для",
        "на",
        "в",
        "из",
        "по",
        "подходит",
        "забыл",
        "забыла",
        "нужен",
        "новый",
        "сброшен",
        "отсутствует",
        "удален",
        "удалён",
        "is",
        "was",
        "the",
        "for",
        "not",
        "token",
        "secret",
        "password",
    }
)

_WALLET_CONTEXT_WORDS = (
    "кошелек",
    "кошелёк",
    "кошелька",
    "кошельку",
    "кошельке",
    "wallet",
    "цифровой руб",
    "ruble",
    "cbdc",
)
_CARD_CONTEXT_WORDS = ("карта", "карту", "карты", "карте", "картой", "card", "pan", "visa", "mastercard", "мир", "mir")
_ACCOUNT_CONTEXT_WORDS = ("счет", "счёт", "счета", "счёта", "счету", "счёту", "р/с", "к/с", "корр", "account", "iban")
_TRANSFER_CONTEXT_WORDS = ("переведи", "перевод", "пополни", "destination", "отправь", "списан", "зачисл")
_PHONE_CONTEXT_WORDS = ("тел", "телефон", "номер", "сбп", "phone", "sbp", "mobile", "мобильн")
_PASSPORT_CONTEXT_WORDS = ("паспорт", "паспортн", "серия", "выдан", "удостоверен", "загранпаспорт", "passport")
_SNILS_CONTEXT_WORDS = ("снилс", "snils", "пфр", "сфр", "страховое свидетельство")
_INN_CONTEXT_WORDS = ("инн", "inn", "налогоплательщик")
_OGRN_CONTEXT_WORDS = ("огрн", "огрнип", "ogrn", "ogrnip", "егрюл", "егрип")
_BIK_CONTEXT_WORDS = ("бик", "bik", "bic", "swift", "корр", "к/с", "р/с", "банк получателя")
_GOV_ID_CONTEXT_WORDS = ("водительское", "права", "полис омс", "омс", "стс", "птс", "военный билет", "свидетельство")
_CR_WORD_RE = re.compile(r"(?<![а-яёa-z])цр(?![а-яёa-z])")


def _has_any_keyword(window_lower: str, keywords: tuple[str, ...] | frozenset[str]) -> bool:
    """Проверяет наличие хотя бы одного ключевого маркера в нормализованном окне текста."""
    folded = window_lower.replace("ё", "е")
    return any(kw.replace("ё", "е") in folded for kw in keywords)


def _closest_keyword_category(
    lower_norm: str,
    match_start: int,
    match_end: int,
    category_keywords: dict[EntityCategory, tuple[str, ...]],
    *,
    left_lookback: int = 56,
    right_lookahead: int = 24,
) -> EntityCategory | None:
    """Определяет ближайшую по позиции категорию из словарей слева, а при отсутствии — справа."""
    left_slice = lower_norm[max(0, match_start - left_lookback) : match_start].replace("ё", "е")
    best_pos = -1
    best_cat: EntityCategory | None = None
    for cat, keywords in category_keywords.items():
        for kw in keywords:
            pos = left_slice.rfind(kw.replace("ё", "е"))
            if pos != -1:
                end_pos = pos + len(kw)
                if end_pos > best_pos:
                    best_pos = end_pos
                    best_cat = cat
    if best_cat is not None:
        return best_cat

    right_slice = lower_norm[match_end : min(len(lower_norm), match_end + right_lookahead)].replace("ё", "е")
    best_right_pos = len(right_slice) + 1
    for cat, keywords in category_keywords.items():
        for kw in keywords:
            pos = right_slice.find(kw.replace("ё", "е"))
            if pos != -1 and pos < best_right_pos:
                best_right_pos = pos
                best_cat = cat
    return best_cat


_DOC_CATEGORY_KEYWORDS: dict[EntityCategory, tuple[str, ...]] = {
    EntityCategory.PASSPORT: _PASSPORT_CONTEXT_WORDS,
    EntityCategory.SNILS: _SNILS_CONTEXT_WORDS,
    EntityCategory.INN: _INN_CONTEXT_WORDS,
    EntityCategory.OGRN: _OGRN_CONTEXT_WORDS,
    EntityCategory.BIC: _BIK_CONTEXT_WORDS,
    EntityCategory.GOV_ID: _GOV_ID_CONTEXT_WORDS,
    EntityCategory.PHONE: _PHONE_CONTEXT_WORDS,
}

_FIN_CATEGORY_KEYWORDS: dict[EntityCategory, tuple[str, ...]] = {
    EntityCategory.WALLET: _WALLET_CONTEXT_WORDS,
    EntityCategory.CARD: _CARD_CONTEXT_WORDS,
    EntityCategory.ACCOUNT: _ACCOUNT_CONTEXT_WORDS,
}


def _is_ru_patronymic(word: str) -> bool:
    """Проверяет, является ли русское слово отчеством в одном из падежей."""
    lower = word.casefold().replace("ё", "е")
    if lower in NON_NAME_RU_WORDS or len(lower) < 5:
        return False
    return lower.endswith(RU_PATRONYMIC_SUFFIXES)


def _is_ru_surname(word: str) -> bool:
    """Проверяет, похоже ли слово с заглавной буквы на русскую фамилию по суффиксу."""
    lower = word.casefold().replace("ё", "е")
    if lower in NON_NAME_RU_WORDS or len(lower) < 4:
        return False
    return lower.endswith(RU_SURNAME_SUFFIXES)


def _is_ru_adjectival_surname(word: str) -> bool:
    """Проверяет, оканчивается ли слово на суффикс фамилии вроде ``-ский``."""
    lower = word.casefold().replace("ё", "е")
    if lower in NON_NAME_RU_WORDS or len(lower) < 5:
        return False
    return lower.endswith(RU_ADJECTIVAL_SURNAME_SUFFIXES)


def _is_ru_first_name(word: str) -> bool:
    """Проверяет наличие русского имени в словаре падежных форм."""
    lower = word.casefold().replace("ё", "е")
    if lower in NON_NAME_RU_WORDS:
        return False
    return lower in RU_FIRST_NAMES


def _looks_like_card_bin(digits: str) -> bool:
    """Проверяет соответствие цифровой последовательности известным префиксам платёжных карт."""
    return _CARD_BIN_RE.fullmatch(digits) is not None or (digits.startswith("4276") and 13 <= len(digits) <= 19)


def _overlaps_any(start: int, end: int, ranges: list[tuple[int, int]]) -> bool:
    """Проверяет пересечение отрезка ``[start, end)`` хотя бы с одним интервалом из списка."""
    return any(start < r_end and end > r_start for r_start, r_end in ranges)


def _contains_span(ranges: list[tuple[int, int]], start: int, end: int) -> bool:
    """Проверяет, покрывается ли отрезок ``[start, end)`` целиком одним из интервалов."""
    return any(r_start <= start and end <= r_end for r_start, r_end in ranges)


class PrivacyDetector:
    """Обнаруживает кандидаты персональных данных, финансовых реквизитов и секретов в тексте."""

    def detect(self, text: str, *, context: DetectionContext | None = None) -> list[DetectedSpan]:
        """Ищет защищаемые сущности в тексте и возвращает список кандидатов с исходными координатами.

        Аргументы:
            text: Исходный текст запроса, ответа инструмента, документа или ошибки.
            context: Необязательный контекст с зоной доверия, путём поля и известными атрибутами.

        Возвращает:
            Список обнаруженных фрагментов ``DetectedSpan`` с индексами в исходной строке ``text``.
        """
        if not isinstance(text, str) or not text or not text.strip():
            return []

        ctx = context if context is not None else DetectionContext()
        norm = normalize_preserving_spans(text)
        if not norm.normalized.strip():
            return []

        protected_ranges = self._collect_protected_token_ranges(norm.normalized)
        hex_hash_ranges = self._collect_hex_hash_ranges(norm.normalized, norm.fold_latin)
        field_hint = resolve_field_path_hint(ctx.field_path)

        spans: list[DetectedSpan] = []
        secret_ranges: list[tuple[int, int]] = []

        def emit(
            norm_start: int,
            norm_end: int,
            category: EntityCategory,
            confidence: float,
            rule_id: str,
            *,
            handling: EntityHandling = EntityHandling.PSEUDONYMIZE,
            canonical_key: str | None = None,
            is_partial_mask: bool = False,
        ) -> None:
            """Преобразует координаты в исходную строку и регистрирует найденный фрагмент."""
            if norm_start >= norm_end:
                return
            if _overlaps_any(norm_start, norm_end, protected_ranges):
                return
            raw_start, raw_end = norm.to_raw_span(norm_start, norm_end)
            if raw_start >= raw_end:
                return
            spans.append(
                DetectedSpan(
                    start=raw_start,
                    end=raw_end,
                    raw_text=text[raw_start:raw_end],
                    normalized_text=norm.normalized[norm_start:norm_end],
                    category=category,
                    confidence=confidence,
                    rule_id=rule_id,
                    field_path=ctx.field_path,
                    handling=handling,
                    canonical_key=canonical_key,
                    is_partial_mask=is_partial_mask,
                )
            )
            if category == EntityCategory.AUTH_SECRET:
                secret_ranges.append((norm_start, norm_end))

        self._detect_auth_secrets(norm, hex_hash_ranges, field_hint, emit)
        self._detect_partial_masks(norm, ctx, field_hint, secret_ranges, emit)
        iban_ranges = self._detect_email_ip_iban(norm, ctx, secret_ranges, emit)
        structured_ranges = iban_ranges + self._detect_structured_numbers(
            norm, ctx, field_hint, secret_ranges, hex_hash_ranges, emit
        )
        self._detect_digit_runs(norm, ctx, field_hint, secret_ranges, hex_hash_ranges, structured_ranges, emit)
        addr_ranges = self._detect_addresses(norm, secret_ranges, emit)
        org_ranges = self._detect_orgs(norm, secret_ranges, emit)
        self._detect_persons(norm, ctx, field_hint, secret_ranges, addr_ranges, org_ranges, emit)
        self._detect_known_attributes(norm, ctx, secret_ranges, emit)
        self._detect_field_hint_fallback(norm, ctx, field_hint, spans, emit)

        return spans

    def detect_auth_secrets(self, text: str, *, context: DetectionContext | None = None) -> list[DetectedSpan]:
        """Обнаруживает только секреты аутентификации и токены для защищённого быстрого пути."""
        if not isinstance(text, str) or not text or not text.strip():
            return []
        ctx = context if context is not None else DetectionContext()
        norm = normalize_preserving_spans(text)
        if not norm.normalized.strip():
            return []
        protected_ranges = self._collect_protected_token_ranges(norm.normalized)
        hex_hash_ranges = self._collect_hex_hash_ranges(norm.normalized, norm.fold_latin)
        field_hint = resolve_field_path_hint(ctx.field_path)
        spans: list[DetectedSpan] = []

        def emit_secret(
            norm_start: int,
            norm_end: int,
            category: EntityCategory,
            confidence: float,
            rule_id: str,
            *,
            handling: EntityHandling = EntityHandling.PSEUDONYMIZE,
            canonical_key: str | None = None,
            is_partial_mask: bool = False,
        ) -> None:
            """Регистрирует секрет в координатах исходного текста."""
            if norm_start >= norm_end or _overlaps_any(norm_start, norm_end, protected_ranges):
                return
            raw_start, raw_end = norm.to_raw_span(norm_start, norm_end)
            if raw_start >= raw_end:
                return
            spans.append(
                DetectedSpan(
                    start=raw_start,
                    end=raw_end,
                    raw_text=text[raw_start:raw_end],
                    normalized_text=norm.normalized[norm_start:norm_end],
                    category=category,
                    confidence=confidence,
                    rule_id=rule_id,
                    field_path=ctx.field_path,
                    handling=handling,
                    canonical_key=canonical_key,
                    is_partial_mask=is_partial_mask,
                )
            )

        self._detect_auth_secrets(norm, hex_hash_ranges, field_hint, emit_secret)
        return spans

    def _collect_protected_token_ranges(self, normalized: str) -> list[tuple[int, int]]:
        """Находит диапазоны безопасных плейсхолдеров и уже выпущенных токенов."""
        ranges: list[tuple[int, int]] = []
        for match in TOKEN_REGEX.finditer(normalized):
            ranges.append((match.start(), match.end()))
        for placeholder in SAFE_PLACEHOLDERS:
            pos = normalized.find(placeholder)
            while pos != -1:
                ranges.append((pos, pos + len(placeholder)))
                pos = normalized.find(placeholder, pos + len(placeholder))
        return ranges

    def _collect_hex_hash_ranges(self, normalized: str, fold_latin: str) -> list[tuple[int, int]]:
        """Находит длинные шестнадцатеричные хеши, чтобы не принимать их за секреты или счета."""
        ranges: list[tuple[int, int]] = []
        for source in (normalized, fold_latin):
            for match in _HEX_HASH_RE.finditer(source):
                left_ctx = source[max(0, match.start() - 32) : match.start()]
                if _HASH_CONTEXT_RE.search(left_ctx) is not None or len(match.group(0)) in (32, 40, 64, 96, 128):
                    ranges.append((match.start(), match.end()))
        return ranges

    def _detect_auth_secrets(
        self,
        norm: NormalizedText,
        hex_hash_ranges: list[tuple[int, int]],
        field_hint: EntityCategory | None,
        emit: object,
    ) -> None:
        """Обнаруживает секреты аутентификации, ключи API, токены, пароли и приватные ключи."""
        text_norm = norm.normalized
        text_lat = norm.fold_latin
        text_cyr = norm.fold_cyrillic

        self._detect_pem_private_keys(text_norm, emit)

        # При явном ключе JSON не отбрасывает короткие секреты и значения, похожие на тикеры.
        for field in _JSON_FIELD_RE.finditer(text_norm):
            if resolve_field_path_hint(field.group(1)) != EntityCategory.AUTH_SECRET:
                continue
            start = field.end()
            try:
                value, end = json.JSONDecoder().raw_decode(text_norm, start)
            except (ValueError, RecursionError):
                end = len(text_norm)
            else:
                if value is None or (isinstance(value, str) and (not value or value in SAFE_PLACEHOLDERS)):
                    continue
            if end > start:
                emit(start, end, EntityCategory.AUTH_SECRET, 0.99, "auth_secret.json")

        for source in (text_norm, text_lat):
            for match in _JWT_RE.finditer(source):
                emit(match.start(), match.end(), EntityCategory.AUTH_SECRET, 0.99, "auth_secret.jwt")
            for match in _API_KEY_PREFIXES_RE.finditer(source):
                emit(match.start(), match.end(), EntityCategory.AUTH_SECRET, 0.99, "auth_secret.api_key_prefix")
            for match in _URI_CREDS_RE.finditer(source):
                emit(match.start(1), match.end(1), EntityCategory.AUTH_SECRET, 0.99, "auth_secret.uri_credentials")
            for match in _BEARER_RE.finditer(source):
                val = match.group(1)
                if not self._is_ignored_secret_value(val, allow_synthetic=False):
                    emit(match.start(1), match.end(1), EntityCategory.AUTH_SECRET, 0.97, "auth_secret.bearer")
            for match in _BASIC_AUTH_RE.finditer(source):
                val = match.group(1)
                if not self._is_ignored_secret_value(val, allow_synthetic=False):
                    emit(match.start(1), match.end(1), EntityCategory.AUTH_SECRET, 0.95, "auth_secret.basic_auth")
            for match in _AUTH_HEADER_RE.finditer(source):
                val = match.group(1)
                if val.casefold() in ("bearer", "basic"):
                    continue
                if not self._is_ignored_secret_value(val, allow_synthetic=False):
                    emit(match.start(1), match.end(1), EntityCategory.AUTH_SECRET, 0.96, "auth_secret.header")
            for match in _COOKIE_PAIR_RE.finditer(source):
                val = match.group(1)
                if not self._is_ignored_secret_value(val, allow_synthetic=False):
                    emit(match.start(1), match.end(1), EntityCategory.AUTH_SECRET, 0.95, "auth_secret.session_cookie")
            for match in _COOKIE_HEADER_RE.finditer(source):
                raw_cookie = match.group(1)
                if "=" in raw_cookie:
                    eq_idx = raw_cookie.find("=")
                    val = raw_cookie[eq_idx + 1 :].strip().strip("\"'")
                    if len(val) >= 6 and not self._is_ignored_secret_value(val, allow_synthetic=False):
                        val_start = match.start(1) + eq_idx + 1
                        while val_start < match.end(1) and source[val_start] in " \t\"'":
                            val_start += 1
                        val_end = match.end(1)
                        while val_end > val_start and source[val_end - 1] in " \t\"'":
                            val_end -= 1
                        if val_end > val_start:
                            emit(val_start, val_end, EntityCategory.AUTH_SECRET, 0.93, "auth_secret.cookie_header")

        for match in _CVV_HOMOGLYPH_RE.finditer(text_norm):
            label = match.group(1)
            if any(ch in label for ch in "ВвСс") and (
                any(ch in label for ch in "CVcv") or label.casefold() in ("свв", "свс")
            ):
                val = match.group(2)
                if not self._is_money_or_date_secret_false_positive(text_norm, match.start(2), match.end(2), val):
                    emit(match.start(2), match.end(2), EntityCategory.AUTH_SECRET, 0.97, "auth_secret.cvv_homoglyph")

        for source in (text_norm, text_lat, text_cyr):
            for match in _CVV_LAT_RE.finditer(source):
                val = match.group(1)
                if not self._is_money_or_date_secret_false_positive(source, match.start(1), match.end(1), val):
                    emit(match.start(1), match.end(1), EntityCategory.AUTH_SECRET, 0.97, "auth_secret.cvv")
            for match in _PIN_RE.finditer(source):
                val = match.group(1)
                if not self._preceded_by_non_secret_code(
                    source, match.start()
                ) and not self._is_money_or_date_secret_false_positive(source, match.start(1), match.end(1), val):
                    emit(match.start(1), match.end(1), EntityCategory.AUTH_SECRET, 0.96, "auth_secret.pin")
            for match in _OTP_RE.finditer(source):
                code_val = match.group(2)
                if self._preceded_by_non_secret_code(source, match.start()):
                    continue
                if (
                    any(ch.isdigit() for ch in code_val)
                    and not is_synthetic_identifier(code_val)
                    and not self._is_money_or_date_secret_false_positive(
                        source, match.start(2), match.end(2), code_val
                    )
                ):
                    emit(match.start(2), match.end(2), EntityCategory.AUTH_SECRET, 0.96, "auth_secret.otp")
            for match in _BACKUP_LIST_PREFIX_RE.finditer(source):
                body = match.group(1)
                for item in _BACKUP_ITEM_RE.finditer(body):
                    val = item.group(0)
                    if sum(ch.isdigit() for ch in val) >= 2 and not is_synthetic_identifier(val):
                        emit(
                            match.start(1) + item.start(),
                            match.start(1) + item.end(),
                            EntityCategory.AUTH_SECRET,
                            0.94,
                            "auth_secret.backup_code",
                        )

        self._detect_keyword_secrets(text_norm, text_lat, text_cyr, hex_hash_ranges, emit)

        if field_hint == EntityCategory.AUTH_SECRET:
            stripped = text_norm.strip()
            if (
                stripped
                and not self._is_ignored_secret_value(stripped, allow_synthetic=False)
                and not _contains_span(hex_hash_ranges, 0, len(text_norm))
            ):
                start = len(text_norm) - len(text_norm.lstrip())
                end = len(text_norm.rstrip())
                emit(start, end, EntityCategory.AUTH_SECRET, 0.95, "auth_secret.field_path")

    def _detect_pem_private_keys(self, text_norm: str, emit: object) -> None:
        """Обнаруживает блоки приватных ключей в формате PEM за линейное время."""
        cursor = 0
        while True:
            begin_idx = text_norm.find("-----BEGIN ", cursor)
            if begin_idx == -1:
                break
            header_end = text_norm.find("PRIVATE KEY-----", begin_idx)
            line_end = text_norm.find("\n", begin_idx)
            if header_end == -1 or (line_end != -1 and header_end > line_end):
                cursor = begin_idx + 11
                continue
            search_from = header_end + len("PRIVATE KEY-----")
            end_marker = text_norm.find("-----END ", search_from)
            if end_marker != -1 and end_marker - begin_idx <= 16384:
                end_tail = text_norm.find("PRIVATE KEY-----", end_marker)
                if end_tail != -1 and end_tail - begin_idx <= 16384:
                    span_end = end_tail + len("PRIVATE KEY-----")
                    emit(begin_idx, span_end, EntityCategory.AUTH_SECRET, 1.0, "auth_secret.pem_private_key")
                    cursor = span_end
                    continue
            fallback_end = min(len(text_norm), search_from + 4096)
            emit(begin_idx, fallback_end, EntityCategory.AUTH_SECRET, 0.98, "auth_secret.pem_private_key_partial")
            cursor = fallback_end

    def _detect_keyword_secrets(
        self,
        text_norm: str,
        text_lat: str,
        text_cyr: str,
        hex_hash_ranges: list[tuple[int, int]],
        emit: object,
    ) -> None:
        """Распознаёт пароли, токены и секретные фразы после ключевых меток."""
        explicit_secret_labels = frozenset(
            {
                "api_key",
                "apikey",
                "secret_key",
                "client_secret",
                "private_key",
                "access_token",
                "refresh_token",
                "id_token",
                "auth_token",
                "password",
                "passwd",
                "passw0rd",
                "pwd",
                "passphrase",
                "пароль",
            }
        )
        for source in (text_norm, text_lat, text_cyr):
            for pattern, require_cred_shape in ((_SECRET_ASSIGN_RE, False), (_SECRET_SPACE_RE, True)):
                for match in pattern.finditer(source):
                    label = match.group(1).casefold()
                    if self._preceded_by_non_secret_code(source, match.start()):
                        continue
                    group_idx = 2 if match.group(2) is not None else (3 if match.group(3) is not None else 4)
                    val = match.group(group_idx)
                    val_start, val_end = match.start(group_idx), match.end(group_idx)
                    if self._is_ignored_secret_value(val, allow_synthetic=False):
                        continue
                    if _contains_span(hex_hash_ranges, val_start, val_end):
                        if label not in explicit_secret_labels:
                            continue
                        left_label_ctx = source[max(0, match.start() - 20) : match.start()]
                        if _HASH_CONTEXT_RE.search(left_label_ctx) is not None:
                            continue
                    if require_cred_shape:
                        if not self._looks_like_secret_token(val, label):
                            continue
                        if self._is_money_or_date_secret_false_positive(source, val_start, val_end, val):
                            continue
                        if val.isdigit() and 13 <= len(val) <= 20 and (
                            _looks_like_card_bin(val) or is_valid_luhn(val) or looks_like_ru_bank_account(val)
                        ):
                            continue
                    emit(val_start, val_end, EntityCategory.AUTH_SECRET, 0.94, "auth_secret.keyword")

    def _is_money_or_date_secret_false_positive(self, source: str, start: int, end: int, val: str) -> bool:
        """Отсекает суммы, даты и количественные значения при беспунктуационном сопоставлении секретов."""
        left_ctx = source[max(0, start - 24) : start]
        right_ctx = source[end : min(len(source), end + 24)]
        return is_likely_money_or_date_or_quantity(left_ctx, val, right_ctx)

    def _preceded_by_non_secret_code(self, source: str, match_start: int) -> bool:
        """Отсекает служебные коды вроде «код операции», «код подразделения» и «код валюты»."""
        window = source[match_start : min(len(source), match_start + 40)].casefold().replace("ё", "е")
        return any(window.startswith(phrase) for phrase in NON_SECRET_CODE_TRIGGERS)

    def _is_ignored_secret_value(self, value: str, *, allow_synthetic: bool) -> bool:
        """Проверяет, является ли значение заглушкой, тикером, синтетическим ID или стоп-словом."""
        cleaned = value.strip().strip("\"'")
        if len(cleaned) < 2:
            return True
        lowered = cleaned.casefold()
        if lowered in _NON_SECRET_STOPWORDS or cleaned in SAFE_PLACEHOLDERS:
            return True
        if TOKEN_REGEX.fullmatch(cleaned) is not None:
            return True
        if set(cleaned) <= {"*", "-", ".", "_", "•", "x", "X", "х", "Х"}:
            return True
        if not allow_synthetic and is_synthetic_identifier(cleaned):
            return True
        if is_public_ticker(cleaned):
            return True
        return False

    def _looks_like_secret_token(self, value: str, label: str) -> bool:
        """Проверяет, что значение после беспунктуационной метки похоже на реальный секрет."""
        if any(phrase in label for phrase in ("кодовое", "секретное", "secret")):
            return value.casefold() not in NON_NAME_RU_WORDS and value.casefold() not in _NON_SECRET_STOPWORDS
        has_digit = any(ch.isdigit() for ch in value)
        has_special = any(not ch.isalnum() for ch in value)
        has_upper = any(ch.isupper() for ch in value)
        has_lower = any(ch.islower() for ch in value)
        if value.isascii() and (has_digit or has_special or (has_upper and has_lower)):
            return True
        if has_digit or has_special:
            return True
        return False

    def _detect_partial_masks(
        self,
        norm: NormalizedText,
        ctx: DetectionContext,
        field_hint: EntityCategory | None,
        secret_ranges: list[tuple[int, int]],
        emit: object,
    ) -> None:
        """Обнаруживает частично маскированные номера карт, счетов и кошельков."""
        text_norm = norm.normalized
        lower_norm = text_norm.casefold()

        for match in _PARTIAL_BIN_LAST4_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges):
                continue
            category = self._pick_financial_category(
                lower_norm,
                match.start(),
                match.end(),
                field_hint,
                default=EntityCategory.CARD,
            )
            emit(
                match.start(),
                match.end(),
                category,
                0.96,
                "partial_mask.bin_last4",
                is_partial_mask=True,
            )

        for match in _PARTIAL_STARS_4PLUS_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges):
                continue
            category = self._pick_financial_category(
                lower_norm,
                match.start(),
                match.end(),
                field_hint,
                default=EntityCategory.ACCOUNT,
            )
            emit(
                match.start(),
                match.end(),
                category,
                0.92,
                "partial_mask.stars_last4",
                is_partial_mask=True,
            )

        for match in _PARTIAL_STARS_SHORT_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges):
                continue
            window = lower_norm[max(0, match.start() - 48) : min(len(lower_norm), match.end() + 48)]
            has_ctx = (
                field_hint in (EntityCategory.CARD, EntityCategory.ACCOUNT, EntityCategory.WALLET)
                or _has_any_keyword(window, _CARD_CONTEXT_WORDS)
                or _has_any_keyword(window, _ACCOUNT_CONTEXT_WORDS)
                or _has_any_keyword(window, _WALLET_CONTEXT_WORDS)
                or _has_any_keyword(window, _TRANSFER_CONTEXT_WORDS)
            )
            if has_ctx:
                category = self._pick_financial_category(
                    lower_norm,
                    match.start(),
                    match.end(),
                    field_hint,
                    default=EntityCategory.ACCOUNT,
                )
                emit(
                    match.start(),
                    match.end(),
                    category,
                    0.88,
                    "partial_mask.short_last4",
                    is_partial_mask=True,
                )

    def _pick_financial_category(
        self,
        lower_norm: str,
        match_start: int,
        match_end: int,
        field_hint: EntityCategory | None,
        *,
        default: EntityCategory,
    ) -> EntityCategory:
        """Выбирает категорию между картой, счётом и кошельком по полю и ближайшему маркеру."""
        if field_hint in (EntityCategory.CARD, EntityCategory.ACCOUNT, EntityCategory.WALLET):
            return field_hint
        closest = _closest_keyword_category(lower_norm, match_start, match_end, _FIN_CATEGORY_KEYWORDS)
        return closest if closest is not None else default

    def _detect_email_ip_iban(
        self,
        norm: NormalizedText,
        ctx: DetectionContext,
        secret_ranges: list[tuple[int, int]],
        emit: object,
    ) -> list[tuple[int, int]]:
        """Обнаруживает адреса электронной почты, IP-адреса и международные счета IBAN."""
        text_norm = norm.normalized
        text_lat = norm.fold_latin
        lower_norm = text_norm.casefold()
        iban_ranges: list[tuple[int, int]] = []

        for source in (text_norm, text_lat):
            for match in _EMAIL_RE.finditer(source):
                if not _overlaps_any(match.start(), match.end(), secret_ranges):
                    emit(match.start(), match.end(), EntityCategory.EMAIL, 0.98, "contact.email")

        for match in _IPV4_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges):
                continue
            left_ctx = text_norm[max(0, match.start() - 24) : match.start()]
            right_ctx = text_norm[match.end() : min(len(text_norm), match.end() + 24)]
            if is_valid_ip(match.group(0)) and not is_likely_money_or_date_or_quantity(
                left_ctx, match.group(0), right_ctx
            ):
                emit(match.start(), match.end(), EntityCategory.IP_ADDR, 0.94, "network.ipv4")

        for match in _IPV6_RE.finditer(text_norm):
            cand = match.group(0)
            if _overlaps_any(match.start(), match.end(), secret_ranges):
                continue
            if ("::" in cand or cand.count(":") >= 3) and is_valid_ip(cand):
                emit(match.start(), match.end(), EntityCategory.IP_ADDR, 0.95, "network.ipv6")

        iban_sources = (text_norm, text_lat)
        for source in iban_sources:
            for pattern in (_IBAN_COMPACT_RE, _IBAN_SPACED_RE):
                for match in pattern.finditer(source):
                    if _overlaps_any(match.start(), match.end(), secret_ranges):
                        continue
                    if is_valid_iban(match.group(0)):
                        emit(match.start(), match.end(), EntityCategory.ACCOUNT, 0.98, "bank.iban")
                        iban_ranges.append((match.start(), match.end()))
            if "iban" in lower_norm or resolve_field_path_hint(ctx.field_path) == EntityCategory.ACCOUNT:
                for match in _IBAN_LOWER_RE.finditer(source):
                    if not _overlaps_any(match.start(), match.end(), secret_ranges) and is_valid_iban(match.group(0)):
                        emit(match.start(), match.end(), EntityCategory.ACCOUNT, 0.96, "bank.iban_context")
                        iban_ranges.append((match.start(), match.end()))

        return iban_ranges

    def _detect_structured_numbers(
        self,
        norm: NormalizedText,
        ctx: DetectionContext,
        field_hint: EntityCategory | None,
        secret_ranges: list[tuple[int, int]],
        hex_hash_ranges: list[tuple[int, int]],
        emit: object,
    ) -> list[tuple[int, int]]:
        """Обнаруживает телефоны, СНИЛС, паспорта, ИНН, ОГРН, БИК и госудостоверения."""
        text_norm = norm.normalized
        lower_norm = text_norm.casefold()
        found_ranges: list[tuple[int, int]] = []

        def record(s: int, e: int, cat: EntityCategory, conf: float, rule: str) -> None:
            """Регистрирует структурированный числовой фрагмент и запоминает его границы."""
            emit(s, e, cat, conf, rule)
            found_ranges.append((s, e))

        for match in _SNILS_DASHED_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges):
                continue
            digits = canonicalize_digits(match.group(0))
            window = lower_norm[max(0, match.start() - 40) : min(len(lower_norm), match.end() + 24)]
            if is_valid_snils(digits) or _has_any_keyword(window, _SNILS_CONTEXT_WORDS):
                record(match.start(), match.end(), EntityCategory.SNILS, 0.97, "doc.snils_dashed")

        for match in _DIGITS_11_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges) or _overlaps_any(
                match.start(), match.end(), hex_hash_ranges
            ):
                continue
            closest_doc = _closest_keyword_category(
                lower_norm, match.start(), match.end(), _DOC_CATEGORY_KEYWORDS, left_lookback=40, right_lookahead=20
            )
            if field_hint == EntityCategory.SNILS or closest_doc == EntityCategory.SNILS:
                record(match.start(), match.end(), EntityCategory.SNILS, 0.95, "doc.snils_compact")

        for pattern, rule_name in (
            (_PHONE_FORMATTED_RE, "contact.phone_fmt"),
            (_PHONE_COMPACT_RE, "contact.phone_compact"),
        ):
            for match in pattern.finditer(text_norm):
                if _overlaps_any(match.start(), match.end(), secret_ranges) or _overlaps_any(
                    match.start(), match.end(), found_ranges
                ):
                    continue
                if self._has_adjacent_digit_continuation(text_norm, match.start(), match.end()):
                    continue
                digits = canonicalize_digits(match.group(0))
                if not 10 <= len(digits) <= 15:
                    continue
                if not match.group(0).startswith("+") and len(digits) != 11:
                    continue
                left_ctx = text_norm[max(0, match.start() - 24) : match.start()]
                right_ctx = text_norm[match.end() : min(len(text_norm), match.end() + 24)]
                if is_likely_money_or_date_or_quantity(left_ctx, match.group(0), right_ctx):
                    continue
                record(match.start(), match.end(), EntityCategory.PHONE, 0.96, rule_name)

        for match in _PHONE_LOCAL_MOBILE_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges) or _overlaps_any(
                match.start(), match.end(), found_ranges
            ):
                continue
            if self._has_adjacent_digit_continuation(text_norm, match.start(), match.end()):
                continue
            window = lower_norm[max(0, match.start() - 48) : min(len(lower_norm), match.end() + 24)]
            if field_hint == EntityCategory.PHONE or _has_any_keyword(window, _PHONE_CONTEXT_WORDS):
                record(match.start(), match.end(), EntityCategory.PHONE, 0.92, "contact.phone_local")

        for match in _PASSPORT_CONTEXT_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges) or _overlaps_any(
                match.start(), match.end(), found_ranges
            ):
                continue
            if self._has_adjacent_digit_continuation(text_norm, match.start(), match.end()):
                continue
            closest_doc = _closest_keyword_category(
                lower_norm, match.start(), match.end(), _DOC_CATEGORY_KEYWORDS, left_lookback=48, right_lookahead=20
            )
            if field_hint == EntityCategory.PASSPORT or closest_doc == EntityCategory.PASSPORT:
                left_ctx = text_norm[max(0, match.start() - 24) : match.start()]
                right_ctx = text_norm[match.end() : min(len(text_norm), match.end() + 24)]
                if not is_likely_money_or_date_or_quantity(left_ctx, match.group(0), right_ctx):
                    record(match.start(), match.end(), EntityCategory.PASSPORT, 0.95, "doc.passport_context")

        for match in _PASSPORT_STRICT_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges) or _overlaps_any(
                match.start(), match.end(), found_ranges
            ):
                continue
            if self._has_adjacent_digit_continuation(text_norm, match.start(), match.end()):
                continue
            left_ctx = text_norm[max(0, match.start() - 24) : match.start()]
            right_ctx = text_norm[match.end() : min(len(text_norm), match.end() + 24)]
            if not is_likely_money_or_date_or_quantity(left_ctx, match.group(0), right_ctx):
                record(match.start(), match.end(), EntityCategory.PASSPORT, 0.89, "doc.passport_2_2_6")

        for match in _DIGITS_10_12_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges) or _overlaps_any(
                match.start(), match.end(), hex_hash_ranges
            ) or _overlaps_any(match.start(), match.end(), found_ranges):
                continue
            if self._has_adjacent_digit_continuation(text_norm, match.start(), match.end()):
                continue
            digits = match.group(0)
            left_ctx = text_norm[max(0, match.start() - 24) : match.start()]
            right_ctx = text_norm[match.end() : min(len(text_norm), match.end() + 24)]
            if is_likely_money_or_date_or_quantity(left_ctx, digits, right_ctx):
                continue
            closest_doc = _closest_keyword_category(
                lower_norm, match.start(), match.end(), _DOC_CATEGORY_KEYWORDS, left_lookback=40, right_lookahead=20
            )
            if field_hint == EntityCategory.INN or closest_doc == EntityCategory.INN:
                record(match.start(), match.end(), EntityCategory.INN, 0.96, "doc.inn_context")
            elif is_valid_inn(digits):
                record(match.start(), match.end(), EntityCategory.INN, 0.88, "doc.inn_checksum")

        for match in _DIGITS_13_15_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges) or _overlaps_any(
                match.start(), match.end(), hex_hash_ranges
            ) or _overlaps_any(match.start(), match.end(), found_ranges):
                continue
            if self._has_adjacent_digit_continuation(text_norm, match.start(), match.end()):
                continue
            digits = match.group(0)
            window = lower_norm[max(0, match.start() - 40) : min(len(lower_norm), match.end() + 20)]
            closest_doc = _closest_keyword_category(
                lower_norm, match.start(), match.end(), _DOC_CATEGORY_KEYWORDS, left_lookback=40, right_lookahead=20
            )
            has_ogrn_ctx = field_hint == EntityCategory.OGRN or closest_doc == EntityCategory.OGRN
            has_card_wallet_ctx = _has_any_keyword(window, _CARD_CONTEXT_WORDS) or _has_any_keyword(
                window, _WALLET_CONTEXT_WORDS
            )
            if has_ogrn_ctx:
                record(match.start(), match.end(), EntityCategory.OGRN, 0.96, "doc.ogrn_context")
            elif is_valid_ogrn(digits) and not has_card_wallet_ctx and not is_valid_luhn(digits):
                record(match.start(), match.end(), EntityCategory.OGRN, 0.88, "doc.ogrn_checksum")

        for match in _BIK_RU_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges) or _overlaps_any(
                match.start(), match.end(), found_ranges
            ):
                continue
            if self._has_adjacent_digit_continuation(text_norm, match.start(), match.end()):
                continue
            closest_doc = _closest_keyword_category(
                lower_norm, match.start(), match.end(), _DOC_CATEGORY_KEYWORDS, left_lookback=40, right_lookahead=20
            )
            if is_valid_bik(match.group(0)) and (
                field_hint == EntityCategory.BIC or closest_doc == EntityCategory.BIC
            ):
                record(match.start(), match.end(), EntityCategory.BIC, 0.96, "bank.bik")

        for match in _SWIFT_RU_RE.finditer(text_norm):
            if _overlaps_any(match.start(), match.end(), secret_ranges) or is_public_ticker(match.group(0)):
                continue
            closest_doc = _closest_keyword_category(
                lower_norm, match.start(), match.end(), _DOC_CATEGORY_KEYWORDS, left_lookback=40, right_lookahead=20
            )
            if field_hint == EntityCategory.BIC or closest_doc == EntityCategory.BIC:
                record(match.start(), match.end(), EntityCategory.BIC, 0.94, "bank.swift")

        if field_hint == EntityCategory.GOV_ID or _has_any_keyword(lower_norm, _GOV_ID_CONTEXT_WORDS):
            for match in _GOV_ID_NUMBER_RE.finditer(text_norm):
                if _overlaps_any(match.start(), match.end(), secret_ranges) or _overlaps_any(
                    match.start(), match.end(), found_ranges
                ):
                    continue
                window = lower_norm[max(0, match.start() - 56) : min(len(lower_norm), match.end() + 20)]
                if field_hint == EntityCategory.GOV_ID or _has_any_keyword(window, _GOV_ID_CONTEXT_WORDS):
                    record(match.start(), match.end(), EntityCategory.GOV_ID, 0.91, "doc.gov_id")

        return found_ranges

    def _has_adjacent_digit_continuation(self, text_norm: str, start: int, end: int) -> bool:
        """Проверяет, примыкают ли слева или справа ещё группы цифр через пробел или дефис."""
        left = text_norm[max(0, start - 3) : start]
        right = text_norm[end : min(len(text_norm), end + 3)]
        if re.search(r"\d[ \t-]+$", left) is not None:
            return True
        if re.match(r"^[ \t-]+\d", right) is not None:
            return True
        return False

    def _detect_digit_runs(
        self,
        norm: NormalizedText,
        ctx: DetectionContext,
        field_hint: EntityCategory | None,
        secret_ranges: list[tuple[int, int]],
        hex_hash_ranges: list[tuple[int, int]],
        structured_ranges: list[tuple[int, int]],
        emit: object,
    ) -> None:
        """Выполняет линейный разбор цифровых цепочек на карты, кошельки, счета и неоднозначности."""
        text_norm = norm.normalized
        lower_norm = text_norm.casefold()
        groups = list(_DIGIT_GROUP_RE.finditer(text_norm))
        if not groups:
            return

        runs: list[list[re.Match[str]]] = [[groups[0]]]
        for match in groups[1:]:
            prev = runs[-1][-1]
            gap = text_norm[prev.end() : match.start()]
            if 1 <= len(gap) <= 3 and all(ch in " \t-" for ch in gap):
                runs[-1].append(match)
            else:
                runs.append([match])

        for run_groups in runs:
            run_start = run_groups[0].start()
            run_end = run_groups[-1].end()
            if _overlaps_any(run_start, run_end, secret_ranges) or _overlaps_any(
                run_start, run_end, hex_hash_ranges
            ):
                continue
            if _contains_span(structured_ranges, run_start, run_end):
                continue

            digits = "".join(g.group(0) for g in run_groups)
            total_digits = len(digits)
            if total_digits < 13:
                continue

            has_left_alpha = run_start > 0 and text_norm[run_start - 1].isalpha()
            has_right_alpha = run_end < len(text_norm) and text_norm[run_end].isalpha()
            if has_left_alpha or has_right_alpha:
                left_ok = not has_left_alpha or (run_start == 1 or not text_norm[run_start - 2].isalnum())
                right_ok = not has_right_alpha or (
                    run_end + 1 == len(text_norm) or not text_norm[run_end + 1].isalnum()
                )
                is_single_wrapper = left_ok and right_ok
                is_strong_pan_run = 13 <= total_digits <= 20 and (
                    len(run_groups) >= 3
                    or (total_digits == 16 and (_looks_like_card_bin(digits) or is_valid_luhn(digits)))
                )
                if not (is_single_wrapper or is_strong_pan_run):
                    continue

            span_text = text_norm[run_start:run_end]
            left_ctx = text_norm[max(0, run_start - 32) : run_start]
            right_ctx = text_norm[run_end : min(len(text_norm), run_end + 32)]
            if is_likely_money_or_date_or_quantity(left_ctx, span_text, right_ctx):
                continue

            window = lower_norm[max(0, run_start - 56) : min(len(lower_norm), run_end + 40)]

            if total_digits > 20:
                emit(
                    run_start,
                    run_end,
                    EntityCategory.AMBIGUOUS_NUMBER,
                    0.95,
                    "digit_run.ambiguous_over20",
                    handling=EntityHandling.IRREVERSIBLE_AMBIGUOUS,
                )
                continue

            if total_digits == 20:
                if (
                    looks_like_ru_bank_account(digits)
                    or field_hint == EntityCategory.ACCOUNT
                    or _has_any_keyword(window, _ACCOUNT_CONTEXT_WORDS)
                ):
                    emit(run_start, run_end, EntityCategory.ACCOUNT, 0.96, "digit_run.account_20")
                else:
                    emit(
                        run_start,
                        run_end,
                        EntityCategory.AMBIGUOUS_NUMBER,
                        0.92,
                        "digit_run.ambiguous_20",
                        handling=EntityHandling.IRREVERSIBLE_AMBIGUOUS,
                    )
                continue

            if len(run_groups) > 1 and self._has_ambiguous_card_windows(run_groups):
                emit(
                    run_start,
                    run_end,
                    EntityCategory.AMBIGUOUS_NUMBER,
                    0.93,
                    "digit_run.ambiguous_grouped",
                    handling=EntityHandling.IRREVERSIBLE_AMBIGUOUS,
                )
                continue

            closest_fin = _closest_keyword_category(
                lower_norm, run_start, run_end, _FIN_CATEGORY_KEYWORDS, left_lookback=56, right_lookahead=24
            )
            has_transfer_ctx = _has_any_keyword(window, _TRANSFER_CONTEXT_WORDS)
            has_cr_ctx = _CR_WORD_RE.search(window) is not None
            luhn_ok = is_valid_luhn(digits)
            bin_ok = _looks_like_card_bin(digits)

            if field_hint in (EntityCategory.WALLET, EntityCategory.CARD, EntityCategory.ACCOUNT):
                emit(run_start, run_end, field_hint, 0.96, f"digit_run.{field_hint.value}_field_hint")
            elif closest_fin == EntityCategory.WALLET:
                emit(run_start, run_end, EntityCategory.WALLET, 0.96, "digit_run.wallet_context")
            elif closest_fin == EntityCategory.ACCOUNT and not bin_ok:
                emit(run_start, run_end, EntityCategory.ACCOUNT, 0.91, "digit_run.account_context")
            elif closest_fin == EntityCategory.CARD:
                emit(run_start, run_end, EntityCategory.CARD, 0.96, "digit_run.card_context")
            elif luhn_ok or bin_ok:
                emit(run_start, run_end, EntityCategory.CARD, 0.95, "digit_run.card_luhn_or_bin")
            elif (
                total_digits == 16
                or (len(run_groups) >= 3 and 13 <= total_digits <= 19)
                or has_transfer_ctx
                or has_cr_ctx
            ):
                category = (
                    EntityCategory.WALLET
                    if has_cr_ctx or (digits.startswith(("50", "59")) and has_transfer_ctx)
                    else EntityCategory.CARD
                )
                emit(run_start, run_end, category, 0.90, "digit_run.pan_or_wallet_16")
            else:
                emit(
                    run_start,
                    run_end,
                    EntityCategory.AMBIGUOUS_NUMBER,
                    0.85,
                    "digit_run.ambiguous_unclassified",
                    handling=EntityHandling.IRREVERSIBLE_AMBIGUOUS,
                )

    def _has_ambiguous_card_windows(self, run_groups: list[re.Match[str]]) -> bool:
        """Определяет наличие нескольких пересекающихся 13–19-значных окон внутри одной цепочки групп."""
        lengths = [len(g.group(0)) for g in run_groups]
        candidate_windows: list[tuple[int, int]] = []
        for start_idx in range(len(lengths)):
            total = 0
            for end_idx in range(start_idx, len(lengths)):
                total += lengths[end_idx]
                if total > 19:
                    break
                if total >= 13:
                    candidate_windows.append((start_idx, end_idx))
        if len(candidate_windows) <= 1:
            return False
        return True

    def _detect_addresses(
        self,
        norm: NormalizedText,
        secret_ranges: list[tuple[int, int]],
        emit: object,
    ) -> list[tuple[int, int]]:
        """Распознаёт российские и английские почтовые адреса."""
        text_cyr = norm.fold_cyrillic
        text_lat = norm.fold_latin
        lower_cyr = text_cyr.casefold()
        found: list[tuple[int, int]] = []

        components: list[tuple[int, int, str]] = []
        for kind, pattern in (
            ("postal", _ADDR_POSTAL_RE),
            ("locality", _ADDR_LOCALITY_RE),
            ("street", _ADDR_STREET_RE),
            ("building", _ADDR_BUILDING_RE),
            ("apt", _ADDR_APT_RE),
        ):
            for match in pattern.finditer(text_cyr):
                components.append((match.start(), match.end(), kind))

        components.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        deduped: list[tuple[int, int, str]] = []
        for comp in components:
            if deduped and comp[0] < deduped[-1][1]:
                continue
            deduped.append(comp)

        idx = 0
        while idx < len(deduped):
            start, end, first_kind = deduped[idx]
            kinds = {first_kind}
            j = idx + 1
            while j < len(deduped):
                next_s, next_e, next_kind = deduped[j]
                gap = text_cyr[end:next_s]
                if len(gap) <= 6 and all(ch in " ,\t" for ch in gap):
                    end = next_e
                    kinds.add(next_kind)
                    j += 1
                else:
                    break

            non_postal_kinds = kinds - {"postal"}
            window = lower_cyr[max(0, start - 32) : start]
            has_trigger = _has_any_keyword(window, ADDRESS_TRIGGERS)
            is_valid_addr = (
                len(non_postal_kinds) >= 2
                or ("street" in kinds and "building" in kinds)
                or (has_trigger and bool(non_postal_kinds))
            )
            if is_valid_addr and not _overlaps_any(start, end, secret_ranges):
                emit(start, end, EntityCategory.ADDRESS, 0.93, "location.ru_address")
                found.append((start, end))
            idx = j

        for match in _ADDR_EN_RE.finditer(text_lat):
            if not _overlaps_any(match.start(), match.end(), secret_ranges):
                emit(match.start(), match.end(), EntityCategory.ADDRESS, 0.92, "location.en_address")
                found.append((match.start(), match.end()))

        return found

    def _detect_orgs(
        self,
        norm: NormalizedText,
        secret_ranges: list[tuple[int, int]],
        emit: object,
    ) -> list[tuple[int, int]]:
        """Распознаёт частные организации с исключением публичных банков и тикеров."""
        text_cyr = norm.fold_cyrillic
        text_lat = norm.fold_latin
        found: list[tuple[int, int]] = []

        for source, patterns in (
            (text_cyr, (_ORG_QUOTED_RE, _ORG_UNQUOTED_RE, _ORG_IP_RE)),
            (text_lat, (_ORG_EN_RE,)),
        ):
            for pattern in patterns:
                for match in pattern.finditer(source):
                    s, e = match.start(), match.end()
                    if _overlaps_any(s, e, secret_ranges) or _overlaps_any(s, e, found):
                        continue
                    cand = match.group(0)
                    if is_public_bank_name(cand) or is_public_ticker(cand):
                        continue
                    emit(s, e, EntityCategory.ORG, 0.92, "org.legal_entity")
                    found.append((s, e))
        return found

    def _detect_persons(
        self,
        norm: NormalizedText,
        ctx: DetectionContext,
        field_hint: EntityCategory | None,
        secret_ranges: list[tuple[int, int]],
        addr_ranges: list[tuple[int, int]],
        org_ranges: list[tuple[int, int]],
        emit: object,
    ) -> None:
        """Обнаруживает русские и английские ФИО с учётом падежей, инициалов и контекста."""
        text_cyr = norm.fold_cyrillic
        text_lat = norm.fold_latin
        lower_cyr = text_cyr.casefold()
        lower_lat = text_lat.casefold()
        person_ranges: list[tuple[int, int]] = []

        def emit_person(s: int, e: int, conf: float, rule: str) -> None:
            """Регистрирует фрагмент ФИО при отсутствии пересечения с адресами, секретами и организациями."""
            if (
                _overlaps_any(s, e, secret_ranges)
                or _overlaps_any(s, e, addr_ranges)
                or _overlaps_any(s, e, org_ranges)
                or _overlaps_any(s, e, person_ranges)
            ):
                return
            emit(s, e, EntityCategory.PERSON, conf, rule)
            person_ranges.append((s, e))

        for pattern, rule in (
            (_RU_SURNAME_INIT_RE, "person.ru_surname_initials"),
            (_RU_INIT_SURNAME_RE, "person.ru_initials_surname"),
        ):
            for match in pattern.finditer(text_cyr):
                surname = match.group(1) if rule == "person.ru_surname_initials" else match.group(2)
                if surname.casefold().replace("ё", "е") in NON_NAME_RU_WORDS or is_public_bank_name(surname):
                    continue
                emit_person(match.start(), match.end(), 0.95, rule)

        ru_words = list(_RU_CAP_WORD_RE.finditer(text_cyr))
        used_word_indices: set[int] = set()

        def is_space_adjacent(left_m: re.Match[str], right_m: re.Match[str]) -> bool:
            """Проверяет, разделены ли два слова только пробелом или табуляцией."""
            gap = text_cyr[left_m.end() : right_m.start()]
            return 1 <= len(gap) <= 3 and all(ch in " \t" for ch in gap)

        def is_usable_ru_word(m: re.Match[str]) -> bool:
            """Отсекает стоп-слова и названия публичных банков из кандидатов ФИО."""
            word = m.group(0)
            lower = word.casefold().replace("ё", "е")
            return lower not in NON_NAME_RU_WORDS and not is_public_bank_name(word)

        for idx, m in enumerate(ru_words):
            if idx in used_word_indices or not _is_ru_patronymic(m.group(0)):
                continue
            can_iof_3 = (
                idx >= 1
                and idx + 1 < len(ru_words)
                and (idx - 1) not in used_word_indices
                and is_space_adjacent(ru_words[idx - 1], m)
                and is_space_adjacent(m, ru_words[idx + 1])
                and _is_ru_first_name(ru_words[idx - 1].group(0))
                and is_usable_ru_word(ru_words[idx + 1])
            )
            can_fio_3 = (
                idx >= 2
                and (idx - 2) not in used_word_indices
                and (idx - 1) not in used_word_indices
                and is_space_adjacent(ru_words[idx - 2], ru_words[idx - 1])
                and is_space_adjacent(ru_words[idx - 1], m)
                and is_usable_ru_word(ru_words[idx - 2])
                and is_usable_ru_word(ru_words[idx - 1])
            )
            prefer_iof_3 = can_iof_3 and (
                not can_fio_3
                or (
                    not _is_ru_surname(ru_words[idx - 2].group(0))
                    and not _is_ru_adjectival_surname(ru_words[idx - 2].group(0))
                    and (
                        _is_ru_surname(ru_words[idx + 1].group(0))
                        or _is_ru_adjectival_surname(ru_words[idx + 1].group(0))
                    )
                )
            )
            if prefer_iof_3:
                emit_person(ru_words[idx - 1].start(), ru_words[idx + 1].end(), 0.96, "person.ru_iof_3")
                used_word_indices.update({idx - 1, idx, idx + 1})
            elif can_fio_3:
                emit_person(ru_words[idx - 2].start(), m.end(), 0.96, "person.ru_fio_3")
                used_word_indices.update({idx - 2, idx - 1, idx})
            elif can_iof_3:
                emit_person(ru_words[idx - 1].start(), ru_words[idx + 1].end(), 0.96, "person.ru_iof_3")
                used_word_indices.update({idx - 1, idx, idx + 1})
            elif (
                idx >= 1
                and (idx - 1) not in used_word_indices
                and is_space_adjacent(ru_words[idx - 1], m)
                and is_usable_ru_word(ru_words[idx - 1])
            ):
                emit_person(ru_words[idx - 1].start(), m.end(), 0.93, "person.ru_io_2")
                used_word_indices.update({idx - 1, idx})

        for idx in range(len(ru_words) - 1):
            if idx in used_word_indices or (idx + 1) in used_word_indices:
                continue
            w1_m, w2_m = ru_words[idx], ru_words[idx + 1]
            if not is_space_adjacent(w1_m, w2_m):
                continue
            if not is_usable_ru_word(w1_m) or not is_usable_ru_word(w2_m):
                continue
            w1, w2 = w1_m.group(0), w2_m.group(0)
            window = lower_cyr[max(0, w1_m.start() - 40) : min(len(lower_cyr), w2_m.end() + 24)]
            has_person_ctx = field_hint == EntityCategory.PERSON or _has_any_keyword(window, FIO_TRIGGERS)

            first_then_last = _is_ru_first_name(w1) and (
                _is_ru_surname(w2) or ((_is_ru_adjectival_surname(w2) or has_person_ctx) and len(w2) >= 3)
            )
            last_then_first = _is_ru_first_name(w2) and (
                _is_ru_surname(w1) or ((_is_ru_adjectival_surname(w1) or has_person_ctx) and len(w1) >= 3)
            )
            if first_then_last or last_then_first:
                emit_person(w1_m.start(), w2_m.end(), 0.92, "person.ru_fio_2")
                used_word_indices.update({idx, idx + 1})

        # Для строчных и прописных ФИО требует словарного имени и фамильного окончания.
        words = list(_RU_NAME_PAIR_RE.finditer(text_cyr))
        for left, right in zip(words, words[1:]):
            if not is_space_adjacent(left, right):
                continue
            first, last = left.group(), right.group()
            if (_is_ru_first_name(first) and _is_ru_surname(last)) or (
                _is_ru_first_name(last) and _is_ru_surname(first)
            ):
                emit_person(left.start(), right.end(), 0.91, "person.ru_casefold_pair")

        en_words = list(_EN_WORD_RE.finditer(text_lat))
        for idx in range(len(en_words) - 1):
            w1_m, w2_m = en_words[idx], en_words[idx + 1]
            gap = text_lat[w1_m.end() : w2_m.start()]
            if not (1 <= len(gap) <= 3 and all(ch in " \t" for ch in gap)):
                continue
            w1, w2 = w1_m.group(0), w2_m.group(0)
            l1, l2 = w1.casefold(), w2.casefold()
            if l1 in NON_NAME_EN_WORDS or l2 in NON_NAME_EN_WORDS:
                continue
            if is_public_bank_name(f"{w1} {w2}") or is_public_ticker(w1) or is_public_ticker(w2):
                continue
            window = lower_lat[max(0, w1_m.start() - 48) : min(len(lower_lat), w2_m.end() + 24)]
            has_en_ctx = field_hint == EntityCategory.PERSON or _has_any_keyword(window, FIO_TRIGGERS)
            if l1 in EN_FIRST_NAMES and (l2 in EN_COMMON_SURNAMES or has_en_ctx):
                emit_person(w1_m.start(), w2_m.end(), 0.90, "person.en_fio_2")
            elif l2 in EN_FIRST_NAMES and (l1 in EN_COMMON_SURNAMES or has_en_ctx):
                emit_person(w1_m.start(), w2_m.end(), 0.88, "person.en_fio_rev_2")

    def _detect_known_attributes(
        self,
        norm: NormalizedText,
        ctx: DetectionContext,
        secret_ranges: list[tuple[int, int]],
        emit: object,
    ) -> None:
        """Ищет точные и нормализованные вхождения известных атрибутов клиента из контекста."""
        if not ctx.known_attributes:
            return
        sources = (
            norm.normalized.casefold(),
            norm.fold_cyrillic.casefold(),
            norm.fold_latin.casefold(),
        )
        for key, raw_value in ctx.known_attributes.items():
            if not isinstance(raw_value, str):
                continue
            val = normalize_preserving_spans(raw_value).normalized.strip()
            if len(val) < 3 or is_synthetic_identifier(val) or is_public_bank_name(val) or is_public_ticker(val):
                continue
            if ctx.principal is not None and val == ctx.principal.owner_client_id:
                continue
            category = resolve_field_path_hint(key) or EntityCategory.PERSON
            target = val.casefold()
            for src in sources:
                pos = src.find(target)
                while pos != -1:
                    end = pos + len(target)
                    left_ok = pos == 0 or not src[pos - 1].isalnum()
                    right_ok = end == len(src) or not src[end].isalnum()
                    if left_ok and right_ok and not _overlaps_any(pos, end, secret_ranges):
                        emit(pos, end, category, 0.98, f"known_attribute.{key}")
                    pos = src.find(target, end)

    def _detect_field_hint_fallback(
        self,
        norm: NormalizedText,
        ctx: DetectionContext,
        field_hint: EntityCategory | None,
        spans: list[DetectedSpan],
        emit: object,
    ) -> None:
        """Использует структурную подсказку поля для одиночных значений вроде имени в JSON."""
        target_cat = field_hint
        if target_cat is None and ctx.structured_hint:
            target_cat = resolve_field_path_hint(ctx.structured_hint)
        if target_cat not in (EntityCategory.PERSON, EntityCategory.ADDRESS, EntityCategory.ORG):
            return
        stripped = norm.normalized.strip()
        if (
            not stripped
            or is_synthetic_identifier(stripped)
            or is_public_bank_name(stripped)
            or is_public_ticker(stripped)
        ):
            return
        if stripped in SAFE_PLACEHOLDERS or TOKEN_REGEX.fullmatch(stripped) is not None:
            return
        if target_cat == EntityCategory.PERSON and stripped.casefold() in NON_NAME_RU_WORDS:
            return
        if any(span.category == target_cat for span in spans):
            return
        start = len(norm.normalized) - len(norm.normalized.lstrip())
        end = len(norm.normalized.rstrip())
        emit(start, end, target_cat, 0.91, "field_path.fallback")
