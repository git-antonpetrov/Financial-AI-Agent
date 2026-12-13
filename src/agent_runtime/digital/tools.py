"""Проверяет данные кошельков и готовит проверенные черновики операций цифрового рубля."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..privacy.models import SAFE_PLACEHOLDERS, TOKEN_REGEX
from ..privacy.policies import REDACTED_TAG_REGEX
from ..privacy.validator import sanitize_log_text
from ..shared.models import format_money, validate_identifier, validate_money
from .author import ContractAuthor
from .catalog import TemplateCatalog
from .compiler import compile_and_simulate
from .dates import parse_contract_datetime
from .models import (
    _MASKED_WALLET_PATTERN,
    _WALLET_SEPARATOR_PATTERN,
    ALLOWED_CONTRACT_CAPABILITIES,
    DigitalClarification,
    DigitalIntent,
    DigitalRejectedError,
    DigitalService,
    DigitalValidationError,
    StructuredDealConditions,
    mask_wallet_number,
    normalize_wallet_identifier,
    sanitize_wallet_text,
)
from .store import DigitalStore


def _utc_now() -> datetime:
    """Возвращает текущее время UTC."""
    return datetime.now(UTC)


class DigitalTools:
    """Связывает проверки владельца, поиск шаблонов, автора, симулятор и шлюз ЦР."""

    def __init__(
        self,
        service: DigitalService,
        store: DigitalStore,
        catalog: TemplateCatalog,
        author: ContractAuthor,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """Сохраняет адаптеры домена, каталог, автора и источник времени UTC."""
        self.service = service
        self.store = store
        self.catalog = catalog
        self.author = author
        self.clock = clock or _utc_now

    def wallet(self, client_id: str, *, require_active: bool = True) -> dict[str, Any]:
        """Возвращает кошелёк клиента и проверяет его принадлежность и активность."""
        wallet = self.service.get_wallet(client_id)
        if wallet.get("client_id") != client_id:
            raise DigitalRejectedError("Кошелёк не принадлежит текущему клиенту.")
        if require_active and wallet.get("status") != "active":
            raise DigitalRejectedError(f"Кошелёк цифрового рубля недоступен (статус: {wallet.get('status')}).")
        return wallet

    def funding_account(self, client_id: str, bank_account_id: str | None) -> dict[str, Any]:
        """Выбирает и проверяет активный рублёвый банковский счёт владельца."""
        accounts = [acc for acc in self.service.get_funding_accounts(client_id) if acc.get("client_id") == client_id]
        if bank_account_id is not None:
            clean_id = validate_identifier(bank_account_id, field_name="bank_account_id")
            match = next((acc for acc in accounts if acc["id"] == clean_id), None)
            if match is None:
                raise DigitalRejectedError("Указанный банковский счёт не найден у клиента.")
            if match.get("status") != "active":
                raise DigitalRejectedError(f"Банковский счёт недоступен (статус: {match.get('status')}).")
            if match.get("currency") != "RUB":
                raise DigitalRejectedError("Операции с цифровым рублём возможны только с рублёвым счётом.")
            return match

        eligible = [acc for acc in accounts if acc.get("status") == "active" and acc.get("currency") == "RUB"]
        if len(eligible) == 1:
            return eligible[0]
        if not eligible:
            raise DigitalRejectedError("У клиента нет активного рублёвого банковского счёта.")
        options = [
            {
                "id": acc["id"],
                "account_number": sanitize_wallet_text(str(acc["account_number"])) or "****",
                "balance": acc["balance"],
                "currency": acc["currency"],
            }
            for acc in eligible
        ]
        raise DigitalClarification("Выбери идентификатор рублёвого банковского счёта.", {"accounts": options})

    def _lookup_checked_receiver(
        self,
        receiver_identifier: str | None,
        *,
        client_id: str,
        creator_wallet_id: str | None = None,
    ) -> dict[str, Any]:
        """Ищет кошелёк получателя по нормализованному идентификатору и проверяет доступность."""
        if receiver_identifier is None or not receiver_identifier.strip():
            raise DigitalClarification(
                "Укажи идентификатор или номер кошелька получателя.",
                {"missing_fields": ["receiver_identifier"]},
            )
        clean_identifier = normalize_wallet_identifier(receiver_identifier)
        if (
            "*" in clean_identifier
            or TOKEN_REGEX.search(clean_identifier) is not None
            or any(ph in clean_identifier for ph in SAFE_PLACEHOLDERS)
            or REDACTED_TAG_REGEX.search(clean_identifier) is not None
        ):
            raise DigitalClarification(
                "Укажи полный номер или идентификатор кошелька получателя без маскировки.",
                {"missing_fields": ["receiver_identifier"]},
            )
        target = self.service.lookup_wallet(clean_identifier)
        if target.get("status") != "active":
            raise DigitalRejectedError(f"Кошелёк получателя недоступен (статус: {target.get('status')}).")
        if target.get("client_id") == client_id or (
            creator_wallet_id is not None and target.get("id") == creator_wallet_id
        ):
            raise DigitalRejectedError("Перевод или смарт-контракт самому себе невозможен.")
        return target

    def resolve_receiver_for_context(
        self,
        receiver_identifier: str | None,
        *,
        client_id: str,
    ) -> dict[str, Any]:
        """Резолвит получателя в памяти для безопасного сохранения в контекст диалога без PAN."""
        return self._lookup_checked_receiver(receiver_identifier, client_id=client_id)

    def apply_context_receiver(
        self,
        saved: dict[str, Any],
        merged: dict[str, Any],
        *,
        incoming_receiver: str | None,
        client_id: str,
    ) -> None:
        """Резолвит получателя в памяти и сохраняет в контекст только ``wallet_id`` и маску."""
        if incoming_receiver is not None:
            is_saved_echo = (
                bool(saved.get("resolved_receiver_wallet_id"))
                and "*" in incoming_receiver
                and incoming_receiver
                in (saved.get("receiver_wallet_masked"), saved.get("receiver_identifier"))
            )
            if is_saved_echo:
                masked = saved.get("receiver_wallet_masked") or mask_wallet_number(incoming_receiver)
                merged["resolved_receiver_wallet_id"] = saved["resolved_receiver_wallet_id"]
                merged["receiver_wallet_masked"] = masked
                merged["receiver_identifier"] = masked
                return
            receiver = self.resolve_receiver_for_context(incoming_receiver, client_id=client_id)
        elif merged.get("receiver_identifier") and not merged.get("resolved_receiver_wallet_id"):
            receiver = self.resolve_receiver_for_context(str(merged["receiver_identifier"]), client_id=client_id)
        else:
            return
        masked = mask_wallet_number(receiver.get("wallet_number"))
        merged["resolved_receiver_wallet_id"] = receiver["id"]
        merged["receiver_wallet_masked"] = masked
        merged["receiver_identifier"] = masked

    def receiver_wallet(
        self,
        receiver_identifier: str | None,
        *,
        creator_wallet_id: str,
        client_id: str,
    ) -> dict[str, Any]:
        """Ищет кошелёк получателя, проверяет его активность и запрет самоперевода."""
        return self._lookup_checked_receiver(
            receiver_identifier,
            client_id=client_id,
            creator_wallet_id=creator_wallet_id,
        )

    def prepare_details(
        self,
        intent: DigitalIntent,
        *,
        client_id: str,
        thread_id: str,
    ) -> tuple[dict[str, Any], str | None]:
        """Подготавливает проверяемые реквизиты и при необходимости ``contract_hash``."""
        if intent.action in ("fund", "withdraw", "transfer", "cancel_smart_contract"):
            self.store.clear_dialog_context(thread_id, client_id)
        if intent.action == "fund":
            return self._prepare_fund(intent, client_id), None
        if intent.action == "withdraw":
            return self._prepare_withdraw(intent, client_id), None
        if intent.action == "transfer":
            return self._prepare_transfer(intent, client_id), None
        if intent.action == "cancel_smart_contract":
            return self._prepare_cancel_contract(intent, client_id), None
        return self._prepare_smart_contract(intent, client_id=client_id, thread_id=thread_id)

    def _prepare_fund(self, intent: DigitalIntent, client_id: str) -> dict[str, Any]:
        """Готовит пополнение кошелька с рублёвого банковского счёта."""
        if not self.service.capabilities.supports_fund:
            raise DigitalRejectedError("Адаптер не поддерживает пополнение кошелька цифрового рубля.")
        if intent.amount is None:
            raise DigitalClarification("Укажи сумму пополнения кошелька в рублях.", {"missing_fields": ["amount"]})
        amount = validate_money(intent.amount, require_positive=True)
        wallet = self.wallet(client_id)
        account = self.funding_account(client_id, intent.bank_account_id)
        if Decimal(account["balance"]) < amount:
            raise DigitalRejectedError("На выбранном банковском счёте недостаточно средств.")
        formatted = format_money(amount)
        masked_wallet = mask_wallet_number(wallet.get("wallet_number"))
        safe_account_number = sanitize_wallet_text(str(account["account_number"])) or "****"
        return {
            "wallet_id": wallet["id"],
            "funding_account": {"id": account["id"], "account_number": safe_account_number},
            "request": {"bank_account_id": account["id"], "amount": formatted},
            "display": {
                "operation": "Пополнение кошелька цифрового рубля",
                "from_account": safe_account_number,
                "to_wallet": masked_wallet,
                "amount": formatted,
                "currency": "RUB",
            },
        }

    def _prepare_withdraw(self, intent: DigitalIntent, client_id: str) -> dict[str, Any]:
        """Готовит вывод средств из кошелька на рублёвый банковский счёт."""
        if not self.service.capabilities.supports_withdraw:
            raise DigitalRejectedError("Адаптер не поддерживает вывод из кошелька цифрового рубля.")
        if intent.amount is None:
            raise DigitalClarification("Укажи сумму вывода в рублях.", {"missing_fields": ["amount"]})
        amount = validate_money(intent.amount, require_positive=True)
        wallet = self.wallet(client_id)
        if Decimal(wallet["balance"]) < amount:
            raise DigitalRejectedError("В кошельке цифрового рубля недостаточно доступных средств.")
        account = self.funding_account(client_id, intent.bank_account_id)
        formatted = format_money(amount)
        masked_wallet = mask_wallet_number(wallet.get("wallet_number"))
        safe_account_number = sanitize_wallet_text(str(account["account_number"])) or "****"
        return {
            "wallet_id": wallet["id"],
            "funding_account": {"id": account["id"], "account_number": safe_account_number},
            "request": {"bank_account_id": account["id"], "amount": formatted},
            "display": {
                "operation": "Вывод из кошелька цифрового рубля",
                "from_wallet": masked_wallet,
                "to_account": safe_account_number,
                "amount": formatted,
                "currency": "RUB",
            },
        }

    def _prepare_transfer(self, intent: DigitalIntent, client_id: str) -> dict[str, Any]:
        """Готовит обычный P2P перевод цифровых рублей."""
        if not self.service.capabilities.supports_transfer:
            raise DigitalRejectedError("Адаптер не поддерживает переводы цифровых рублей.")
        if intent.amount is None:
            raise DigitalClarification("Укажи сумму перевода в цифровых рублях.", {"missing_fields": ["amount"]})
        amount = validate_money(intent.amount, require_positive=True)
        wallet = self.wallet(client_id)
        if Decimal(wallet["balance"]) < amount:
            raise DigitalRejectedError("В кошельке цифрового рубля недостаточно доступных средств.")
        receiver = self.receiver_wallet(
            intent.receiver_identifier,
            creator_wallet_id=wallet["id"],
            client_id=client_id,
        )
        formatted = format_money(amount)
        masked_wallet = mask_wallet_number(wallet["wallet_number"])
        masked_receiver = mask_wallet_number(receiver["wallet_number"])
        return {
            "wallet_id": wallet["id"],
            "receiver": {
                "id": receiver["id"],
                "wallet_number": masked_receiver,
            },
            "request": {"to_wallet_id": receiver["id"], "amount": formatted},
            "display": {
                "operation": "Перевод цифровых рублей",
                "from_wallet": masked_wallet,
                "to_wallet_id": receiver["id"],
                "to_wallet": masked_receiver,
                "amount": formatted,
                "currency": "RUB",
            },
        }

    def _prepare_cancel_contract(self, intent: DigitalIntent, client_id: str) -> dict[str, Any]:
        """Готовит отмену активного смарт-контракта при разрешённой политике ``allow_cancel``."""
        if not self.service.capabilities.supports_cancel_contract:
            raise DigitalRejectedError("Адаптер не поддерживает отмену смарт-контрактов.")
        if intent.contract_id is None or not intent.contract_id.strip():
            raise DigitalClarification(
                "Укажи идентификатор смарт-контракта для отмены.",
                {"missing_fields": ["contract_id"]},
            )
        contract_id = validate_identifier(intent.contract_id, field_name="contract_id")
        wallet = self.wallet(client_id)
        contract = self.service.get_smart_contract(contract_id)
        if contract["creator_wallet_id"] != wallet["id"]:
            raise DigitalRejectedError("Смарт-контракт не принадлежит кошельку текущего клиента.")
        if contract["status"] != "active":
            raise DigitalRejectedError(f"Невозможно отменить смарт-контракт в статусе '{contract['status']}'.")
        if not contract.get("allow_cancel", True):
            raise DigitalRejectedError("Отмена данного смарт-контракта запрещена его условиями (allow_cancel=False).")
        safe_reason = sanitize_wallet_text(intent.reason)
        return {
            "wallet_id": wallet["id"],
            "contract_id": contract["id"],
            "receiver_wallet_id": contract["receiver_wallet_id"],
            "amount": contract["amount"],
            "contract_hash": contract.get("contract_hash"),
            "request": {"reason": safe_reason},
            "display": {
                "operation": "Отмена смарт-контракта цифрового рубля",
                "contract_id": contract["id"],
                "refunded_amount": contract["amount"],
                "currency": "RUB",
                "reason": safe_reason,
            },
        }

    def _prepare_smart_contract(
        self,
        intent: DigitalIntent,
        *,
        client_id: str,
        thread_id: str,
    ) -> tuple[dict[str, Any], str]:
        """Проходит шаги уточнения, поиска в каталоге, автора, компиляции и симуляции."""
        saved = self.store.get_dialog_context(thread_id, client_id) or {}
        merged = _merge_contract_context(saved, intent)

        if intent.accept_partial_adjustment and isinstance(saved.get("partial_proposed_adjustments"), dict):
            for key, value in saved["partial_proposed_adjustments"].items():
                merged[key] = value
            merged.pop("partial_proposed_adjustments", None)

        self.apply_context_receiver(
            saved,
            merged,
            incoming_receiver=intent.receiver_identifier,
            client_id=client_id,
        )

        amount_raw = merged.get("amount")
        amount: Decimal | None = None
        if amount_raw is not None:
            amount = validate_money(amount_raw, require_positive=True)

        tz_name = merged.get("timezone")
        if isinstance(tz_name, str) and tz_name.strip():
            tz_name = tz_name.strip()
            try:
                ZoneInfo(tz_name)
            except (ZoneInfoNotFoundError, ValueError):
                raise DigitalValidationError(
                    f"Неизвестный часовой пояс: {sanitize_log_text(tz_name)}."
                ) from None
        else:
            tz_name = None

        req_events = merged.get("required_events") or []
        scheduled_raw = merged.get("scheduled_at")
        expires_raw = merged.get("expires_at")
        scheduled_str = _normalize_iso_input(scheduled_raw, tz_name)
        expires_str = _normalize_iso_input(expires_raw, tz_name)

        missing: list[str] = []
        if amount is None:
            missing.append("amount")
        if not merged.get("resolved_receiver_wallet_id") and not merged.get("receiver_identifier"):
            missing.append("receiver_identifier")
        if tz_name is None:
            missing.append("timezone")
        if scheduled_str is None and (not req_events or scheduled_raw is not None):
            missing.append("scheduled_at")
        if expires_str is None and (req_events or expires_raw is not None):
            missing.append("expires_at")

        if missing:
            self.store.save_dialog_context(thread_id, client_id, merged)
            raise DigitalClarification(
                _format_missing_question(missing),
                {"missing_fields": missing, "collected": _public_collected(merged)},
            )

        assert amount is not None and tz_name is not None
        wallet = self.wallet(client_id)
        if Decimal(wallet["balance"]) < amount:
            raise DigitalRejectedError("В кошельке цифрового рубля недостаточно доступных средств для резервирования.")
        receiver_lookup_id = merged.get("resolved_receiver_wallet_id") or merged.get("receiver_identifier")
        receiver = self.receiver_wallet(
            receiver_lookup_id,
            creator_wallet_id=wallet["id"],
            client_id=client_id,
        )

        conditions = StructuredDealConditions(
            amount=format_money(amount),
            timezone=tz_name,
            scheduled_at=scheduled_str,
            expires_at=expires_str,
            required_events=list(req_events),
            trusted_oracles=list(merged.get("trusted_oracles") or []),
            event_oracles=dict(merged.get("event_oracles") or {}),
            on_execute=merged.get("on_execute") or "transfer_to_receiver",
            on_expire=merged.get("on_expire") or "refund_to_creator",
            allow_cancel=merged.get("allow_cancel"),
            condition_type=merged.get("condition_type"),
        )

        search_res = self.catalog.search(conditions, receiver_wallet_id=receiver["id"])
        if search_res.outcome == "catalog_error":
            raise _CatalogFailureBridge(search_res.error or search_res.message)

        if search_res.outcome == "partial_match":
            merged["partial_proposed_adjustments"] = dict(search_res.proposed_adjustments or {})
            self.store.save_dialog_context(thread_id, client_id, merged)
            assert search_res.template is not None
            next_step = (
                "Подтверди корректировку условий или уточни запрос."
                if search_res.proposed_adjustments
                else "Уточни условия сделки."
            )
            raise DigitalClarification(
                (
                    f"Шаблон «{search_res.template.title}» не покрывает все условия: "
                    f"{', '.join(search_res.uncovered_conditions)}. {next_step}"
                ),
                {
                    "catalog_outcome": "partial_match",
                    "template_id": search_res.template.template_id,
                    "template_version": search_res.template.version,
                    "uncovered_conditions": list(search_res.uncovered_conditions),
                    "proposed_adjustments": dict(search_res.proposed_adjustments or {}),
                },
            )

        if search_res.outcome == "exact_match":
            assert search_res.spec is not None
            spec = search_res.spec
            authored_by_model = False
        else:
            spec = self.author.author_contract(
                conditions,
                catalog_result=search_res,
                capabilities=ALLOWED_CONTRACT_CAPABILITIES,
            )
            authored_by_model = True

        now = self.clock()
        artifact = compile_and_simulate(
            spec,
            creator_wallet_id=wallet["id"],
            receiver_wallet_id=receiver["id"],
            capabilities=self.service.capabilities,
            now=now,
        )
        self.store.clear_dialog_context(thread_id, client_id)

        spec_dict = artifact.contract_spec_dict
        scheduled_iso = spec_dict["scheduled_at"]
        expires_iso = spec_dict["expires_at"]
        warnings: list[str] = []
        if artifact.simulation.cancel_warning is not None:
            warnings.append(artifact.simulation.cancel_warning)

        masked_wallet = mask_wallet_number(wallet["wallet_number"])
        masked_receiver = mask_wallet_number(receiver["wallet_number"])
        display = {
            "operation": "Создание смарт-контракта цифрового рубля",
            "template_id": artifact.spec.template_id,
            "template_version": artifact.spec.template_version,
            "catalog_outcome": search_res.outcome,
            "authored_by_model": authored_by_model,
            "from_wallet": masked_wallet,
            "to_wallet_id": receiver["id"],
            "to_wallet": masked_receiver,
            "reserved_amount": spec_dict["amount"],
            "currency": "RUB",
            "timezone": artifact.spec.timezone,
            "scheduled_at": scheduled_iso,
            "expires_at": expires_iso,
            "when_executes": _format_execution_rule(artifact.spec),
            "on_expire": _format_expire_rule(artifact.spec),
            "required_events": list(artifact.spec.required_events),
            "trusted_oracles": list(artifact.spec.trusted_oracles),
            "event_oracles": spec_dict["event_oracles"],
            "allow_cancel": artifact.spec.allow_cancel,
            "cancel_policy": (
                "Досрочная отмена разрешена с возвратом резерва."
                if artifact.spec.allow_cancel
                else "Запрещена: ручная отмена контракта после активации невозможна."
            ),
            "warnings": warnings,
            "contract_hash": artifact.contract_hash,
            "simulation": {
                "passed": artifact.simulation.passed,
                "summary": list(artifact.simulation.summary_lines),
                "scenarios": [
                    {
                        "name": sc.name,
                        "description": sc.description,
                        "outcome": sc.outcome,
                        "transfers": sc.transfers,
                        "passed": sc.passed,
                    }
                    for sc in artifact.simulation.scenarios
                ],
            },
        }

        request_body = {
            "receiver_wallet_id": receiver["id"],
            "amount": spec_dict["amount"],
            "condition_type": artifact.spec.condition_type,
            "contract_code": artifact.contract_code,
            "contract_spec": spec_dict,
            "contract_hash": artifact.contract_hash,
            "template_id": artifact.spec.template_id,
            "template_version": artifact.spec.template_version,
            "timezone": artifact.spec.timezone,
            "scheduled_at": scheduled_iso,
            "expires_at": expires_iso,
            "allow_cancel": artifact.spec.allow_cancel,
        }
        safe_receiver_ref = (
            merged.get("receiver_wallet_masked")
            or _safe_receiver_identifier(merged.get("receiver_identifier"), masked_wallet=masked_receiver)
            or receiver["id"]
        )
        details = {
            "wallet_id": wallet["id"],
            "receiver_identifier": safe_receiver_ref,
            "catalog_outcome": search_res.outcome,
            "authored_by_model": authored_by_model,
            "request": request_body,
            "display": display,
        }
        return details, artifact.contract_hash

    def recheck_before_send(self, action: str, details: dict[str, Any], client_id: str) -> dict[str, Any] | None:
        """Перепроверяет балансы, статусы участников и актуальность условий перед отправкой."""
        wallet = self.wallet(client_id)
        request = details.get("request")
        if not isinstance(request, dict):
            raise DigitalRejectedError("Реквизиты операции цифрового рубля повреждены.")
        try:
            return self._recheck_action(action, details, request, wallet, client_id)
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, DigitalRejectedError):
                raise
            raise DigitalRejectedError("Реквизиты операции цифрового рубля повреждены.") from None

    def _recheck_action(
        self,
        action: str,
        details: dict[str, Any],
        request: dict[str, Any],
        wallet: dict[str, Any],
        client_id: str,
    ) -> dict[str, Any] | None:
        """Выполняет предметную перепроверку конкретного действия перед отправкой."""
        if action == "fund":
            account = self.funding_account(client_id, request["bank_account_id"])
            if Decimal(account["balance"]) < Decimal(request["amount"]):
                raise DigitalRejectedError("На банковском счёте недостаточно средств для пополнения.")
            return None
        if action == "withdraw":
            if Decimal(wallet["balance"]) < Decimal(request["amount"]):
                raise DigitalRejectedError("В кошельке недостаточно средств для вывода.")
            self.funding_account(client_id, request["bank_account_id"])
            return None
        if action == "transfer":
            if Decimal(wallet["balance"]) < Decimal(request["amount"]):
                raise DigitalRejectedError("В кошельке недостаточно средств для перевода.")
            self.receiver_wallet(
                request["to_wallet_id"],
                creator_wallet_id=wallet["id"],
                client_id=client_id,
            )
            return None
        if action == "create_smart_contract":
            if Decimal(wallet["balance"]) < Decimal(request["amount"]):
                raise DigitalRejectedError("В кошельке недостаточно средств для заморозки под контракт.")
            self.receiver_wallet(
                request["receiver_wallet_id"],
                creator_wallet_id=wallet["id"],
                client_id=client_id,
            )
            spec = DeclarativeContractSpecBridge.from_request(request)
            now = self.clock()
            scheduled_iso = request.get("scheduled_at")
            expires_iso = request.get("expires_at")
            if expires_iso is not None and _parse_utc(expires_iso) <= now:
                raise DigitalRejectedError("Срок действия смарт-контракта истёк до отправки.")
            if scheduled_iso is not None and _parse_utc(scheduled_iso) <= now:
                raise DigitalRejectedError("Плановое время исполнения контракта уже прошло до активации.")
            assert spec is not None
            return None
        if action == "cancel_smart_contract":
            contract = self.service.get_smart_contract(details["contract_id"])
            if contract["creator_wallet_id"] != wallet["id"]:
                raise DigitalRejectedError("Смарт-контракт не принадлежит кошельку текущего клиента.")
            if contract["status"] != "active":
                raise DigitalRejectedError(f"Контракт больше не активен (статус: {contract['status']}).")
            if not contract.get("allow_cancel", True):
                raise DigitalRejectedError("Отмена данного смарт-контракта запрещена его условиями.")
            return None
        return None


class _CatalogFailureBridge(Exception):
    """Переносит диагностику ошибки каталога в статус ``digital_error`` без утечки пути."""


class DeclarativeContractSpecBridge:
    """Проверяет целостность сохранённой спецификации контракта перед отправкой."""

    @staticmethod
    def from_request(request: dict[str, Any]) -> dict[str, Any]:
        """Подтверждает наличие обязательных полей скомпилированного контракта."""
        if not isinstance(request.get("contract_spec"), dict) or not isinstance(request.get("contract_hash"), str):
            raise DigitalRejectedError("Черновик контракта повреждён и требует пересборки.")
        return request["contract_spec"]


def _parse_utc(raw: str) -> datetime:
    """Преобразует ISO-строку в UTC datetime."""
    parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _normalize_iso_input(raw: object, timezone: str | None) -> str | None:
    """Принимает полную ISO-дату и отклоняет неоднозначное местное время."""
    if not isinstance(raw, str):
        return None
    try:
        parsed = parse_contract_datetime(raw, timezone or "UTC")
    except ValueError:
        return None
    return parsed.isoformat() if parsed is not None else None


def _merge_contract_context(saved: dict[str, Any], intent: DigitalIntent) -> dict[str, Any]:
    """Объединяет ранее накопленные параметры диалога с новыми полями текущего намерения."""
    merged = {
        key: value
        for key, value in saved.items()
        if key != "partial_proposed_adjustments"
    }
    updates = {
        "amount": intent.amount,
        "receiver_identifier": intent.receiver_identifier,
        "condition_type": intent.condition_type,
        "timezone": intent.timezone,
        "scheduled_at": intent.scheduled_at,
        "expires_at": intent.expires_at,
        "required_events": intent.required_events,
        "trusted_oracles": intent.trusted_oracles,
        "event_oracles": intent.event_oracles,
        "on_execute": intent.on_execute,
        "on_expire": intent.on_expire,
        "allow_cancel": intent.allow_cancel,
    }
    for key, value in updates.items():
        if value is not None:
            merged[key] = value
    if intent.receiver_identifier is not None:
        is_saved_echo = (
            bool(saved.get("resolved_receiver_wallet_id"))
            and "*" in intent.receiver_identifier
            and intent.receiver_identifier
            in (saved.get("receiver_wallet_masked"), saved.get("receiver_identifier"))
        )
        if not is_saved_echo:
            merged.pop("resolved_receiver_wallet_id", None)
            merged.pop("receiver_wallet_masked", None)
    return merged


def _safe_receiver_identifier(value: object, *, masked_wallet: str | None = None) -> Any:
    """Маскирует цифровой 13–19-значный номер кошелька и сохраняет строковые идентификаторы."""
    if not isinstance(value, str):
        return value
    cleaned = value.strip()
    if not cleaned:
        return cleaned
    compact = _WALLET_SEPARATOR_PATTERN.sub("", cleaned)
    if compact.isascii() and (
        (compact.isdigit() and 13 <= len(compact) <= 19)
        or _MASKED_WALLET_PATTERN.fullmatch(compact) is not None
    ):
        return masked_wallet or mask_wallet_number(compact)
    return sanitize_wallet_text(cleaned) or ""


def _public_collected(merged: dict[str, Any]) -> dict[str, Any]:
    """Отбирает безопасные собранные поля для подсказки уточнения."""
    fields = (
        "amount",
        "receiver_identifier",
        "timezone",
        "scheduled_at",
        "expires_at",
        "required_events",
        "allow_cancel",
    )
    collected: dict[str, Any] = {}
    for key in fields:
        if merged.get(key) is None:
            continue
        if key == "receiver_identifier":
            collected[key] = _safe_receiver_identifier(merged[key])
        else:
            collected[key] = merged[key]
    return collected


def _format_missing_question(missing: list[str]) -> str:
    """Формирует ясный запрос недостающих параметров сделки на русском языке."""
    labels = {
        "amount": "сумму в цифровых рублях",
        "receiver_identifier": "получателя (идентификатор или номер кошелька)",
        "timezone": "часовой пояс (например, Europe/Moscow)",
        "scheduled_at": "точную дату и время исполнения (при переводе часов укажи смещение UTC)",
        "expires_at": "дату и время окончания контракта (при переводе часов укажи смещение UTC)",
    }
    parts = [labels.get(item, item) for item in missing]
    return f"Уточни, пожалуйста, недостающие параметры сделки: {', '.join(parts)}."


def _format_execution_rule(spec: Any) -> str:
    """Формирует понятное пользователю описание момента исполнения платежа."""
    tz = ZoneInfo(spec.timezone)
    parts: list[str] = []
    if spec.scheduled_at is not None:
        local_dt = spec.scheduled_at.astimezone(tz).isoformat()
        parts.append(f"после наступления {local_dt} ({spec.timezone})")
    if spec.required_events:
        events = ", ".join(spec.required_events)
        oracles = ", ".join(spec.trusted_oracles)
        parts.append(f"после подтверждения событий [{events}] от доверенных источников [{oracles}]")
    return " и ".join(parts) if parts else "по условиям контракта"


def _format_expire_rule(spec: Any) -> str:
    """Формирует описание последствий истечения срока действия контракта."""
    if spec.expires_at is None:
        return "Возврат средств при отмене до исполнения."
    local_dt = spec.expires_at.astimezone(ZoneInfo(spec.timezone)).isoformat()
    return f"Если условия не выполнены до {local_dt} ({spec.timezone}), резерв возвращается создателю."
