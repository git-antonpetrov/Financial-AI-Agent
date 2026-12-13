"""Предоставляет подсистему защиты персональных данных, секретов и криптографических привязок."""

from __future__ import annotations

from .classifier import PrivacyClassifier
from .context import DetectionContext, EmptyUserAttributeProvider, UserAttributeProvider
from .depersonalizer import Depersonalizer
from .detector import PrivacyDetector
from .engine import (
    ActivePrivacyContext,
    PrivacyEngine,
    get_active_privacy_context,
    validate_active_llm_egress,
)
from .errors import (
    PrivacyAuthSecretInputError,
    PrivacyBindingError,
    PrivacyEgressViolationError,
    PrivacyError,
    PrivacyKeyError,
    PrivacyStorageError,
)
from .models import (
    SAFE_PLACEHOLDERS,
    TOKEN_PATTERN_TEXT,
    TOKEN_REGEX,
    DepersonalizedResult,
    DetectedSpan,
    EntityCategory,
    EntityHandling,
    PrivacyDraftBinding,
    PrivacyPrincipal,
    PrivacyScope,
    TokenRecord,
    TrustZone,
)
from .personalizer import Personalizer
from .policies import (
    AMBIGUOUS_NUMBER_PLACEHOLDER,
    CATEGORY_TO_TAG,
    PARTIAL_MASK_PLACEHOLDERS,
    PAYMENT_STRUCTURED_FIELDS,
    PRESERVED_STRUCTURED_FIELDS,
    REDACTED_SECRET_PLACEHOLDER,
    TAG_TO_CATEGORY,
    UNTRUSTED_REF_PLACEHOLDER,
    redacted_placeholder_for_category,
    redacted_placeholder_for_span,
)
from .store import PrivacyKeyring, PrivacyStore, StateCipher
from .validator import (
    EgressValidator,
    PrivacyLogFilter,
    sanitize_exception_message,
    sanitize_log_text,
)

__all__ = [
    "AMBIGUOUS_NUMBER_PLACEHOLDER",
    "ActivePrivacyContext",
    "CATEGORY_TO_TAG",
    "DepersonalizedResult",
    "Depersonalizer",
    "DetectedSpan",
    "DetectionContext",
    "EgressValidator",
    "EmptyUserAttributeProvider",
    "EntityCategory",
    "EntityHandling",
    "PARTIAL_MASK_PLACEHOLDERS",
    "PAYMENT_STRUCTURED_FIELDS",
    "PRESERVED_STRUCTURED_FIELDS",
    "Personalizer",
    "PrivacyAuthSecretInputError",
    "PrivacyBindingError",
    "PrivacyClassifier",
    "PrivacyDetector",
    "PrivacyDraftBinding",
    "PrivacyEgressViolationError",
    "PrivacyEngine",
    "PrivacyError",
    "PrivacyKeyError",
    "PrivacyKeyring",
    "PrivacyLogFilter",
    "PrivacyPrincipal",
    "PrivacyScope",
    "PrivacyStorageError",
    "PrivacyStore",
    "REDACTED_SECRET_PLACEHOLDER",
    "SAFE_PLACEHOLDERS",
    "StateCipher",
    "TAG_TO_CATEGORY",
    "TOKEN_PATTERN_TEXT",
    "TOKEN_REGEX",
    "TokenRecord",
    "TrustZone",
    "UNTRUSTED_REF_PLACEHOLDER",
    "UserAttributeProvider",
    "get_active_privacy_context",
    "redacted_placeholder_for_category",
    "redacted_placeholder_for_span",
    "sanitize_exception_message",
    "sanitize_log_text",
    "validate_active_llm_egress",
]
