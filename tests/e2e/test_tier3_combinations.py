"""
tests/e2e/test_tier3_combinations.py
Tier 3: Cross-Feature Interactions and Integration Combinations.
Tests the interplay across PKI, Ingress, Auth, RBAC, Smart Contracts, and Audit Logging.
"""

import asyncio
import json
from datetime import UTC, datetime
from decimal import Decimal
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from src.admin.servers.shared.db.audit import (
    GENESIS_HASH,
    compute_audit_hash,
    format_audit_timestamp,
    verify_audit_chain,
)
from src.admin.servers.app.security.rbac import Permission, Role
from src.admin.servers.app.security import (
    CurrentUser,
    create_access_token,
    decode_access_token,
    parse_mtls_client_certificate,
    require_permission,
    require_role,
)
from src.agent_runtime.agents.digital_ruble.smart_contracts.context import ContractContext
from src.agent_runtime.agents.digital_ruble.smart_contracts.sandbox import SmartContractSandbox


# -----------------------------------------------------------------------------
# 1. Auth JWT + Proxy Secret + RBAC Permission Matrix Combination
# -----------------------------------------------------------------------------
def test_auth_jwt_proxy_secret_and_rbac_matrix():
    """
    Tier 3 Combination: Ingress Proxy Secret + RS256 JWT + RBAC Authorization.
    Verifies that requests passing mTLS proxy validation enforce strict role permissions.
    """
    # 1. Ingress Proxy Secret validation
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/services/restart",
        "headers": [
            (b"x-proxy-secret", b"test-e2e-proxy-secret-token-32b!"),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=admin-workstation.internal"),
        ],
    }
    req = Request(scope)
    mtls_meta = parse_mtls_client_certificate(req)
    assert mtls_meta["verified"] is True
    assert mtls_meta["common_name"] == "admin-workstation.internal"

    # 2. Superadmin JWT Token & Permission Check
    admin_token = create_access_token(data={"sub": "admin"}, role=Role.SUPERADMIN.value)
    admin_payload = decode_access_token(admin_token)
    admin_user = CurrentUser(
        username=admin_payload["sub"],
        role=Role(admin_payload["role"]),
        permissions={Permission(p) for p in admin_payload.get("permissions", [])},
    )

    admin_checker = require_role("superadmin")
    perm_checker = require_permission("security:manage")

    async def _test_admin():
        # Superadmin passes both role and permission checks
        res_role = await admin_checker(user=admin_user)
        assert res_role.username == "admin"
        res_perm = await perm_checker(user=admin_user)
        assert res_perm.username == "admin"

    asyncio.run(_test_admin())

    # 3. Auditor JWT Token attempting write action -> Must be forbidden (HTTP 403)
    auditor_token = create_access_token(data={"sub": "compliance_auditor"}, role=Role.AUDITOR.value)
    auditor_payload = decode_access_token(auditor_token)
    auditor_user = CurrentUser(
        username=auditor_payload["sub"],
        role=Role(auditor_payload["role"]),
        permissions={Permission(p) for p in auditor_payload.get("permissions", [])},
    )

    async def _test_auditor():
        with pytest.raises(HTTPException) as exc_role:
            await admin_checker(user=auditor_user)
        assert exc_role.value.status_code == 403

        with pytest.raises(HTTPException) as exc_perm:
            await perm_checker(user=auditor_user)
        assert exc_perm.value.status_code == 403

        # Auditor successfully passes read-only audit permission check
        audit_read_checker = require_permission("audit:read")
        res_audit = await audit_read_checker(user=auditor_user)
        assert res_audit.username == "compliance_auditor"

    asyncio.run(_test_auditor())



# -----------------------------------------------------------------------------
# 4. Smart Contract Execution & Tamper-Evident Audit Pipeline Combination
# -----------------------------------------------------------------------------
def test_smart_contract_and_tamper_evident_audit_pipeline():
    """
    Tier 3 Combination: Smart Contract Execution + Audit Hash Chain Generation.
    Executes a DSL smart contract and records the resulting state transition in the cryptographic audit chain.
    """
    contract_code = """
def execute(ctx):
    if ctx.get_condition_status() == 'fulfilled':
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
        return True
    return False
"""
    ctx = ContractContext(
        contract_id="contract_cross_audit_1",
        creator_id="wallet_escrow_alice",
        receiver_id="wallet_escrow_bob",
        amount=Decimal("1200.00"),
        condition_status="fulfilled",
    )

    success, is_completed, transfers, error = SmartContractSandbox.execute_contract(contract_code, ctx)
    assert success is True
    assert is_completed is True
    assert len(transfers) == 1
    assert transfers[0]["amount"] == Decimal("1200.00")

    # Record execution event into cryptographic audit log
    async def _test_audit():
        ts = datetime(2026, 10, 21, 14, 30, 0, tzinfo=UTC)
        ts_str = format_audit_timestamp(ts)
        event_details = json.dumps({
            "contract_id": ctx.contract_id,
            "transfers": [
                {"from": t["from"], "to": t["to"], "amount": str(t["amount"])}
                for t in transfers
            ],
        })

        rec_hash = compute_audit_hash(
            timestamp_str=ts_str,
            actor="smart_contract_engine",
            actor_ip="127.0.0.1",
            action="execute_contract",
            resource=ctx.contract_id,
            status="SUCCESS",
            details=event_details,
            prev_hash=GENESIS_HASH,
        )

        entry = MagicMock(
            id=101,
            timestamp=ts,
            actor="smart_contract_engine",
            actor_ip="127.0.0.1",
            action="execute_contract",
            resource=ctx.contract_id,
            status="SUCCESS",
            details=event_details,
            prev_hash=GENESIS_HASH,
            record_hash=rec_hash,
        )

        session = AsyncMock()
        res_mock = MagicMock()
        res_mock.scalars.return_value.all.return_value = [entry]
        session.execute = AsyncMock(return_value=res_mock)

        # Verify audit log integrity
        verification = await verify_audit_chain(session)
        assert verification["is_valid"] is True
        assert verification["total_records"] == 1
        assert verification["broken_record_id"] is None

    asyncio.run(_test_audit())
