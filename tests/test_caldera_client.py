"""Tests for CalderaClient — all HTTP calls are mocked via pytest-mock."""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from ptf.caldera.client import CalderaClient, CalderaClientError
from ptf.caldera.operation_poller import OperationPoller, OperationTimeoutError
from ptf.core.config import Settings
from ptf.core.models import AdversaryProfile


@pytest.fixture
def settings() -> Settings:
    return Settings(
        caldera_url="http://localhost:8888",
        caldera_api_key="TESTKEY",
        caldera_poll_interval_seconds=1,
        caldera_operation_timeout_seconds=5,
    )


@pytest.fixture
def sample_profile() -> AdversaryProfile:
    return AdversaryProfile(
        name="Test Profile",
        description="Test",
        threat_actor="TestActor",
        techniques=[
            {"id": "T1059.001", "name": "PowerShell", "tactic": "execution", "caldera_ability_search": "powershell"},
            {"id": "T1003.001", "name": "LSASS", "tactic": "credential_access", "caldera_ability_search": "lsass"},
        ],
    )


@pytest.mark.asyncio
async def test_health_check_returns_true_on_200(settings: Settings) -> None:
    client = CalderaClient(settings)
    mock_resp = MagicMock()
    mock_resp.status_code = 200

    with patch.object(client.client, "get", new=AsyncMock(return_value=mock_resp)):
        result = await client.health_check()

    assert result is True
    await client.client.aclose()


@pytest.mark.asyncio
async def test_health_check_returns_false_on_connection_error(settings: Settings) -> None:
    client = CalderaClient(settings)

    with patch.object(client.client, "get", new=AsyncMock(side_effect=httpx.ConnectError("refused"))):
        result = await client.health_check()

    assert result is False
    await client.client.aclose()


@pytest.mark.asyncio
async def test_get_adversaries_returns_list(settings: Settings) -> None:
    client = CalderaClient(settings)
    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = [
        {"adversary_id": "abc123", "name": "APT29"},
        {"adversary_id": "def456", "name": "FIN7"},
    ]

    with patch.object(client.client, "get", new=AsyncMock(return_value=mock_resp)):
        result = await client.get_adversaries()

    assert isinstance(result, list)
    assert len(result) == 2
    assert result[0]["adversary_id"] == "abc123"
    await client.client.aclose()


@pytest.mark.asyncio
async def test_create_operation_returns_id(settings: Settings) -> None:
    client = CalderaClient(settings)

    # Mock get_abilities to return empty (no matching abilities)
    abilities_resp = MagicMock()
    abilities_resp.raise_for_status = MagicMock()
    abilities_resp.json.return_value = []

    op_resp = MagicMock()
    op_resp.raise_for_status = MagicMock()
    op_resp.json.return_value = {"id": "op-xyz-789"}

    with patch.object(client.client, "get", new=AsyncMock(return_value=abilities_resp)), \
         patch.object(client.client, "post", new=AsyncMock(return_value=op_resp)):
        op_id = await client.create_operation("TestOp", "adv-123", "red")

    assert op_id == "op-xyz-789"
    await client.client.aclose()


@pytest.mark.asyncio
async def test_get_operation_links_parses_correctly(settings: Settings) -> None:
    """Realistic Caldera links response with technique IDs and status codes."""
    client = CalderaClient(settings)
    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = [
        {
            "id": "link-001",
            "status": 0,  # success
            "ability": {
                "ability_id": "abil-001",
                "technique_id": "T1059.001",
                "technique_name": "PowerShell",
                "name": "PowerShell encoded command",
            },
            "output": "base64encodedresult",
        },
        {
            "id": "link-002",
            "status": 1,  # failed
            "ability": {
                "ability_id": "abil-002",
                "technique_id": "T1003.001",
                "technique_name": "LSASS Memory",
                "name": "Dump LSASS",
            },
            "output": "",
        },
    ]

    with patch.object(client.client, "get", new=AsyncMock(return_value=mock_resp)):
        links = await client.get_operation_links("op-123")

    assert len(links) == 2
    assert links[0]["status"] == 0
    assert links[0]["ability"]["technique_id"] == "T1059.001"
    assert links[1]["status"] == 1

    # Now test parsing via OperationPoller
    from ptf.caldera.operation_poller import OperationPoller
    poller = OperationPoller(client, settings)
    sample_prof = AdversaryProfile(
        name="Test", description="", threat_actor="Test",
        techniques=[
            {"id": "T1059.001", "name": "PowerShell", "tactic": "execution", "caldera_ability_search": "ps"},
            {"id": "T1003.001", "name": "LSASS", "tactic": "credential_access", "caldera_ability_search": "lsass"},
        ],
    )
    results = poller.parse_links_to_technique_results(links, sample_prof)
    assert len(results) == 2

    ps_result = next(r for r in results if r.technique_id == "T1059.001")
    lsass_result = next(r for r in results if r.technique_id == "T1003.001")

    assert ps_result.sim_status == "success"
    assert ps_result.simulated is True
    assert lsass_result.sim_status == "failed"
    assert lsass_result.simulated is True

    await client.client.aclose()


@pytest.mark.asyncio
async def test_operation_timeout_raises(settings: Settings) -> None:
    """OperationPoller times out when operation never finishes."""
    client = CalderaClient(settings)

    # Always returns "running" state
    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = {"state": "running", "id": "op-999"}

    links_resp = MagicMock()
    links_resp.raise_for_status = MagicMock()
    links_resp.json.return_value = []

    poller = OperationPoller(client, settings)

    with patch.object(client.client, "get", new=AsyncMock(return_value=mock_resp)):
        with pytest.raises(OperationTimeoutError):
            await poller.run_and_wait("op-999")

    await client.client.aclose()


@pytest.mark.asyncio
async def test_create_adversary_raises_on_missing_id(settings: Settings) -> None:
    """create_adversary raises CalderaClientError if no adversary_id returned."""
    client = CalderaClient(settings)

    abilities_resp = MagicMock()
    abilities_resp.raise_for_status = MagicMock()
    abilities_resp.json.return_value = []

    bad_resp = MagicMock()
    bad_resp.raise_for_status = MagicMock()
    bad_resp.json.return_value = {"error": "something went wrong"}  # no id

    with patch.object(client.client, "get", new=AsyncMock(return_value=abilities_resp)), \
         patch.object(client.client, "post", new=AsyncMock(return_value=bad_resp)):
        with pytest.raises(CalderaClientError):
            await client.create_adversary("BadAdv", ["T1059.001"])

    await client.client.aclose()
