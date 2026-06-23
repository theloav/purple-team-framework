"""Tests for ElasticClient — all HTTP calls are mocked."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from ptf.core.config import Settings
from ptf.elastic.client import ElasticClient


@pytest.fixture
def settings() -> Settings:
    return Settings(
        elastic_url="http://localhost:9200",
        elastic_username="elastic",
        elastic_password="changeme",
        elastic_kibana_url="http://localhost:5601",
        elastic_alerts_index=".alerts-security.alerts-default",
    )


@pytest.mark.asyncio
async def test_health_check_on_200(settings: Settings) -> None:
    client = ElasticClient(settings)
    mock_resp = MagicMock()
    mock_resp.status_code = 200

    with patch.object(client.client, "get", new=AsyncMock(return_value=mock_resp)):
        result = await client.health_check()

    assert result is True
    await client.client.aclose()


@pytest.mark.asyncio
async def test_health_check_returns_false_on_error(settings: Settings) -> None:
    import httpx
    client = ElasticClient(settings)

    with patch.object(client.client, "get", new=AsyncMock(side_effect=httpx.ConnectError("refused"))):
        result = await client.health_check()

    assert result is False
    await client.client.aclose()


@pytest.mark.asyncio
async def test_get_alerts_builds_correct_query(settings: Settings) -> None:
    """Assert the ES query body has correct range filter and technique tag filter."""
    client = ElasticClient(settings)
    since = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    technique_ids = ["T1059.001", "T1003.001"]

    captured_body: dict = {}

    async def mock_post(url: str, **kwargs):
        nonlocal captured_body
        captured_body = kwargs.get("json", {})
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {"hits": {"hits": []}}
        return mock_resp

    with patch.object(client.client, "post", new=mock_post):
        results = await client.get_alerts(since=since, technique_ids=technique_ids)

    assert results == []
    # Verify range filter is present
    must_clauses = captured_body.get("query", {}).get("bool", {}).get("must", [])
    assert len(must_clauses) >= 1
    range_clause = must_clauses[0]
    assert "range" in range_clause
    assert "@timestamp" in range_clause["range"]
    assert range_clause["range"]["@timestamp"]["gte"] == since.isoformat()

    # Verify technique tag filter is present
    assert len(must_clauses) == 2
    tag_clause = must_clauses[1]
    assert "bool" in tag_clause
    should_clauses = tag_clause["bool"]["should"]
    assert len(should_clauses) == 2
    all_tags = [list(c["terms"].values())[0] for c in should_clauses]
    assert ["T1059.001"] in all_tags
    assert ["T1003.001"] in all_tags

    await client.client.aclose()


@pytest.mark.asyncio
async def test_load_rule_from_ndjson(settings: Settings) -> None:
    """Mock Kibana API; assert correct POST body is sent and rule_id is returned."""
    client = ElasticClient(settings)
    rule_ndjson = json.dumps({
        "name": "Test Rule",
        "rule_id": "test-rule-001",
        "description": "Test detection rule",
        "risk_score": 50,
        "severity": "medium",
        "type": "eql",
        "language": "eql",
        "query": "process where process.name == \"test.exe\"",
        "tags": ["T1059.001"],
        "enabled": True,
        "interval": "5m",
        "from": "now-6m",
        "max_signals": 100,
        "threat": [],
    })

    captured_body: dict = {}

    async def mock_post(url: str, **kwargs):
        nonlocal captured_body
        captured_body = kwargs.get("json", {})
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {"id": "elastic-internal-id", "rule_id": "test-rule-001", "name": "Test Rule"}
        return mock_resp

    with patch.object(client.client, "post", new=mock_post):
        result = await client.load_rule_from_ndjson(rule_ndjson)

    assert result["rule_id"] == "test-rule-001"
    assert captured_body["name"] == "Test Rule"
    assert captured_body["type"] == "eql"
    # Read-only fields should be stripped
    assert "id" not in captured_body
    assert "created_at" not in captured_body

    await client.client.aclose()


@pytest.mark.asyncio
async def test_count_alerts_returns_int(settings: Settings) -> None:
    client = ElasticClient(settings)
    since = datetime(2026, 1, 1, tzinfo=timezone.utc)

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = {"count": 42, "_shards": {"total": 1}}

    with patch.object(client.client, "post", new=AsyncMock(return_value=mock_resp)):
        count = await client.count_alerts_since(since)

    assert isinstance(count, int)
    assert count == 42
    await client.client.aclose()


@pytest.mark.asyncio
async def test_get_alerts_returns_empty_on_404(settings: Settings) -> None:
    """Should gracefully return empty list when alerts index doesn't exist."""
    client = ElasticClient(settings)
    since = datetime(2026, 1, 1, tzinfo=timezone.utc)

    mock_resp = MagicMock()
    mock_resp.status_code = 404
    mock_resp.raise_for_status = MagicMock()

    with patch.object(client.client, "post", new=AsyncMock(return_value=mock_resp)):
        result = await client.get_alerts(since=since)

    assert result == []
    await client.client.aclose()
