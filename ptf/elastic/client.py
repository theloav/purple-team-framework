from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

import httpx

from ptf.core.config import Settings

logger = logging.getLogger(__name__)


class ElasticClientError(Exception):
    pass


class ElasticClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.es_url = settings.elastic_url.rstrip("/")
        self.kibana_url = settings.elastic_kibana_url.rstrip("/")
        auth = (settings.elastic_username, settings.elastic_password)
        self.client = httpx.AsyncClient(auth=auth, timeout=30)
        self.kibana_headers = {
            "kbn-xsrf": "true",
            "Content-Type": "application/json",
        }

    async def __aenter__(self) -> "ElasticClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.client.aclose()

    async def health_check(self) -> bool:
        try:
            resp = await self.client.get(f"{self.es_url}/")
            return resp.status_code == 200
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError):
            return False

    async def get_alerts(
        self,
        since: datetime,
        technique_ids: list[str] | None = None,
    ) -> list[dict]:
        must: list[dict] = [
            {"range": {"@timestamp": {"gte": since.isoformat()}}}
        ]
        if technique_ids:
            should = [
                {"terms": {"kibana.alert.rule.tags": [tid]}}
                for tid in technique_ids
            ]
            must.append({"bool": {"should": should, "minimum_should_match": 1}})

        query = {
            "query": {"bool": {"must": must}},
            "size": 1000,
            "sort": [{"@timestamp": {"order": "desc"}}],
        }
        index = self.settings.elastic_alerts_index
        resp = await self.client.post(
            f"{self.es_url}/{index}/_search",
            json=query,
            headers={"Content-Type": "application/json"},
        )
        if resp.status_code in (400, 404):
            return []
        resp.raise_for_status()
        return resp.json().get("hits", {}).get("hits", [])

    async def get_alert_by_rule_name(self, rule_name: str, since: datetime) -> list[dict]:
        query = {
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": since.isoformat()}}},
                        {"match": {"kibana.alert.rule.name": rule_name}},
                    ]
                }
            },
            "size": 100,
        }
        index = self.settings.elastic_alerts_index
        resp = await self.client.post(
            f"{self.es_url}/{index}/_search",
            json=query,
            headers={"Content-Type": "application/json"},
        )
        if resp.status_code in (400, 404):
            return []
        resp.raise_for_status()
        return resp.json().get("hits", {}).get("hits", [])

    async def count_alerts_since(self, since: datetime) -> int:
        query = {
            "query": {
                "range": {"@timestamp": {"gte": since.isoformat()}}
            }
        }
        index = self.settings.elastic_alerts_index
        resp = await self.client.post(
            f"{self.es_url}/{index}/_count",
            json=query,
            headers={"Content-Type": "application/json"},
        )
        if resp.status_code in (400, 404):
            return 0
        resp.raise_for_status()
        return resp.json().get("count", 0)

    async def get_kibana_rules(self) -> list[dict]:
        resp = await self.client.get(
            f"{self.kibana_url}/api/detection_engine/rules/_find",
            headers=self.kibana_headers,
            params={"per_page": 1000},
        )
        if resp.status_code in (404, 503):
            return []
        resp.raise_for_status()
        return resp.json().get("data", [])

    async def load_rule_from_ndjson(self, ndjson_content: str) -> dict:
        import json
        rule_data = json.loads(ndjson_content.strip())
        # Remove read-only fields
        for field in ("id", "rule_id", "created_at", "updated_at", "created_by", "updated_by", "revision"):
            rule_data.pop(field, None)

        resp = await self.client.post(
            f"{self.kibana_url}/api/detection_engine/rules",
            json=rule_data,
            headers=self.kibana_headers,
        )
        if resp.status_code == 409:
            # Rule already exists — patch by rule_id
            existing_id = resp.json().get("rule_id", rule_data.get("rule_id", ""))
            patch_resp = await self.client.patch(
                f"{self.kibana_url}/api/detection_engine/rules",
                json={**rule_data, "rule_id": existing_id},
                headers=self.kibana_headers,
            )
            return patch_resp.json()
        resp.raise_for_status()
        return resp.json()

    async def enable_rule(self, rule_id: str) -> None:
        resp = await self.client.patch(
            f"{self.kibana_url}/api/detection_engine/rules",
            json={"rule_id": rule_id, "enabled": True},
            headers=self.kibana_headers,
        )
        resp.raise_for_status()

    async def delete_rule(self, rule_id: str) -> None:
        resp = await self.client.delete(
            f"{self.kibana_url}/api/detection_engine/rules",
            headers=self.kibana_headers,
            params={"rule_id": rule_id},
        )
        resp.raise_for_status()
