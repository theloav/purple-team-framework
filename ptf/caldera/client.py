from __future__ import annotations

import logging
from typing import Any

import httpx

from ptf.core.config import Settings
from ptf.core.models import AdversaryProfile

logger = logging.getLogger(__name__)


class CalderaClientError(Exception):
    pass


class CalderaClient:
    def __init__(self, settings: Settings) -> None:
        self.base_url = settings.caldera_url.rstrip("/")
        self.headers = {
            "KEY": settings.caldera_api_key,
            "Content-Type": "application/json",
        }
        self.client = httpx.AsyncClient(headers=self.headers, timeout=30)

    async def __aenter__(self) -> "CalderaClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.client.aclose()

    async def _get(self, path: str) -> Any:
        url = f"{self.base_url}{path}"
        resp = await self.client.get(url)
        resp.raise_for_status()
        return resp.json()

    async def _post(self, path: str, body: dict) -> Any:
        url = f"{self.base_url}{path}"
        resp = await self.client.post(url, json=body)
        resp.raise_for_status()
        return resp.json()

    async def _patch(self, path: str, body: dict) -> Any:
        url = f"{self.base_url}{path}"
        resp = await self.client.patch(url, json=body)
        resp.raise_for_status()
        return resp.json()

    async def _delete(self, path: str) -> None:
        url = f"{self.base_url}{path}"
        resp = await self.client.delete(url)
        resp.raise_for_status()

    async def health_check(self) -> bool:
        try:
            resp = await self.client.get(f"{self.base_url}/api/v2/health")
            return resp.status_code == 200
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError):
            return False

    async def get_adversaries(self) -> list[dict]:
        return await self._get("/api/v2/adversaries")

    async def get_abilities(self, technique_id: str | None = None) -> list[dict]:
        abilities: list[dict] = await self._get("/api/v2/abilities")
        if technique_id:
            abilities = [
                a for a in abilities
                if a.get("technique_id", "").upper() == technique_id.upper()
                or a.get("technique", {}).get("attack_id", "").upper() == technique_id.upper()
            ]
        return abilities

    async def find_ability_ids_for_techniques(self, technique_ids: list[str]) -> list[str]:
        all_abilities = await self._get("/api/v2/abilities")
        matched: list[str] = []
        seen: set[str] = set()
        for technique_id in technique_ids:
            tid_norm = technique_id.upper()
            for ab in all_abilities:
                ab_id = ab.get("ability_id", "")
                if ab_id in seen:
                    continue
                ab_technique = ab.get("technique_id", ab.get("technique", {}).get("attack_id", ""))
                if ab_technique.upper() == tid_norm:
                    matched.append(ab_id)
                    seen.add(ab_id)
                    break
        return matched

    async def create_adversary(self, name: str, techniques: list[str]) -> str:
        ability_ids = await self.find_ability_ids_for_techniques(techniques)
        body = {
            "name": name,
            "description": f"PTF generated adversary for {name}",
            "atomic_ordering": ability_ids,
        }
        resp = await self._post("/api/v2/adversaries", body)
        adversary_id: str = resp.get("adversary_id", resp.get("id", ""))
        if not adversary_id:
            raise CalderaClientError(f"Caldera did not return adversary_id: {resp}")
        return adversary_id

    async def get_agents(self) -> list[dict]:
        return await self._get("/api/v2/agents")

    async def create_operation(self, name: str, adversary_id: str, agent_group: str) -> str:
        body = {
            "name": name,
            "adversary": {"adversary_id": adversary_id},
            "group": agent_group,
            "auto_close": True,
            "state": "running",
            "planner": {"id": "aaa7c857-37a0-4c4a-85f7-4e9f7f30e31a"},  # sequential planner
        }
        resp = await self._post("/api/v2/operations", body)
        op_id: str = resp.get("id", "")
        if not op_id:
            raise CalderaClientError(f"Caldera did not return operation id: {resp}")
        return op_id

    async def get_operation(self, operation_id: str) -> dict:
        return await self._get(f"/api/v2/operations/{operation_id}")

    async def get_operation_links(self, operation_id: str) -> list[dict]:
        resp = await self._get(f"/api/v2/operations/{operation_id}/links")
        if isinstance(resp, list):
            return resp
        return resp.get("links", [])

    async def stop_operation(self, operation_id: str) -> None:
        await self._patch(f"/api/v2/operations/{operation_id}", {"state": "finished"})

    async def delete_operation(self, operation_id: str) -> None:
        await self._delete(f"/api/v2/operations/{operation_id}")

    async def upload_adversary_profile(self, profile: AdversaryProfile) -> str:
        technique_ids = profile.technique_ids()
        adversary_id = await self.create_adversary(profile.name, technique_ids)
        return adversary_id
