from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from ptf.core.config import Settings
from ptf.core.models import AdversaryProfile, TechniqueResult

from .client import CalderaClient

logger = logging.getLogger(__name__)

# Caldera link status codes
_STATUS_SUCCESS = 0
_STATUS_FAILED = 1
_STATUS_TIMEOUT = 124


class OperationTimeoutError(Exception):
    pass


class OperationPoller:
    def __init__(self, client: CalderaClient, settings: Settings) -> None:
        self.client = client
        self.settings = settings

    async def run_and_wait(self, operation_id: str) -> list[dict]:
        timeout = self.settings.caldera_operation_timeout_seconds
        poll_interval = self.settings.caldera_poll_interval_seconds
        elapsed = 0

        with Progress(
            SpinnerColumn(),
            TextColumn("[bold cyan]Running Caldera operation..."),
            BarColumn(),
            TextColumn("{task.description}"),
            TimeElapsedColumn(),
            transient=True,
        ) as progress:
            task = progress.add_task("Polling", total=timeout)

            while elapsed < timeout:
                op = await self.client.get_operation(operation_id)
                state = op.get("state", "")
                progress.update(task, completed=elapsed, description=f"state={state}")

                if state in ("finished", "complete", "out_of_time"):
                    break

                await asyncio.sleep(poll_interval)
                elapsed += poll_interval
            else:
                raise OperationTimeoutError(
                    f"Operation {operation_id} did not finish within {timeout}s"
                )

        return await self.client.get_operation_links(operation_id)

    def parse_links_to_technique_results(
        self, links: list[dict], profile: AdversaryProfile
    ) -> list[TechniqueResult]:
        # Build a map: technique_id -> best link
        link_map: dict[str, dict] = {}
        for link in links:
            ability = link.get("ability", {})
            tid = ability.get("technique_id", ability.get("technique", {}).get("attack_id", ""))
            if not tid:
                continue
            tid = tid.upper()
            existing = link_map.get(tid)
            # Prefer success status over failure
            if existing is None or link.get("status", 1) == _STATUS_SUCCESS:
                link_map[tid] = link

        results: list[TechniqueResult] = []
        for tech in profile.techniques:
            tid = tech["id"].upper()
            link = link_map.get(tid)
            if link is not None:
                status_code = link.get("status", 1)
                if status_code == _STATUS_SUCCESS:
                    sim_status = "success"
                elif status_code == _STATUS_TIMEOUT:
                    sim_status = "timeout"
                else:
                    sim_status = "failed"
                simulated = True
            else:
                sim_status = "not_run"
                simulated = False

            result = TechniqueResult(
                technique_id=tech["id"],
                technique_name=tech.get("name", ""),
                tactic=tech.get("tactic", "unknown"),
                simulated=simulated,
                sim_status=sim_status,
                detection_fired=False,
            )
            results.append(result)

        return results
