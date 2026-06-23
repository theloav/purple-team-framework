from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

from rich.progress import BarColumn, Progress, TextColumn, TimeRemainingColumn

from ptf.core.config import Settings
from ptf.core.models import TechniqueResult

from .client import ElasticClient

logger = logging.getLogger(__name__)


class AlertPoller:
    def __init__(self, client: ElasticClient, settings: Settings) -> None:
        self.client = client
        self.settings = settings

    async def poll_for_technique(
        self, technique_id: str, since: datetime
    ) -> tuple[bool, str | None, str | None]:
        alerts = await self.client.get_alerts(since=since, technique_ids=[technique_id])
        if not alerts:
            return False, None, None
        best = alerts[0]
        source = best.get("_source", {})
        alert_id = best.get("_id")
        alert_name = (
            source.get("kibana.alert.rule.name")
            or source.get("signal", {}).get("rule", {}).get("name")
        )
        return True, alert_id, alert_name

    async def correlate_alerts_to_results(
        self,
        technique_results: list[TechniqueResult],
        operation_start: datetime,
        wait_seconds: int = 60,
    ) -> list[TechniqueResult]:
        await self.wait_for_alerts(wait_seconds)

        updated: list[TechniqueResult] = []
        simulated = [r for r in technique_results if r.simulated]

        with Progress(
            TextColumn("[bold yellow]Correlating alerts..."),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            transient=True,
        ) as progress:
            task = progress.add_task("alerts", total=len(simulated))
            for result in technique_results:
                if result.simulated:
                    fired, alert_id, alert_name = await self.poll_for_technique(
                        result.technique_id, operation_start
                    )
                    result = result.model_copy(update={
                        "detection_fired": fired,
                        "alert_id": alert_id,
                        "alert_name": alert_name,
                        "fired_at": datetime.now(tz=timezone.utc) if fired else None,
                        "gap": result.simulated and not fired,
                    })
                    progress.advance(task)
                updated.append(result)

        return updated

    async def wait_for_alerts(self, seconds: int) -> None:
        if seconds <= 0:
            return

        with Progress(
            TextColumn("[bold blue]Waiting for detections to process..."),
            BarColumn(),
            TimeRemainingColumn(),
            transient=True,
        ) as progress:
            task = progress.add_task("wait", total=seconds)
            for _ in range(seconds):
                await asyncio.sleep(1)
                progress.advance(task)
