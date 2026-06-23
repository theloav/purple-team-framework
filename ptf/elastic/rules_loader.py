from __future__ import annotations

import json
import logging
from pathlib import Path

from rich.console import Console

from ptf.core.config import Settings

from .client import ElasticClient

logger = logging.getLogger(__name__)
console = Console()


def _extract_technique_id_from_rule(rule: dict) -> str | None:
    for tag in rule.get("tags", []):
        if tag.startswith("T") and (tag[1:].isdigit() or (len(tag) > 5 and "." in tag)):
            return tag
    # Try threat mapping
    for threat in rule.get("threat", []):
        for technique in threat.get("technique", []):
            for sub in technique.get("subtechnique", []):
                return sub.get("id")
            return technique.get("id")
    return None


class RulesLoader:
    def __init__(self, client: ElasticClient) -> None:
        self.client = client

    async def load_all_rules(self, rules_dir: str) -> dict[str, str]:
        """Walk rules_dir, load every .ndjson into Elastic. Returns technique_id -> rule_id."""
        results: dict[str, str] = {}
        ndjson_files = list(Path(rules_dir).rglob("*.ndjson"))

        for fpath in sorted(ndjson_files):
            try:
                rule_id = await self.load_rule_file(str(fpath))
                content = fpath.read_text()
                rule_data = json.loads(content.strip())
                tid = _extract_technique_id_from_rule(rule_data)
                if tid:
                    results[tid] = rule_id
                console.print(f"  [green]✓[/green] Loaded: {fpath.name} (rule_id={rule_id})")
            except Exception as e:
                console.print(f"  [red]✗[/red] Failed: {fpath.name}: {e}")

        return results

    async def load_rule_file(self, path: str) -> str:
        content = Path(path).read_text()
        resp = await self.client.load_rule_from_ndjson(content)
        rule_id: str = resp.get("rule_id", resp.get("id", ""))
        if rule_id:
            try:
                await self.client.enable_rule(rule_id)
            except Exception:
                pass
        return rule_id

    async def get_loaded_rules(self) -> dict[str, str]:
        rules = await self.client.get_kibana_rules()
        result: dict[str, str] = {}
        for rule in rules:
            tid = _extract_technique_id_from_rule(rule)
            if tid:
                result[tid] = rule.get("rule_id", rule.get("id", ""))
        return result

    async def sync_rules(self, rules_dir: str) -> dict:
        existing = await self.get_loaded_rules()
        ndjson_files = list(Path(rules_dir).rglob("*.ndjson"))
        loaded = 0
        skipped = 0
        failed = 0

        for fpath in sorted(ndjson_files):
            content = fpath.read_text()
            rule_data = json.loads(content.strip())
            tid = _extract_technique_id_from_rule(rule_data)
            if tid and tid in existing:
                skipped += 1
                continue
            try:
                await self.load_rule_file(str(fpath))
                loaded += 1
            except Exception as e:
                logger.warning(f"Failed to sync {fpath}: {e}")
                failed += 1

        return {"loaded": loaded, "skipped": skipped, "failed": failed}
