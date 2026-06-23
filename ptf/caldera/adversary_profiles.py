from __future__ import annotations

import os
from pathlib import Path

import yaml

from ptf.core.models import AdversaryProfile


class AdversaryProfileLoader:
    def load_from_file(self, path: str) -> AdversaryProfile:
        with open(path) as f:
            data = yaml.safe_load(f)
        return AdversaryProfile(
            name=data["name"],
            description=data.get("description", ""),
            threat_actor=data.get("threat_actor", "Unknown"),
            techniques=data.get("techniques", []),
            caldera_profile_id=data.get("caldera_profile_id"),
        )

    def load_all(self, profiles_dir: str) -> list[AdversaryProfile]:
        profiles: list[AdversaryProfile] = []
        for fname in sorted(Path(profiles_dir).glob("*.yml")):
            try:
                profiles.append(self.load_from_file(str(fname)))
            except Exception as e:
                import logging
                logging.getLogger(__name__).warning(f"Failed to load {fname}: {e}")
        return profiles

    def load_by_name(self, profiles_dir: str, name: str) -> AdversaryProfile | None:
        for profile in self.load_all(profiles_dir):
            slug = profile.name.lower().replace(" ", "_").replace("-", "_")
            file_slug = name.lower().replace(" ", "_").replace("-", "_")
            if slug == file_slug or profile.threat_actor.lower() == name.lower():
                return profile
            # Also match by filename stem
        # Try filename match
        for fname in Path(profiles_dir).glob("*.yml"):
            if fname.stem.lower() == name.lower():
                return self.load_from_file(str(fname))
        return None

    def list_available(self, profiles_dir: str) -> list[str]:
        return [p.stem for p in sorted(Path(profiles_dir).glob("*.yml"))]
