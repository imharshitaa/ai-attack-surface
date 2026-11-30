"""Stable deterministic IDs so repeated scans/operations upsert instead of duplicate."""

import hashlib
import uuid


def stable_id(*parts: str) -> str:
    key = "|".join(p or "" for p in parts)
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def random_id() -> str:
    return uuid.uuid4().hex
