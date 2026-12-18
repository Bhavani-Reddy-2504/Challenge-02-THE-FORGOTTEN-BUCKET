"""Application configuration loaded strictly from environment variables."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from functools import lru_cache


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings:
    """Runtime settings for The Forgotten Bucket backend."""

    def __init__(self) -> None:
        self.app_name: str = "THE FORGOTTEN BUCKET"
        self.flag_prefix: str = os.getenv("FLAG_PREFIX", "BREACH").strip() or "BREACH"
        flag_mode = os.getenv("FLAG_MODE", "per_instance").strip().lower()
        self.flag_mode: str = flag_mode if flag_mode in {"per_instance", "per_session"} else "per_instance"
        self.challenge_flag: str = os.getenv("CHALLENGE_FLAG", "").strip()

        # Ephemeral or configured secret for HMAC tokens, cursors, and dynamic flag derivation
        self.hmac_secret: str = os.getenv("HMAC_SECRET", "").strip() or secrets.token_hex(32)
        self.instance_secret: str = os.getenv("INSTANCE_SECRET", "").strip() or self.hmac_secret

        default_evidence = BASE_DIR / "data" / "evidence.db"
        self.evidence_db_path: Path = Path(os.getenv("EVIDENCE_DB_PATH", str(default_evidence)))
        default_state = Path(os.getenv("TMPDIR", "/tmp")) / "pelagic_state.db"
        if os.name == "nt" and not os.getenv("STATE_DB_PATH"):
            default_state = BASE_DIR / "data" / "state.db"
        self.state_db_path: Path = Path(os.getenv("STATE_DB_PATH", str(default_state)))

        self.artifact_dir: Path = Path(os.getenv("ARTIFACT_DIR", str(BASE_DIR / "data" / "artifacts")))

        # Rate-limiting & anti-scraping parameters
        self.max_page_size: int = 20
        self.rate_limit_requests: int = int(os.getenv("RATE_LIMIT_REQUESTS", "45"))
        self.rate_limit_window_sec: int = int(os.getenv("RATE_LIMIT_WINDOW_SEC", "30"))
        self.query_rate_limit_requests: int = int(os.getenv("QUERY_RATE_LIMIT_REQUESTS", "15"))
        self.query_rate_limit_window_sec: int = int(os.getenv("QUERY_RATE_LIMIT_WINDOW_SEC", "30"))
        self.reset_cooldown_sec: int = int(os.getenv("RESET_COOLDOWN_SEC", "30"))
        self.session_ttl_sec: int = int(os.getenv("SESSION_TTL_SEC", "86400"))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached singleton Settings instance."""
    return Settings()
