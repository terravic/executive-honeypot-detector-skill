"""Core package initialization, path resolution, logging, and typed exceptions.

All file paths resolve relative to the skill root directory or configurable
environment variables so the skill runs cleanly across any agent harness without
hardcoded system paths.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
ENV_ASSETS_DIR = "HONEYPOT_SKILL_ASSETS_DIR"
ENV_LOG_LEVEL = "HONEYPOT_SKILL_LOG_LEVEL"


class SkillError(Exception):
    """Base exception for deterministic skill errors."""

    exit_code: int = 1


class TaxonomyError(SkillError):
    """Raised when declarative taxonomy or asset files are missing or invalid."""

    exit_code: int = 1


class ValidationError(SkillError):
    """Raised when user or caller input fails validation rules."""

    exit_code: int = 2


class SessionError(SkillError):
    """Raised when session state is missing, malformed, or cannot be loaded."""

    exit_code: int = 2


_VALID_LOG_LEVELS: dict[str, int] = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
}
VALID_LOG_LEVEL_CHOICES: tuple[str, ...] = tuple(_VALID_LOG_LEVELS.keys())


def utc_now() -> str:
    """Return current UTC timestamp in canonical ISO-8601 Z format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def emit_json(payload: dict[str, Any]) -> None:
    """Write a deterministic JSON object to stdout, rejecting NaN/Infinity."""
    sys.stdout.write(json.dumps(payload, indent=2, allow_nan=False) + "\n")


def emit_error(error_type: str, message: str) -> None:
    """Write a structured JSON error envelope to stderr."""
    sys.stderr.write(
        json.dumps(
            {
                "status": "error",
                "error_type": error_type,
                "message": message,
            },
            indent=2,
            allow_nan=False,
        )
        + "\n"
    )


def get_assets_dir(override: str | Path | None = None) -> Path:
    """Resolve the declarative assets directory path.

    Resolution order:
    1. Explicit function argument override.
    2. Environment variable HONEYPOT_SKILL_ASSETS_DIR.
    3. Default <project_root>/assets directory.
    """
    if override is not None:
        raw = str(override).strip()
        if not raw:
            raise ValidationError("--assets-dir override must not be empty.")
        source = "--assets-dir"
    elif ENV_ASSETS_DIR in os.environ:
        raw = os.environ[ENV_ASSETS_DIR].strip()
        if not raw:
            raise ValidationError(
                f"Environment variable {ENV_ASSETS_DIR} is set but empty."
            )
        source = ENV_ASSETS_DIR
    else:
        return (PROJECT_ROOT / "assets").resolve()

    if "\x00" in raw:
        raise ValidationError(f"Assets directory path from {source} contains illegal null bytes.")
    try:
        return Path(raw).expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValidationError(
            f"Invalid assets directory path from {source} ({raw!r}): {exc}"
        ) from exc


def configure_logging(level_override: str | None = None) -> logging.Logger:
    """Configure package logging to stderr so stdout remains clean JSON."""
    if level_override is not None:
        raw_level = level_override.strip().upper()
        source = "--log-level"
    elif ENV_LOG_LEVEL in os.environ:
        raw_level = os.environ[ENV_LOG_LEVEL].strip().upper()
        source = ENV_LOG_LEVEL
    else:
        raw_level = "WARNING"
        source = "default"

    if raw_level not in _VALID_LOG_LEVELS:
        raise ValidationError(
            f"Invalid log level {raw_level!r} from {source}; "
            f"expected one of {sorted(_VALID_LOG_LEVELS)}."
        )
    numeric_level = _VALID_LOG_LEVELS[raw_level]

    logger = logging.getLogger("honeypot_skill")
    logger.setLevel(numeric_level)
    if not logger.handlers:
        handler = logging.StreamHandler(stream=sys.stderr)
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        logger.addHandler(handler)
    else:
        for handler in logger.handlers:
            handler.setLevel(numeric_level)
    logger.propagate = False
    return logger
