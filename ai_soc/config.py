"""Environment configuration, with separate sample/live storage by default."""
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import os

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator

ROOT = Path(__file__).resolve().parents[1]


class Settings(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)
    data_source: Literal["sample", "file", "indexer"] = "sample"
    analysis_mode: Literal["demo_rules", "ollama", "agent"] = "demo_rules"
    db_path: Path = ROOT / "var/soc_sample.db"
    sample_path: Path = ROOT / "data/sample_alerts.jsonl"
    alerts_path: Path | None = None
    report_dir: Path = ROOT / "var/reports/sample"
    timezone: str = "Asia/Seoul"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen3:8b"
    request_timeout: float = Field(default=60, ge=1, le=600)
    wazuh_url: str = ""
    wazuh_username: str = Field(default="", repr=False)
    wazuh_password: str = Field(default="", repr=False)
    wazuh_index: str = "wazuh-alerts-*"
    wazuh_verify_tls: bool = True
    wazuh_ca_bundle: str = ""
    wazuh_page_size: int = Field(default=500, ge=1, le=5000)
    wazuh_max_pages: int = Field(default=200, ge=1, le=10000)
    abuseipdb_api_key: str = Field(default="", repr=False)
    poll_seconds: int = Field(default=30, ge=5, le=86400)
    multi_agent_enabled: bool = True
    # Applies to the shared Ollama request gate across workers and manual analysis.
    max_concurrent_llm_requests: int = Field(default=1, ge=1, le=1)
    worker_max_attempts: int = Field(default=3, ge=1, le=5)
    threat_analysis_model: str = ""
    false_positive_review_model: str = ""

    @field_validator("ollama_base_url", "wazuh_url")
    @classmethod
    def validate_endpoint(cls, value: str) -> str:
        if not value:
            return value
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("Endpoint must be an http(s) URL")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("Use dedicated environment variables for credentials")
        return value.rstrip("/")

    @field_validator("timezone")
    @classmethod
    def validate_timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError("Unknown IANA timezone") from None
        return value


def get_settings() -> Settings:
    load_dotenv(ROOT / ".env", override=False)
    data = {}
    for name in Settings.model_fields:
        value = os.environ.get(name.upper())
        if value is not None and value != "":
            data[name] = value
    source = data.get("data_source", "sample")
    bucket = "sample" if source == "sample" else "live"
    data.setdefault("db_path", ROOT / f"var/soc_{bucket}.db")
    data.setdefault("report_dir", ROOT / "var/reports" / bucket)
    for name in ("db_path", "report_dir", "sample_path", "alerts_path"):
        if name in data:
            path = Path(data[name])
            data[name] = path if path.is_absolute() else ROOT / path
    return Settings(**data)
