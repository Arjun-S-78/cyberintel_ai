from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration comes from environment variables. No secrets in code."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://cyberintel:cyberintel@localhost:5432/cyberintel"
    qdrant_url: str = "http://localhost:6333"

    jwt_secret: SecretStr | None = None
    jwt_expire_minutes: int = 60

    llm_api_key: SecretStr | None = None
    llm_api_base_url: str = "https://api.openai.com/v1"
    llm_model: str | None = None
    nvd_api_key: SecretStr | None = None

    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    embedding_provider: str = "auto"  # auto | sentence_transformers | local_hash
    embedding_dim: int = 384
    reranker_model: str = "cross-encoder/ms-marco-MiniLM-L-6-v2"
    reranker_provider: str = "auto"  # auto | cross_encoder | heuristic

    qdrant_collection: str = "cyberintel_chunks"
    chunk_size_chars: int = 900
    chunk_overlap_chars: int = 150

    require_auth: bool = False
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"
    realtime_poll_seconds: int = 0

    data_dir: str = "./data"
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    kev_feed_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    attack_stix_url: str = (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
        "enterprise-attack/enterprise-attack.json"
    )
    ingestion_http_timeout_seconds: float = 60.0
    ingestion_retry_backoff_seconds: float = 2.0
    nvd_results_per_page: int = 2000


@lru_cache
def get_settings() -> Settings:
    return Settings()
