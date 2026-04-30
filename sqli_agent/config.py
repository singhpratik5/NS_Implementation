"""
Configuration management for the SQLi Agent.
Loads settings from environment variables and .env file.
"""

import os
from pathlib import Path
from typing import Literal, Optional
from pydantic_settings import BaseSettings
from pydantic import Field, model_validator


# Compute base directory at module level
BASE_DIR = Path(__file__).parent.parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # API Keys
    google_api_key: str = Field(default="", alias="GOOGLE_API_KEY")
    groq_api_key: str = Field(default="", alias="GROQ_API_KEY")
    openrouter_api_key: str = Field(default="", alias="OPENROUTER_API_KEY")

    # Target Configuration
    target_url: str = Field(default="http://localhost:8080/DVWA/", alias="TARGET_URL")
    dvwa_username: str = Field(default="admin", alias="DVWA_USERNAME")
    dvwa_password: str = Field(default="password", alias="DVWA_PASSWORD")

    # LLM Configuration
    llm_provider: Literal["gemini", "groq", "openrouter", "auto"] = Field(default="auto", alias="LLM_PROVIDER")

    # Model names
    gemini_model: str = "gemini-2.0-flash"
    groq_model: str = "llama-3.3-70b-versatile"
    openrouter_model: str = "deepseek/deepseek-r1:free"

    # Agent Configuration
    max_payloads: int = 20
    payload_timeout: int = 30  # seconds
    max_retries: int = 3

    # Debug
    debug: bool = Field(default=False, alias="DEBUG")

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "extra": "ignore",
    }

    @property
    def base_dir(self) -> Path:
        """Get base directory."""
        return BASE_DIR

    @property
    def reports_dir(self) -> Path:
        """Get reports directory."""
        reports = BASE_DIR / "reports"
        reports.mkdir(parents=True, exist_ok=True)
        return reports

    @property
    def payloads_file(self) -> Path:
        """Get payloads file path."""
        return BASE_DIR / "sqli_agent" / "payloads" / "sqli_payloads.json"

    def validate_api_keys(self) -> dict:
        """Check which API keys are configured."""
        return {
            "gemini": bool(self.google_api_key and self.google_api_key != "your_google_api_key_here"),
            "groq": bool(self.groq_api_key and self.groq_api_key != "your_groq_api_key_here"),
            "openrouter": bool(self.openrouter_api_key and self.openrouter_api_key != "your_openrouter_api_key_here"),
        }

    def get_available_provider(self) -> str:
        """Get the first available LLM provider based on API keys."""
        keys = self.validate_api_keys()

        if self.llm_provider == "auto":
            # Prefer open-source model APIs first when available.
            if keys["openrouter"]:
                return "openrouter"
            elif keys["gemini"]:
                return "gemini"
            elif keys["groq"]:
                return "groq"
            else:
                raise ValueError("No API keys configured. Please set OPENROUTER_API_KEY, GOOGLE_API_KEY, or GROQ_API_KEY in .env")

        if self.llm_provider == "gemini" and not keys["gemini"]:
            raise ValueError("Gemini selected but GOOGLE_API_KEY not configured")

        if self.llm_provider == "groq" and not keys["groq"]:
            raise ValueError("Groq selected but GROQ_API_KEY not configured")

        if self.llm_provider == "openrouter" and not keys["openrouter"]:
            raise ValueError("OpenRouter selected but OPENROUTER_API_KEY not configured")

        return self.llm_provider


# Global settings instance
settings = Settings()
