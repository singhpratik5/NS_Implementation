"""
LLM Provider Factory
====================

Initializes and manages LLM providers (Google Gemini, Groq, OpenRouter).
Supports automatic fallback if primary provider fails.
"""

from typing import Optional
from langchain_core.language_models.chat_models import BaseChatModel
from tenacity import retry, stop_after_attempt, wait_exponential

from sqli_agent.config import settings


def get_gemini_llm(temperature: float = 0.1) -> BaseChatModel:
    """Initialize Google Gemini LLM."""
    from langchain_google_genai import ChatGoogleGenerativeAI

    return ChatGoogleGenerativeAI(
        model=settings.gemini_model,
        google_api_key=settings.google_api_key,
        temperature=temperature,
        convert_system_message_to_human=True,
    )


def get_groq_llm(temperature: float = 0.1) -> BaseChatModel:
    """Initialize Groq LLM (Llama 3.3)."""
    from langchain_groq import ChatGroq

    return ChatGroq(
        model=settings.groq_model,
        groq_api_key=settings.groq_api_key,
        temperature=temperature,
    )


def get_openrouter_llm(temperature: float = 0.1) -> BaseChatModel:
    """Initialize OpenRouter-backed chat model (typically open-source models)."""
    try:
        from langchain_openai import ChatOpenAI
    except ImportError as exc:
        raise ImportError(
            "OpenRouter provider requires langchain-openai. Install it with: pip install langchain-openai"
        ) from exc

    return ChatOpenAI(
        model=settings.openrouter_model,
        api_key=settings.openrouter_api_key,
        base_url="https://openrouter.ai/api/v1",
        temperature=temperature,
    )


def get_llm(
    provider: Optional[str] = None,
    temperature: float = 0.1,
    with_fallback: bool = True
) -> BaseChatModel:
    """
    Get LLM instance based on provider preference.

    Args:
        provider: 'gemini', 'groq', or None (uses settings)
        temperature: LLM temperature (0.0-1.0)
        with_fallback: If True, adds fallback provider

    Returns:
        Configured LLM instance
    """
    if provider is None:
        provider = settings.get_available_provider()

    # Get primary LLM
    if provider == "gemini":
        primary_llm = get_gemini_llm(temperature)
        fallback_order = ["groq", "openrouter"]
    elif provider == "groq":
        primary_llm = get_groq_llm(temperature)
        fallback_order = ["gemini", "openrouter"]
    elif provider == "openrouter":
        primary_llm = get_openrouter_llm(temperature)
        fallback_order = ["groq", "gemini"]
    else:
        raise ValueError(f"Unsupported provider: {provider}")

    # Add fallback if requested and available
    if with_fallback:
        api_keys = settings.validate_api_keys()
        fallback_models = []
        for fallback_provider in fallback_order:
            if not api_keys.get(fallback_provider):
                continue
            try:
                if fallback_provider == "gemini":
                    fallback_models.append(get_gemini_llm(temperature))
                elif fallback_provider == "groq":
                    fallback_models.append(get_groq_llm(temperature))
                elif fallback_provider == "openrouter":
                    fallback_models.append(get_openrouter_llm(temperature))
            except Exception:
                continue

        if fallback_models:
            return primary_llm.with_fallbacks(fallback_models)

    return primary_llm


class LLMProviderManager:
    """Manages LLM providers with automatic retry and fallback."""

    def __init__(self, temperature: float = 0.1):
        self.temperature = temperature
        self._primary_provider = None
        self._llm = None

    @property
    def llm(self) -> BaseChatModel:
        """Lazy initialization of LLM."""
        if self._llm is None:
            self._llm = get_llm(temperature=self.temperature)
            self._primary_provider = settings.get_available_provider()
        return self._llm

    @property
    def provider_name(self) -> str:
        """Get current provider name."""
        if self._primary_provider is None:
            self._primary_provider = settings.get_available_provider()
        return self._primary_provider

    def get_provider_info(self) -> dict:
        """Get information about configured providers."""
        api_keys = settings.validate_api_keys()
        return {
            "primary": self.provider_name,
            "gemini_configured": api_keys["gemini"],
            "groq_configured": api_keys["groq"],
            "openrouter_configured": api_keys["openrouter"],
            "model": (
                settings.gemini_model
                if self.provider_name == "gemini"
                else settings.groq_model
                if self.provider_name == "groq"
                else settings.openrouter_model
            ),
        }


# Global LLM manager instance
llm_manager = LLMProviderManager()
