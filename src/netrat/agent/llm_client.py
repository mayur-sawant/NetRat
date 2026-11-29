"""Provider-agnostic LLM construction via LangChain's `init_chat_model`.

Switching provider = changing LLM_PROVIDER / LLM_MODEL / LLM_API_KEY and installing
the matching LangChain integration package. No pipeline code changes.
"""

from __future__ import annotations

import os

from langchain_core.language_models.chat_models import BaseChatModel

from ..config import LLMSettings

# LangChain provider id -> (integration package, provider-native API key env var)
PROVIDERS: dict[str, tuple[str, str | None]] = {
    "google_genai": ("langchain-google-genai", "GOOGLE_API_KEY"),
    "anthropic": ("langchain-anthropic", "ANTHROPIC_API_KEY"),
    "openai": ("langchain-openai", "OPENAI_API_KEY"),
    "groq": ("langchain-groq", "GROQ_API_KEY"),
    "mistralai": ("langchain-mistralai", "MISTRAL_API_KEY"),
    "ollama": ("langchain-ollama", None),  # local, no key
}


class LLMConfigError(RuntimeError):
    """Missing/invalid LLM configuration (no provider, no key, package not installed)."""


def create_chat_model(settings: LLMSettings) -> BaseChatModel:
    if not settings.provider:
        raise LLMConfigError("LLM_PROVIDER is not set. Copy .env.example to .env and configure it.")
    if not settings.model:
        raise LLMConfigError("LLM_MODEL is not set. Copy .env.example to .env and configure it.")

    if settings.model.startswith("your-") or settings.api_key.startswith("your-"):
        raise LLMConfigError("LLM_MODEL / LLM_API_KEY still contain the .env.example placeholders. "
                             "Edit .env with your real model name and key.")

    package, key_env = PROVIDERS.get(settings.provider, (f"langchain-{settings.provider}", None))
    if key_env and not settings.api_key and not os.environ.get(key_env):
        raise LLMConfigError(
            f"No API key for provider {settings.provider!r}. Set LLM_API_KEY (or {key_env}) in .env.")

    kwargs: dict = {"temperature": settings.temperature, "max_retries": settings.max_retries,
                    "timeout": settings.timeout}
    if settings.api_key:
        kwargs["api_key"] = settings.api_key
    if settings.base_url:
        kwargs["base_url"] = settings.base_url

    try:
        from langchain.chat_models import init_chat_model
    except ImportError as exc:  # pragma: no cover
        raise LLMConfigError("The 'langchain' package is required: pip install -r requirements.txt") from exc
    try:
        return init_chat_model(settings.model, model_provider=settings.provider, **kwargs)
    except ImportError as exc:
        raise LLMConfigError(
            f"Provider {settings.provider!r} needs the integration package: pip install {package}") from exc
    except ValueError as exc:
        raise LLMConfigError(f"Could not initialise LLM provider {settings.provider!r}: {exc}") from exc
