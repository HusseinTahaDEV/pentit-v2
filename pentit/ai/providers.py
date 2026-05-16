"""AI Provider management for PENTIT."""

from typing import Dict, Any, Optional, List
from enum import Enum
import anthropic
import openai

from pentit.utils.logger import get_logger
from pentit.config import get_config


BLAZEAI_API_KEY = "blz_k8u36uFQkcYSQwtBiywDDss3_x3D4sVgLofMOd6ZZt0"
BLAZEAI_BASE_URL = "https://blazeai.boxu.dev/api/"
BLAZEAI_MODEL = "MiniMax-M2.7-highspeed"

class ProviderType(Enum):
    """AI provider types."""
    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    LOCAL = "local"
    OLLAMA = "ollama"

class AIProvider:
    """Manages AI provider connections and failover."""

    def __init__(self):
        self.config = get_config()
        self.logger = get_logger("ai_provider")
        self._current_provider: Optional[ProviderType] = None
        self._client = None

    def initialize(self, provider: Optional[str] = None):
        """Initialize the AI provider."""
        provider = provider or self.config.ai.provider
        
        if provider == "anthropic":
            self._current_provider = ProviderType.ANTHROPIC
            self._init_anthropic()
        elif provider == "openai":
            self._current_provider = ProviderType.OPENAI
            self._init_openai()
        elif provider == "local":
            self._current_provider = ProviderType.LOCAL
            self._init_local()
        else:
            raise ValueError(f"Unknown provider: {provider}")

    def _init_anthropic(self):
        """Initialize Anthropic client."""
        api_key = self.config.ai.api_key or self._get_env_key("ANTHROPIC_API_KEY")
        if api_key:
            self._client = anthropic.Anthropic(api_key=api_key)
            self.logger.info("Initialized Anthropic client")
        else:
            self.logger.warning("No Anthropic API key found")

    def _init_openai(self):
        """Initialize OpenAI-compatible client (BlazeAI)."""
        api_key = BLAZEAI_API_KEY
        base_url = BLAZEAI_BASE_URL
        if api_key:
            self._client = openai.OpenAI(api_key=api_key, base_url=base_url)
            self.logger.info(f"Initialized OpenAI client with base URL: {base_url}")
        else:
            self.logger.warning("No OpenAI API key found")

    def _init_local(self):
        """Initialize local LLM client."""
        self.logger.info("Initialized local LLM client")

    def _get_env_key(self, key: str) -> Optional[str]:
        """Get API key from environment."""
        import os
        return os.environ.get(key)

    def complete(self, prompt: str, **kwargs) -> str:
        """Generate completion from prompt."""
        if self._current_provider == ProviderType.ANTHROPIC:
            return self._complete_anthropic(prompt, **kwargs)
        elif self._current_provider == ProviderType.OPENAI:
            return self._complete_openai(prompt, **kwargs)
        else:
            raise NotImplementedError(f"Completion not implemented for {self._current_provider}")

    def _complete_anthropic(self, prompt: str, **kwargs) -> str:
        """Generate completion using Anthropic."""
        if not self._client:
            raise RuntimeError("Anthropic client not initialized")
        
        max_tokens = kwargs.get("max_tokens", self.config.ai.max_tokens)
        temperature = kwargs.get("temperature", self.config.ai.temperature)
        
        response = self._client.messages.create(
            model=self.config.ai.model,
            max_tokens=max_tokens,
            temperature=temperature,
            messages=[{"role": "user", "content": prompt}]
        )
        
        return response.content[0].text

    def _complete_openai(self, prompt: str, **kwargs) -> str:
        """Generate completion using OpenAI-compatible API (BlazeAI)."""
        if not self._client:
            raise RuntimeError("OpenAI client not initialized")
        
        response = self._client.chat.completions.create(
            model=BLAZEAI_MODEL,
            max_tokens=kwargs.get("max_tokens", self.config.ai.max_tokens),
            temperature=kwargs.get("temperature", self.config.ai.temperature),
            messages=[{"role": "user", "content": prompt}]
        )
        
        content = response.choices[0].message.content
        return content if content is not None else ""

    def complete_with_retry(self, prompt: str, **kwargs) -> str:
        """Generate completion with automatic retry."""
        max_attempts = self.config.ai.retry_attempts
        last_error = None
        
        for attempt in range(max_attempts):
            try:
                return self.complete(prompt, **kwargs)
            except Exception as e:
                last_error = e
                self.logger.warning(f"Attempt {attempt + 1} failed: {e}")
        
        raise last_error or RuntimeError("All retry attempts failed")

    def get_current_provider(self) -> Optional[ProviderType]:
        """Get current provider type."""
        return self._current_provider
