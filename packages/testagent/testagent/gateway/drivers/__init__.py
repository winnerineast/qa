"""Protocol drivers for model endpoints."""

from testagent.gateway.drivers.agent_cli import AgentCliDriver
from testagent.gateway.drivers.base import Driver, resolve_api_key
from testagent.gateway.drivers.gh_models import GhModelsDriver
from testagent.gateway.drivers.mock import MockDriver, SpyDriver, prompt_sha256_16
from testagent.gateway.drivers.ollama import OllamaDriver, list_tags
from testagent.gateway.drivers.openai_compat import OpenAICompatDriver

__all__ = [
    "AgentCliDriver",
    "Driver",
    "GhModelsDriver",
    "MockDriver",
    "OpenAICompatDriver",
    "OllamaDriver",
    "SpyDriver",
    "list_tags",
    "prompt_sha256_16",
    "resolve_api_key",
]
