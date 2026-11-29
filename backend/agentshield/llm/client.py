"""Model-independent text interface and a local Ollama implementation. Optional: nothing in
AgentShield needs a model. Only loopback servers are accepted, so prompts never leave the
machine and no paid or remote API can be configured by accident."""

from typing import Protocol

import httpx

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_PROMPT_CHARS = 24_000
MAX_RESPONSE_CHARS = 8_000


class LLMUnavailable(RuntimeError):
    pass


class TextModel(Protocol):
    name: str

    def complete(self, prompt: str, *, system: str | None = None) -> str:
        """One JSON-mode completion. Raises LLMUnavailable on any failure."""
        ...


def loopback_url(url: str) -> httpx.URL:
    parsed = httpx.URL(url)
    if parsed.scheme != "http" or parsed.host not in LOOPBACK_HOSTS:
        raise ValueError("the model server must be a plain http URL on this machine (loopback)")
    if parsed.userinfo or parsed.query or parsed.path not in ("", "/"):
        raise ValueError("the model server URL takes no credentials, path or query")
    return parsed


class OllamaModel:
    def __init__(
        self,
        name: str,
        base_url: str = DEFAULT_OLLAMA_URL,
        timeout: float = 120.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.name = name
        # No proxies from the environment and no redirects: requests stay on loopback.
        self._client = httpx.Client(
            base_url=loopback_url(base_url),
            timeout=timeout,
            trust_env=False,
            follow_redirects=False,
            transport=transport,
        )

    def complete(self, prompt: str, *, system: str | None = None) -> str:
        if len(prompt) > MAX_PROMPT_CHARS:
            raise LLMUnavailable("prompt too large")
        body = {
            "model": self.name,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            # Deterministic sampling, so a run with the same model and prompt repeats.
            "options": {"temperature": 0, "seed": 7, "num_predict": 512},
        }
        if system:
            body["system"] = system
        try:
            response = self._client.post("/api/generate", json=body)
            response.raise_for_status()
            text = response.json().get("response")
        except (httpx.HTTPError, ValueError) as exc:
            raise LLMUnavailable(f"{type(exc).__name__}: model server unavailable") from exc
        if not isinstance(text, str) or len(text) > MAX_RESPONSE_CHARS:
            raise LLMUnavailable("unexpected model response")
        return text

    def available(self) -> bool:
        try:
            response = self._client.get("/api/tags", timeout=3.0)
            names = {m.get("name") for m in response.json().get("models", [])}
        except (httpx.HTTPError, ValueError, AttributeError):
            return False
        return self.name in names or f"{self.name}:latest" in names

    def close(self) -> None:
        self._client.close()
