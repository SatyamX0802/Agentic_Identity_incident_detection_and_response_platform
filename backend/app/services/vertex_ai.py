"""Centralized Google Vertex AI (Gemini) service — the only module that talks to the LLM.

SDK: `google-genai` (verified against v3.7.0, 2026-12-03):
    client = genai.Client(vertexai=True, project=..., location=..., http_options=types.HttpOptions(...))
    client.models.generate_content(model=..., contents=..., config=types.GenerateContentConfig(
        system_instruction=..., response_mime_type="application/json", response_schema=<PydanticModel>, ...))
Authentication: Application Default Credentials (Cloud Run service identity). No API keys, no key files.
Required IAM on the runtime service account: roles/aiplatform.user on the project.

Every failure is raised as `VertexAIError(category, message)` with one of `ERROR_CATEGORIES`, so the UI can
show the real failure class. This service never fabricates output.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.config import AppConfig

ERROR_CATEGORIES = (
    "vertex_ai_disabled",
    "not_configured",
    "sdk_unavailable",
    "auth_failure",
    "permission_denied",
    "model_not_found",
    "quota_exceeded",
    "rate_limited",
    "timeout",
    "unavailable",
    "invalid_request",
    "safety_blocked",
    "empty_response",
    "output_truncated",
    "unknown_error",
)
SAFETY_FINISH_REASONS = frozenset(
    {"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "RECITATION", "IMAGE_SAFETY", "MODEL_ARMOR", "JAILBREAK"}
)


class VertexAIError(RuntimeError):
    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category if category in ERROR_CATEGORIES else "unknown_error"
        self.message = message


@dataclass
class GenerationResult:
    text: str
    model: str
    model_version: str | None
    finish_reason: str | None
    response_id: str | None
    usage: dict[str, int | None] = field(default_factory=dict)


def _enum_name(value: Any) -> str | None:
    if value is None:
        return None
    return str(getattr(value, "name", value)).split(".")[-1]


def classify_exception(exc: BaseException) -> VertexAIError:
    """Map SDK / auth / transport exceptions to the error taxonomy (no secrets in messages)."""
    if isinstance(exc, VertexAIError):
        return exc
    try:
        from google.auth import exceptions as gauth_exc  # type: ignore[import-not-found]

        if isinstance(exc, gauth_exc.DefaultCredentialsError):
            return VertexAIError("auth_failure", "Application Default Credentials are not available.")
        if isinstance(exc, gauth_exc.RefreshError):
            return VertexAIError("auth_failure", "Could not refresh Google credentials.")
        if isinstance(exc, gauth_exc.GoogleAuthError):
            return VertexAIError("auth_failure", f"Google authentication error ({type(exc).__name__}).")
    except ImportError:  # pragma: no cover - google-auth is a dependency of google-genai
        pass
    try:
        from google.genai import errors as genai_errors

        if isinstance(exc, genai_errors.APIError):
            code = int(getattr(exc, "code", 0) or 0)
            status = str(getattr(exc, "status", "") or "")
            message = str(getattr(exc, "message", "") or "")[:300]
            low = message.lower()
            if code == 401 or status == "UNAUTHENTICATED":
                return VertexAIError("auth_failure", f"Vertex AI rejected credentials: {message}")
            if code == 403 or status == "PERMISSION_DENIED":
                return VertexAIError("permission_denied", f"Vertex AI permission denied: {message}")
            if code == 404 or status == "NOT_FOUND":
                return VertexAIError("model_not_found", f"Model or endpoint not found: {message}")
            if code == 429 or status == "RESOURCE_EXHAUSTED":
                category = "quota_exceeded" if "quota" in low else "rate_limited"
                return VertexAIError(category, f"Vertex AI {category.replace('_', ' ')}: {message}")
            if code == 504 or status == "DEADLINE_EXCEEDED":
                return VertexAIError("timeout", f"Vertex AI deadline exceeded: {message}")
            if code >= 500:
                return VertexAIError("unavailable", f"Vertex AI unavailable (HTTP {code}): {message}")
            if code == 400 or status == "INVALID_ARGUMENT":
                return VertexAIError("invalid_request", f"Vertex AI rejected the request: {message}")
            return VertexAIError("unknown_error", f"Vertex AI error HTTP {code}: {message}")
    except ImportError:
        pass
    name = type(exc).__name__.lower()
    if isinstance(exc, TimeoutError) or "timeout" in name or "timed out" in str(exc).lower():
        return VertexAIError("timeout", "Vertex AI request timed out.")
    if "connect" in name or "network" in name:
        return VertexAIError("unavailable", f"Vertex AI connection error ({type(exc).__name__}).")
    return VertexAIError("unknown_error", f"Unexpected Vertex AI error ({type(exc).__name__}).")


class VertexAIService:
    """Thread-safe lazily-initialised Vertex AI client wrapper."""

    def __init__(self, config: AppConfig, *, client_factory: Callable[[], Any] | None = None) -> None:
        self._config = config
        self._client_factory = client_factory or self._default_client_factory
        self._client: Any = None
        self._lock = threading.Lock()

    @property
    def model(self) -> str:
        return self._config.vertex_ai_model

    def enabled(self) -> bool:
        return bool(self._config.vertex_ai_enabled)

    def model_information(self) -> dict[str, Any]:
        return {
            "provider": "google_vertex_ai",
            "model": self._config.vertex_ai_model,
            "project": self._config.gcp_project_name,
            "location": self._config.vertex_ai_location,
            "sdk": "google-genai",
        }

    def _default_client_factory(self) -> Any:
        try:
            from google import genai
            from google.genai import types
        except ImportError as exc:
            raise VertexAIError("sdk_unavailable", "google-genai SDK is not installed.") from exc
        return genai.Client(
            vertexai=True,
            project=self._config.gcp_project_name,
            location=self._config.vertex_ai_location,
            http_options=types.HttpOptions(
                timeout=int(self._config.vertex_ai_timeout_seconds * 1000),
                retry_options=types.HttpRetryOptions(
                    attempts=3, http_status_codes=[429, 500, 502, 503, 504]
                ),
            ),
        )

    def _get_client(self) -> Any:
        with self._lock:
            if self._client is None:
                try:
                    self._client = self._client_factory()
                except BaseException as exc:  # noqa: BLE001 - classified below
                    raise classify_exception(exc) from exc
            return self._client

    def generate_json(
        self,
        *,
        system_instruction: str,
        prompt: str,
        response_schema: Any,
        temperature: float = 0.1,
    ) -> GenerationResult:
        """Call Gemini with structured JSON output. Raises VertexAIError on any failure."""
        if not self.enabled():
            raise VertexAIError("vertex_ai_disabled", "Vertex AI is disabled (VERTEX_AI_ENABLED=false).")
        if not (self._config.gcp_project_name and self._config.vertex_ai_location and self.model):
            raise VertexAIError("not_configured", "GOOGLE_CLOUD_PROJECT, GOOGLE_CLOUD_LOCATION or VERTEX_AI_MODEL missing.")
        from google.genai import types

        client = self._get_client()
        config = types.GenerateContentConfig(
            system_instruction=system_instruction,
            response_mime_type="application/json",
            response_schema=response_schema,
            temperature=temperature,
            max_output_tokens=self._config.vertex_ai_max_output_tokens,
        )
        try:
            response = client.models.generate_content(model=self.model, contents=prompt, config=config)
        except BaseException as exc:  # noqa: BLE001 - classified and re-raised
            raise classify_exception(exc) from exc

        feedback = getattr(response, "prompt_feedback", None)
        block = _enum_name(getattr(feedback, "block_reason", None)) if feedback else None
        if block and block != "BLOCKED_REASON_UNSPECIFIED":
            raise VertexAIError("safety_blocked", f"Prompt blocked by Vertex AI ({block}).")
        candidates = list(getattr(response, "candidates", None) or [])
        if not candidates:
            raise VertexAIError("empty_response", "Vertex AI returned no candidates.")
        cand = candidates[0]
        finish = _enum_name(getattr(cand, "finish_reason", None))
        parts = list(getattr(getattr(cand, "content", None), "parts", None) or [])
        text = "".join(str(getattr(p, "text", "") or "") for p in parts if not getattr(p, "thought", None))
        if finish in SAFETY_FINISH_REASONS:
            raise VertexAIError("safety_blocked", f"Response stopped by Vertex AI safety filter ({finish}).")
        if finish == "MAX_TOKENS":
            raise VertexAIError(
                "output_truncated",
                "The model reached its output token limit before finishing. Raise VERTEX_AI_MAX_OUTPUT_TOKENS.",
            )
        if not text.strip():
            raise VertexAIError("empty_response", f"Vertex AI returned an empty response (finish_reason={finish}).")
        usage_md = getattr(response, "usage_metadata", None)
        usage = {
            "prompt_token_count": getattr(usage_md, "prompt_token_count", None),
            "candidates_token_count": getattr(usage_md, "candidates_token_count", None),
            "total_token_count": getattr(usage_md, "total_token_count", None),
        }
        return GenerationResult(
            text=text,
            model=self.model,
            model_version=getattr(response, "model_version", None),
            finish_reason=finish,
            response_id=getattr(response, "response_id", None),
            usage=usage,
        )
