"""API client for Anthropic-compatible LLM endpoints (Anthropic, DeepSeek, etc.)."""

import os
import json
import urllib.request
import urllib.error


class LLMClient:
    """Minimal client for Anthropic-compatible Messages API. No SDK required."""

    def __init__(self, api_key=None, base_url=None, model=None):
        self.api_key = api_key or os.environ.get("ANTHROPIC_AUTH_TOKEN") or os.environ.get("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise ValueError(
                "No API key found. Set ANTHROPIC_AUTH_TOKEN or ANTHROPIC_API_KEY "
                "in your environment."
            )
        self.base_url = (base_url or os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").rstrip("/")
        self.model = model or os.environ.get("ANTHROPIC_MODEL") or "claude-sonnet-5"

    def _request(self, body: dict, timeout: int = 120) -> dict:
        url = f"{self.base_url}/messages"
        data = json.dumps(body).encode()
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            error_body = e.read().decode(errors="replace")
            raise RuntimeError(f"API error {e.code}: {error_body}") from e

    def send_message(self, system: str, user_content: str, tools: list,
                     max_tokens: int = 4096) -> dict:
        """Send a message with tools and return the parsed response."""
        body = {
            "model": self.model,
            "max_tokens": max_tokens,
            "system": system,
            "tools": tools,
            "messages": [
                {"role": "user", "content": user_content}
            ],
        }
        return self._request(body)

    def extract_tool_output(self, response: dict, tool_name: str) -> dict | None:
        """Extract structured tool output from an API response.

        Handles thinking blocks (DeepSeek) and direct tool_use blocks.
        Returns the tool input dict, or None if the tool wasn't called.
        """
        for block in response.get("content", []):
            if block.get("type") == "tool_use" and block.get("name") == tool_name:
                return block.get("input", {})
        return None

    @property
    def provider(self) -> str:
        """Guess the provider from the base URL."""
        if "deepseek" in self.base_url:
            return "deepseek"
        if "anthropic" in self.base_url:
            return "anthropic"
        return "custom"
