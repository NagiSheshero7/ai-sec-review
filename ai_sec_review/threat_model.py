"""STRIDE threat modeling — generate threat models from system descriptions."""

from .api import LLMClient
from .tools import THREAT_MODEL_TOOL
from .prompts import THREAT_MODEL_PROMPT


def generate_threat_model(description: str,
                          client: LLMClient | None = None) -> dict:
    """Generate a STRIDE threat model from a system description.

    Args:
        description: Text describing the system architecture, data flows,
                     components, trust boundaries, and security requirements.
                     Can be a free-text description or the contents of an
                     architecture document.
        client: LLMClient instance (creates one if None).

    Returns:
        Dict with 'data_flow_summary', 'trust_boundaries', 'threats', and
        'overall_risk' keys.
    """
    if client is None:
        client = LLMClient()

    user_msg = f"""Analyze the following system and generate a STRIDE threat model.

System Description:
{description}

Please use the `report_threat_model` tool to provide your complete threat model."""

    resp = client.send_message(
        system=THREAT_MODEL_PROMPT,
        user_content=user_msg,
        tools=[THREAT_MODEL_TOOL],
        max_tokens=8192,
    )

    result = client.extract_tool_output(resp, "report_threat_model")
    if result is None:
        return {
            "data_flow_summary": "Could not extract structured output.",
            "trust_boundaries": [],
            "threats": [],
            "overall_risk": "Model failed to produce structured output.",
        }

    return result
