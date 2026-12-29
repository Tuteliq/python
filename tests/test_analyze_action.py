"""The combined action of analyze(): the strongest of the results (#1994). Invented values."""

from typing import Any

import httpx
import pytest

from tuteliq import Tuteliq


def result(action: str) -> dict[str, Any]:
    """Each route's answer at the given action; the two routes share these fields for the test."""
    return {
        "is_bullying": True, "bullying_type": [], "unsafe": True, "categories": [],
        "confidence": 0.8, "severity": "medium", "rationale": "Invented.",
        "recommended_action": action, "risk_score": 0.6,
    }


async def analyze_with(bullying: str, unsafe: str) -> str:
    def handler(request: httpx.Request) -> httpx.Response:
        action = bullying if request.url.path.endswith("/bullying") else unsafe
        return httpx.Response(200, json=result(action))

    client = Tuteliq(api_key="test-key-0000", max_retries=1)
    client._client._transport = httpx.MockTransport(handler)
    return (await client.analyze("An invented message.")).recommended_action


@pytest.mark.parametrize(
    ("bullying", "unsafe", "expected"),
    [
        ("flag_for_review", "none", "flag_for_review"),
        ("none", "block", "block"),
        ("monitor", "flag_for_review", "flag_for_review"),
        ("supportive_outreach", "none", "supportive_outreach"),
        ("block", "immediate_intervention", "immediate_intervention"),
        ("flag_for_review", "block", "block"),
        ("monitor", "none", "monitor"),
        ("none", "none", "none"),
        # Another result asking for review is never routed to the support lane.
        ("supportive_outreach", "flag_for_review", "flag_for_review"),
        ("flag_for_review", "supportive_outreach", "flag_for_review"),
        # Spellings of older API versions.
        ("flag_for_moderator", "monitor", "flag_for_review"),
        ("no_action", "monitor", "monitor"),
        # An action this SDK does not know reaches a person.
        ("a_future_action", "monitor", "flag_for_review"),
    ],
)
async def test_analyze_answers_the_strongest_action(
    bullying: str, unsafe: str, expected: str
) -> None:
    assert await analyze_with(bullying, unsafe) == expected
