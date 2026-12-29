"""Combining recommended actions: the strongest of several results, as the API orders them."""

from collections.abc import Iterable
from typing import Optional

# Weakest to strongest.
ACTION_RANK: dict[str, int] = {
    "none": 0,
    "monitor": 1,
    "flag_for_review": 2,
    "block": 3,
    "immediate_intervention": 4,
    # Returned in place of `flag_for_review` for a disclosure of a harm happening now, only to
    # a caller that asked for supportive outreach: a person should still respond, with support
    # rather than enforcement.
    "supportive_outreach": 2,
}

# Spellings older API versions used for the same rungs. The SDK and the API are released
# separately, so a current SDK can talk to an older deployment; mapping these keeps a review
# from being silently downgraded.
LEGACY_ACTIONS: dict[str, str] = {
    "no_action": "none",
    "flag_for_moderator": "flag_for_review",
}


def strongest_action(actions: Iterable[Optional[str]]) -> str:
    """The strongest of the given actions.

    Absent values are skipped and older spellings mapped; an action this SDK does not know counts
    as `flag_for_review`, so a verdict from a newer API reaches a person.
    """
    best = "none"
    for raw in actions:
        if raw is None:
            continue
        action = raw if raw in ACTION_RANK else LEGACY_ACTIONS.get(raw, "flag_for_review")
        # On a tie with `supportive_outreach`, `flag_for_review` wins: another result asking for
        # review must not be routed to the support lane.
        if ACTION_RANK[action] > ACTION_RANK[best] or (
            ACTION_RANK[action] == ACTION_RANK[best] and action == "flag_for_review"
        ):
            best = action
    return best
