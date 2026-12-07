"""Hard safety gate for Module 11. Every execution path must call check()
before running anything. This is the one place that can say no."""

import redteam_catalog
import soc_response  # reuses _is_whitelisted from Module 6


class GuardRejected(Exception):
    pass


def check(technique_id, target):
    """Raises GuardRejected if the technique or target is not allowed.
    Returns silently if the run may proceed."""
    if not redteam_catalog.is_allowed(technique_id):
        raise GuardRejected(
            "technique '%s' is not on the non-destructive allow-list" % technique_id
        )
    if not soc_response._is_whitelisted(target):
        raise GuardRejected("target '%s' is not whitelisted" % target)
