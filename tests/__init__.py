import os
import unittest

from redteam import targets


def need(key: str):
    """Skip when a real target is not checked out; CI sets REDTEAM_REQUIRE_TARGETS=1 so a missing target FAILS there."""
    try:
        targets.target_path(key)
    except targets.TargetMissing as e:
        if os.environ.get("REDTEAM_REQUIRE_TARGETS") == "1":
            raise
        raise unittest.SkipTest(str(e))
