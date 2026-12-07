"""Which profile owns a sandbox.

The owner is hashed into sandbox names and is the label that scopes list, prune, rm and the
dashboard. A wrong answer makes two profiles share sandboxes, so it is resolved in one place.
Kept free of Hermes imports at module level: the dashboard loads this file outside the plugin
package.
"""
from __future__ import annotations

import logging
import re

logger = logging.getLogger(__name__)

# Core qualifies container keys of non-default profiles on a multiplexed gateway as
# ``profile:<name>:...`` (terminal_backends.config.profile_container_key).
_KEY_PROFILE_RE = re.compile(r"^profile:([a-z0-9][a-z0-9_-]{0,63}):")


def profile_name() -> str:
    """Profile of the Hermes home in effect (a routed turn's bound home, else the process's)."""
    # Hermes moved this helper from tools/ to terminal_backends/; never swallow a failed
    # import silently, since the fallback answer is wrong for every non-default profile.
    try:
        from terminal_backends.config import home_profile_name
    except ImportError:
        try:
            from tools.terminal_tool_config import home_profile_name
        except ImportError:
            logger.warning("openshell: cannot resolve the profile name; using owner 'default'")
            return "default"
    return home_profile_name() or "default"


def key_profile(key: str) -> str | None:
    """The profile a container key names, or None for an unqualified key."""
    match = _KEY_PROFILE_RE.match(key or "")
    return match.group(1) if match else None


def owner_for(key: str | None = None) -> str:
    """Owner for *key*: the profile the key itself names wins over the bound home.

    The key is qualified by core at the moment it resolves the session, so it is the more
    reliable of the two inside a multiplexed gateway.
    """
    home = profile_name()
    named = key_profile(key or "")
    if named and named != home:
        logger.warning("openshell: key %r names profile %r but the bound home is %r; using %r",
                       key, named, home, named)
        return named
    return home
