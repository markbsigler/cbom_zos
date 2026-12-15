"""Re-export of TOML policy configuration loader from cbom-core."""

from cbom_core.config import (
    CustomMacroRule,
    PolicyConfig,
    SuppressionRule,
    load_policy_config,
    loads_policy_config,
)

__all__ = [
    "CustomMacroRule",
    "PolicyConfig",
    "SuppressionRule",
    "load_policy_config",
    "loads_policy_config",
]
