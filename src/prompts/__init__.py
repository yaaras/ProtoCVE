"""
Prompt configuration registry.

Enumerates all 34 prompt configurations and provides lookup functions.

Shot levels: 0-5 (n-shot = n examples per relation class, 3n total)

Types:
  - regular: Direct classification, JSON output
  - cot-same: CoT with same-protocol few-shot examples
  - cot-diff: CoT with different-protocol few-shot examples (extrapolation)
  - vendor: Includes vendor/product info in the user prompt
  - cot-vendor-same: CoT + vendor with same-protocol examples
  - cot-vendor-diff: CoT + vendor with different-protocol examples

Zero-shot configs (4): regular, cot, vendor, cot-vendor (no examples, so no same/diff)
Few-shot configs (30): 5 shot levels x 6 types
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class PromptConfig:
    name: str  # e.g. "3-shot-cot-same", "2-shot-cpe"
    shot_count: int  # 0-5 (per relation class; total examples = shot_count * 3)
    use_cot: bool  # True for Chain-of-Thought
    include_cpe: bool  # True to include CPE vendor/product in prompt
    example_source: str = (
        "any"  # "any", "same" (same protocol), "diff" (different protocol)
    )


# Generate all configurations
ALL_CONFIGS: list[PromptConfig] = []

# Zero-shot: no examples, so no same/diff distinction (4 configs)
ALL_CONFIGS.append(
    PromptConfig(
        name="0-shot-regular",
        shot_count=0,
        use_cot=False,
        include_cpe=False,
    )
)
ALL_CONFIGS.append(
    PromptConfig(
        name="0-shot-cot",
        shot_count=0,
        use_cot=True,
        include_cpe=False,
    )
)
ALL_CONFIGS.append(
    PromptConfig(
        name="0-shot-cpe",
        shot_count=0,
        use_cot=False,
        include_cpe=True,
    )
)
ALL_CONFIGS.append(
    PromptConfig(
        name="0-shot-cot-cpe",
        shot_count=0,
        use_cot=True,
        include_cpe=True,
    )
)

# Few-shot (1-5): 6 types per shot level (30 configs)
for _shots in range(1, 6):
    # regular (any examples)
    ALL_CONFIGS.append(
        PromptConfig(
            name=f"{_shots}-shot-regular",
            shot_count=_shots,
            use_cot=False,
            include_cpe=False,
            example_source="any",
        )
    )
    # cot-same
    ALL_CONFIGS.append(
        PromptConfig(
            name=f"{_shots}-shot-cot-same",
            shot_count=_shots,
            use_cot=True,
            include_cpe=False,
            example_source="same",
        )
    )
    # cot-diff
    ALL_CONFIGS.append(
        PromptConfig(
            name=f"{_shots}-shot-cot-diff",
            shot_count=_shots,
            use_cot=True,
            include_cpe=False,
            example_source="diff",
        )
    )
    # cpe (any examples)
    ALL_CONFIGS.append(
        PromptConfig(
            name=f"{_shots}-shot-cpe",
            shot_count=_shots,
            use_cot=False,
            include_cpe=True,
            example_source="any",
        )
    )
    # cot-cpe-same
    ALL_CONFIGS.append(
        PromptConfig(
            name=f"{_shots}-shot-cot-cpe-same",
            shot_count=_shots,
            use_cot=True,
            include_cpe=True,
            example_source="same",
        )
    )
    # cot-cpe-diff
    ALL_CONFIGS.append(
        PromptConfig(
            name=f"{_shots}-shot-cot-cpe-diff",
            shot_count=_shots,
            use_cot=True,
            include_cpe=True,
            example_source="diff",
        )
    )

CONFIG_BY_NAME: dict[str, PromptConfig] = {c.name: c for c in ALL_CONFIGS}


def get_config(name: str) -> PromptConfig:
    """Look up a prompt configuration by name."""
    if name not in CONFIG_BY_NAME:
        available = ", ".join(sorted(CONFIG_BY_NAME.keys()))
        raise ValueError(f"Unknown prompt config: {name}. Available: {available}")
    return CONFIG_BY_NAME[name]


def list_configs() -> list[str]:
    """Return all configuration names."""
    return [c.name for c in ALL_CONFIGS]
