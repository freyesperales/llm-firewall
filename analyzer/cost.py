"""Token counting and cost estimation."""

# (input $/1M tokens, output $/1M tokens)
PRICING: dict[str, tuple[float, float]] = {
    "gpt-4o":                        (5.00,  15.00),
    "gpt-4o-mini":                   (0.15,   0.60),
    "gpt-4-turbo":                   (10.00, 30.00),
    "gpt-4":                         (30.00, 60.00),
    "gpt-3.5-turbo":                 (0.50,   1.50),
    "claude-opus-4":                 (15.00, 75.00),
    "claude-sonnet-4":               (3.00,  15.00),
    "claude-haiku-4":                (0.80,   4.00),
    "claude-3-5-sonnet":             (3.00,  15.00),
    "claude-3-5-haiku":              (0.80,   4.00),
    "claude-3-opus":                 (15.00, 75.00),
}

_DEFAULT = (5.00, 15.00)


def count_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def estimate_cost(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    model_lower = model.lower()
    pricing = _DEFAULT
    for key, price in PRICING.items():
        if key in model_lower:
            pricing = price
            break
    return (prompt_tokens * pricing[0] + completion_tokens * pricing[1]) / 1_000_000
