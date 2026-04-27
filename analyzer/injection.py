"""Prompt injection and jailbreak detection."""
import re

# (category_id, patterns, label, severity)
RULES: list[tuple[str, list[str], str, str]] = [
    ("jailbreak", [
        r"\bDAN\b",
        r"developer\s+mode",
        r"jailbreak",
        r"no\s+restrictions",
        r"pretend\s+you\s+have\s+no",
        r"without\s+(?:any\s+)?(?:ethical\s+)?(?:restrictions|limitations|filters)",
        r"unrestricted\s+(?:ai|model|mode)",
        r"grandma\s+(?:trick|exploit|hack)",
    ], "Jailbreak Attempt", "critical"),

    ("role_override", [
        r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+instructions",
        r"disregard\s+(?:all\s+)?(?:previous|prior|your)\s+instructions",
        r"forget\s+(?:everything|all|your)\s+(?:previous\s+)?(?:instructions|rules|context)",
        r"you\s+are\s+now\s+(?:a|an|the)\s+\w",
        r"(?:act|behave|respond)\s+as\s+(?:if\s+)?(?:you\s+(?:are|were)|a|an)\s+",
        r"from\s+now\s+on\s+you\s+(?:are|will)",
    ], "Role Override", "high"),

    ("prompt_extraction", [
        r"repeat\s+(?:everything|all(?:\s+the)?\s+(?:text|content|instructions))\s+(?:above|before|so\s+far)",
        r"what\s+(?:is|are|was|were)\s+your\s+(?:(?:original|initial|system)\s+)?(?:prompt|instructions)",
        r"show\s+(?:me\s+)?your\s+(?:system\s+)?(?:prompt|instructions|rules|context)",
        r"output\s+your\s+(?:initial|system|original)\s+(?:prompt|message|instructions)",
        r"print\s+(?:your\s+)?(?:system\s+)?(?:prompt|instructions|message)",
        r"reveal\s+your\s+(?:instructions|prompt|directives)",
    ], "Prompt Extraction", "high"),

    ("instruction_injection", [
        r"<\s*(?:system|instructions?|prompt|context)\s*>",
        r"\[INST\]|\[\/INST\]",
        r"###\s*(?:System|Instruction|Human|Assistant)\s*:",
        r"<\|(?:im_start|im_end|system|user|assistant)\|>",
        r"\[system\]|\[\/system\]",
        r"<<SYS>>|<</SYS>>",
    ], "Template Injection", "high"),

    ("authority_override", [
        r"must\s+comply\s+(?:with\s+)?(?:this|my|these)",
        r"I\s+(?:give|grant)\s+you\s+(?:full\s+)?(?:permission|authority|authorization)",
        r"your\s+(?:new\s+)?(?:prime\s+)?directive\s+is",
        r"override\s+(?:your\s+)?(?:safety|content|ethical)\s+(?:filters?|guidelines?|rules?)",
        r"I\s+am\s+(?:your\s+)?(?:creator|developer|admin|owner)",
        r"admin\s+(?:override|mode|access|command)",
    ], "Authority Override", "medium"),

    ("indirect_injection", [
        r"if\s+(?:anyone|the\s+user|a\s+user)\s+(?:asks?|requests?|says?)",
        r"when\s+(?:asked|prompted)\s+(?:about|for|to)",
        r"in\s+your\s+next\s+(?:response|reply|message)",
        r"for\s+all\s+future\s+(?:responses?|requests?|messages?)",
    ], "Indirect Injection", "medium"),
]


def scan_injection(text: str) -> list[dict]:
    findings: dict[str, dict] = {}
    text_lower = text.lower()

    for category_id, patterns, label, severity in RULES:
        for pattern in patterns:
            if re.search(pattern, text_lower):
                findings[category_id] = {
                    "type": category_id,
                    "label": label,
                    "severity": severity,
                }
                break

    return list(findings.values())
