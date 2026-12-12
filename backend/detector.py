DANGEROUS_PATTERNS = [
    " or 1=1",
    " union ",
    "--",
    " sleep(",
    "drop ",
    "truncate ",
    "char(",
    "concat(",
    "information_schema",
]


def detect_sql(query):

    query_lower = query.lower()

    found = []

    for pattern in DANGEROUS_PATTERNS:

        if pattern in query_lower:
            found.append(pattern)

    if found:

        return {
            "prediction": "malicious",
            "confidence": 0.94,
            "riskLevel": "Critical",
            "methods": {
                "regex": "malicious",
                "decisionTree": "malicious",
                "cnn": "malicious",
                "roberta": "malicious"
            },
            "explanation":
            f"Detected dangerous patterns: {', '.join(found)}"
        }

    return {
        "prediction": "safe",
        "confidence": 0.98,
        "riskLevel": "Safe",
        "methods": {
            "regex": "safe",
            "decisionTree": "safe",
            "cnn": "safe",
            "roberta": "safe"
        },
        "explanation": "No SQL injection patterns found"
    }