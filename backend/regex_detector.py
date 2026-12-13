
import re


SQLI_PATTERNS = [
    r"\bOR\s+1\s*=\s*1\b",
    r"\bUNION\s+SELECT\b",
    r"\bDROP\s+TABLE\b",
    r"\bDELETE\s+FROM\b",
    r"\bUPDATE\b.+\bSET\b",
    r"\bINSERT\s+INTO\b",
    r"\bEXEC(?:UTE)?\b",
    r"\bSLEEP\s*\(",
    r"\bBENCHMARK\s*\(",
    r"\bINFORMATION_SCHEMA\b",
    r"--",
    r"/\*.*?\*/",
    r";\s*(?:DROP|DELETE|UPDATE|INSERT)\b",
]


def detect_regex(query):

    detected_patterns = []

    for pattern in SQLI_PATTERNS:
        if re.search(pattern, query, re.IGNORECASE):
            detected_patterns.append(pattern)

    if detected_patterns:
        return {
            "prediction": "malicious",
            "confidence": 0.95,
            "riskLevel": "Critical",
            "explanation": "Regex detected suspicious SQL patterns.",
            "detectedPatterns": detected_patterns
        }

    return {
        "prediction": "safe",
        "confidence": 0.90,
        "riskLevel": "Safe",
        "explanation": "No suspicious patterns detected by Regex.",
        "detectedPatterns": []
    }
