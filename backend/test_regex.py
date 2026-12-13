
from regex_detector import detect_regex

queries = [
    "SELECT * FROM users WHERE id = 5",
    "SELECT * FROM users WHERE id = 1 OR 1=1",
    "SELECT name FROM users UNION SELECT password FROM admin",
    "DROP TABLE users"
]

for query in queries:
    result = detect_regex(query)

    print("\nQuery:", query)
    print("Prediction:", result["prediction"])
    print("Risk:", result["riskLevel"])
    print("Explanation:", result["explanation"])
