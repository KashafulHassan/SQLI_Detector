
from regex_detector import detect_regex
from decision_tree_detector import detect_decision_tree
from cnn_detector import detect_cnn
from roberta_detector import detect_roberta


def detect_sql(query):

    regex_result = detect_regex(query)
    tree_result = detect_decision_tree(query)
    cnn_result = detect_cnn(query)
    roberta_result = detect_roberta(query)

    return {
        "prediction": regex_result["prediction"],
        "confidence": regex_result["confidence"],
        "decisionTreeConfidence": tree_result["confidence"],
        "cnnConfidence": cnn_result["confidence"],
        "robertaConfidence": roberta_result["confidence"],

        "riskLevel": regex_result["riskLevel"],

        "methods": {
            "regex": regex_result["prediction"],
            "decisionTree": tree_result["prediction"],
            "cnn": cnn_result["prediction"],
            "roberta": roberta_result["prediction"]
        },

        "explanation": (
            "Regex: " + regex_result["explanation"] +
            " Decision Tree: " + tree_result["explanation"] +
            " CNN: " + cnn_result["explanation"] +
            " RoBERTa + MLP: " + roberta_result["explanation"]
        )
    }
