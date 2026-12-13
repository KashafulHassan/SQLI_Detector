
import os
import nltk
import joblib
import pandas as pd

from nltk.corpus import stopwords
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier

# File paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "sqliv2.csv")
MODEL_PATH = os.path.join(BASE_DIR, "decision_tree_model.joblib")

# Download NLTK stopwords if not already available
nltk.download("stopwords", quiet=True)

# 1. Load dataset
print("Loading dataset...")

data = pd.read_csv(DATASET_PATH, encoding="utf-16")

# Remove rows with missing SQL queries or labels
data = data.dropna(subset=["Sentence", "Label"])

data["Sentence"] = data["Sentence"].astype(str)
data["Label"] = data["Label"].astype(int)

print("Dataset shape:", data.shape)
print("Labels:")
print(data["Label"].value_counts())

# 2. Bag-of-Words preprocessing
print("\nApplying Bag-of-Words...")

vectorizer = CountVectorizer(
    min_df=2,
    max_df=0.7,
    stop_words=stopwords.words("english")
)

# Word-level tokenization and vocabulary creation
X = vectorizer.fit_transform(
    data["Sentence"].values.astype("U")
)

y = data["Label"]

print("Feature matrix shape:", X.shape)

# 3. Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42
)

print("\nTraining samples:", X_train.shape[0])
print("Testing samples:", X_test.shape[0])

# 4. Train Decision Tree
print("\nTraining Decision Tree model...")

tree_clf = DecisionTreeClassifier()
tree_clf.fit(X_train, y_train)

print("Decision Tree training completed!")

# 5. Save model and vectorizer together
joblib.dump(
    {
        "model": tree_clf,
        "vectorizer": vectorizer
    },
    MODEL_PATH
)

print("\nModel saved successfully!")
print("Saved at:", MODEL_PATH)


# 6. Function to detect SQL injection

def detect_decision_tree(query):

    saved_data = joblib.load(MODEL_PATH)

    model = saved_data["model"]
    vectorizer = saved_data["vectorizer"]

    query_vector = vectorizer.transform([query])

    prediction = model.predict(query_vector)[0]

    probabilities = model.predict_proba(query_vector)[0]
    confidence = float(max(probabilities))

    if prediction == 1:
        return {
            "prediction": "malicious",
            "confidence": confidence,
            "riskLevel": "Critical",
            "explanation": "Decision Tree detected a potentially malicious SQL query."
        }

    return {
        "prediction": "safe",
        "confidence": confidence,
        "riskLevel": "Safe",
        "explanation": "Decision Tree classified the SQL query as safe."
    }


# 7. Test the trained model
if __name__ == "__main__":

    test_query = "SELECT * FROM users WHERE id = 1 OR 1=1"

    result = detect_decision_tree(test_query)

    print("\nTest Query:", test_query)
    print("Prediction:", result["prediction"])
    print("Risk Level:", result["riskLevel"])
    print("Explanation:", result["explanation"])
