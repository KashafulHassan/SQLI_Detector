
import os
import re
from collections import Counter

import joblib
import pandas as pd
import torch
import torch.nn as nn

from torch.utils.data import Dataset, DataLoader
from sklearn.model_selection import train_test_split


# ---------------------------------
# 1. File paths and configuration
# ---------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_PATH = os.path.join(BASE_DIR, "sqliv2.csv")
MODEL_PATH = os.path.join(BASE_DIR, "cnn_model.pth")

EMBEDDING_DIM = 128
FILTERS = 64
KERNEL_SIZE = 3
DROPOUT = 0.5

MAX_LENGTH = 128
BATCH_SIZE = 128
EPOCHS = 5

DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")


# ---------------------------------
# 2. Tokenization and vocabulary
# ---------------------------------

def tokenize(text):
    return re.findall(r"\w+|[^\w\s]", str(text).lower())


def build_vocabulary(sentences):
    counter = Counter()

    for sentence in sentences:
        counter.update(tokenize(sentence))

    vocabulary = {
        "<PAD>": 0,
        "<UNK>": 1
    }

    for word, count in counter.items():
        if count >= 2:
            vocabulary[word] = len(vocabulary)

    return vocabulary


def encode_text(text, vocabulary):
    tokens = tokenize(text)[:MAX_LENGTH]

    ids = [
        vocabulary.get(token, vocabulary["<UNK>"])
        for token in tokens
    ]

    ids += [vocabulary["<PAD>"]] * (MAX_LENGTH - len(ids))

    return ids


# ---------------------------------
# 3. Dataset class
# ---------------------------------

class SQLDataset(Dataset):

    def __init__(self, sentences, labels, vocabulary):
        self.sentences = sentences
        self.labels = labels
        self.vocabulary = vocabulary

    def __len__(self):
        return len(self.sentences)

    def __getitem__(self, index):

        encoded = encode_text(
            self.sentences[index],
            self.vocabulary
        )

        return (
            torch.tensor(encoded, dtype=torch.long),
            torch.tensor(int(self.labels[index]), dtype=torch.long)
        )


# ---------------------------------
# 4. CNN architecture
# ---------------------------------

class SQLCNN(nn.Module):

    def __init__(self, vocab_size):

        super(SQLCNN, self).__init__()

        self.embedding = nn.Embedding(
            vocab_size,
            EMBEDDING_DIM,
            padding_idx=0
        )

        self.conv = nn.Conv1d(
            in_channels=EMBEDDING_DIM,
            out_channels=FILTERS,
            kernel_size=KERNEL_SIZE
        )

        self.relu = nn.ReLU()

        self.pool = nn.MaxPool1d(kernel_size=2)

        self.dropout = nn.Dropout(DROPOUT)

        self.output = nn.Linear(FILTERS, 2)

    def forward(self, x):

        x = self.embedding(x)

        x = x.permute(0, 2, 1)

        x = self.conv(x)

        x = self.relu(x)

        x = self.pool(x)

        x = torch.max(x, dim=2).values

        x = self.dropout(x)

        x = self.output(x)

        return x


# ---------------------------------
# 5. Train CNN model
# ---------------------------------

def train_cnn():

    print("Loading dataset...")

    data = pd.read_csv(
        DATASET_PATH,
        encoding="utf-16"
    )

    data = data.dropna(subset=["Sentence", "Label"])

    sentences = data["Sentence"].astype(str).tolist()
    labels = data["Label"].astype(int).tolist()

    print("Dataset samples:", len(sentences))
    print("Building vocabulary...")

    X_train, X_test, y_train, y_test = train_test_split(
        sentences,
        labels,
        test_size=0.2,
        random_state=42
    )

    vocabulary = build_vocabulary(X_train)

    print("Vocabulary size:", len(vocabulary))

    train_dataset = SQLDataset(
        X_train, y_train, vocabulary
    )

    train_loader = DataLoader(
        train_dataset,
        batch_size=BATCH_SIZE,
        shuffle=True
    )

    model = SQLCNN(len(vocabulary)).to(DEVICE)

    criterion = nn.CrossEntropyLoss()

    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=0.001
    )

    print("Training on:", DEVICE)
    print("Starting CNN training...")

    for epoch in range(EPOCHS):

        model.train()
        total_loss = 0

        for inputs, targets in train_loader:

            inputs = inputs.to(DEVICE)
            targets = targets.to(DEVICE)

            optimizer.zero_grad()

            outputs = model(inputs)

            loss = criterion(outputs, targets)

            loss.backward()

            optimizer.step()

            total_loss += loss.item()

        average_loss = total_loss / len(train_loader)

        print(
            f"Epoch {epoch + 1}/{EPOCHS} "
            f"- Loss: {average_loss:.4f}"
        )

    # Save trained model and vocabulary
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "vocabulary": vocabulary,
            "config": {
                "embedding_dim": EMBEDDING_DIM,
                "filters": FILTERS,
                "kernel_size": KERNEL_SIZE,
                "dropout": DROPOUT,
                "max_length": MAX_LENGTH
            }
        },
        MODEL_PATH
    )

    print("\nCNN training completed!")
    print("Model saved at:", MODEL_PATH)


# ---------------------------------
# 6. Load saved CNN model
# ---------------------------------

_cnn_model = None
_vocabulary = None


def load_cnn_model():

    global _cnn_model, _vocabulary

    if _cnn_model is not None:
        return _cnn_model, _vocabulary

    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            "CNN model not found. Run py cnn_detector.py first."
        )

    checkpoint = torch.load(
        MODEL_PATH,
        map_location=DEVICE,
        weights_only=False
    )

    _vocabulary = checkpoint["vocabulary"]

    _cnn_model = SQLCNN(len(_vocabulary)).to(DEVICE)

    _cnn_model.load_state_dict(
        checkpoint["model_state_dict"]
    )

    _cnn_model.eval()

    return _cnn_model, _vocabulary


# ---------------------------------
# 7. Detect SQL injection
# ---------------------------------

def detect_cnn(query):

    model, vocabulary = load_cnn_model()

    encoded = encode_text(query, vocabulary)

    input_tensor = torch.tensor(
        [encoded],
        dtype=torch.long
    ).to(DEVICE)

    with torch.no_grad():

        output = model(input_tensor)

        probabilities = torch.softmax(output, dim=1)

        prediction = int(torch.argmax(probabilities, dim=1).item())

        confidence = float(probabilities[0][prediction].item())

    if prediction == 1:
        return {
            "prediction": "malicious",
            "confidence": confidence,
            "riskLevel": "Critical",
            "explanation": "CNN detected a potentially malicious SQL query."
        }

    return {
        "prediction": "safe",
        "confidence": confidence,
        "riskLevel": "Safe",
        "explanation": "CNN classified the SQL query as safe."
    }


# ---------------------------------
# 8. Run training
# ---------------------------------

if __name__ == "__main__":
    train_cnn()
