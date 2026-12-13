
import os
import re
import numpy as np
import pandas as pd
import torch
import torch.nn as nn

from torch.utils.data import TensorDataset, DataLoader
from sklearn.model_selection import train_test_split
from transformers import AutoTokenizer, AutoModel


# ---------------- CONFIGURATION ----------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "sqliv2.csv")
MODEL_PATH = os.path.join(BASE_DIR, "roberta_mlp_model.pth")

ROBERTA_NAME = "roberta-base"
MAX_LENGTH = 128
BATCH_SIZE = 16
EPOCHS = 10
LEARNING_RATE = 0.001

DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")


# ---------------- MLP ARCHITECTURE ----------------

class RoBERTaMLP(nn.Module):

    def __init__(self):
        super().__init__()

        self.classifier = nn.Sequential(
            nn.Linear(768, 128),
            nn.LayerNorm(128),
            nn.ReLU(),
            nn.Dropout(0.2),

            nn.Linear(128, 128),
            nn.LayerNorm(128),
            nn.ReLU(),
            nn.Dropout(0.2),

            nn.Linear(128, 2)
        )

    def forward(self, embeddings):
        return self.classifier(embeddings)


# ---------------- MEAN POOLING ----------------

def mean_pooling(outputs, attention_mask):

    token_embeddings = outputs.last_hidden_state

    mask = attention_mask.unsqueeze(-1).expand(
        token_embeddings.size()
    ).float()

    summed = torch.sum(token_embeddings * mask, dim=1)

    counts = torch.clamp(mask.sum(dim=1), min=1e-9)

    return summed / counts


# ---------------- LOAD ROBERTA ----------------

def load_roberta():

    print("Loading pretrained RoBERTa...")

    tokenizer = AutoTokenizer.from_pretrained(ROBERTA_NAME)

    encoder = AutoModel.from_pretrained(ROBERTA_NAME)

    encoder.to(DEVICE)
    encoder.eval()

    # Freeze RoBERTa parameters
    for parameter in encoder.parameters():
        parameter.requires_grad = False

    return tokenizer, encoder


# ---------------- EXTRACT EMBEDDINGS ----------------

def extract_embeddings(texts, tokenizer, encoder):

    all_embeddings = []

    print("Extracting RoBERTa embeddings...")

    with torch.no_grad():

        for start in range(0, len(texts), BATCH_SIZE):

            batch_texts = texts[
                start:start + BATCH_SIZE
            ]

            encoded = tokenizer(
                batch_texts,
                padding="max_length",
                truncation=True,
                max_length=MAX_LENGTH,
                return_tensors="pt"
            )

            encoded = {
                key: value.to(DEVICE)
                for key, value in encoded.items()
            }

            outputs = encoder(**encoded)

            embeddings = mean_pooling(
                outputs,
                encoded["attention_mask"]
            )

            all_embeddings.append(
                embeddings.cpu().numpy()
            )

            completed = min(
                start + BATCH_SIZE,
                len(texts)
            )

            if completed % 1600 == 0 or completed == len(texts):
                print(f"Processed {completed}/{len(texts)} queries")

    return np.concatenate(all_embeddings, axis=0)


# ---------------- TRAIN MODEL ----------------

def train_roberta():

    print("Loading dataset...")

    df = pd.read_csv(
        DATASET_PATH,
        encoding="utf-16"
    )

    df = df.dropna(subset=["Sentence", "Label"])

    texts = df["Sentence"].astype(str).tolist()

    labels = df["Label"].astype(int).to_numpy()

    print("Dataset samples:", len(texts))

    tokenizer, encoder = load_roberta()

    # Extract contextual embeddings
    embeddings = extract_embeddings(
        texts,
        tokenizer,
        encoder
    )

    print("Embedding shape:", embeddings.shape)

    # Split dataset
    X_train, X_test, y_train, y_test = train_test_split(
        embeddings,
        labels,
        test_size=0.2,
        random_state=42,
        stratify=labels
    )

    # Convert to PyTorch tensors
    X_train = torch.tensor(
        X_train,
        dtype=torch.float32
    )

    y_train = torch.tensor(
        y_train,
        dtype=torch.long
    )

    train_dataset = TensorDataset(
        X_train,
        y_train
    )

    train_loader = DataLoader(
        train_dataset,
        batch_size=128,
        shuffle=True
    )

    # Initialize MLP
    model = RoBERTaMLP().to(DEVICE)

    criterion = nn.CrossEntropyLoss()

    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=LEARNING_RATE
    )

    print("Training MLP classifier...")

    for epoch in range(EPOCHS):

        model.train()

        total_loss = 0

        for batch_embeddings, batch_labels in train_loader:

            batch_embeddings = batch_embeddings.to(DEVICE)
            batch_labels = batch_labels.to(DEVICE)

            optimizer.zero_grad()

            outputs = model(batch_embeddings)

            loss = criterion(
                outputs,
                batch_labels
            )

            loss.backward()

            optimizer.step()

            total_loss += loss.item()

        average_loss = total_loss / len(train_loader)

        print(
            f"Epoch {epoch + 1}/{EPOCHS} "
            f"- Loss: {average_loss:.4f}"
        )

    # Save trained MLP
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "roberta_name": ROBERTA_NAME,
            "max_length": MAX_LENGTH
        },
        MODEL_PATH
    )

    print("\nRoBERTa + MLP training completed!")
    print("Model saved at:", MODEL_PATH)


# ---------------- LOAD TRAINED MODEL ----------------

_loaded_model = None
_loaded_tokenizer = None
_loaded_encoder = None


def load_trained_model():

    global _loaded_model
    global _loaded_tokenizer
    global _loaded_encoder

    if _loaded_model is not None:
        return

    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            "RoBERTa model not found. Run: py roberta_detector.py"
        )

    print("Loading trained RoBERTa + MLP...")

    checkpoint = torch.load(
        MODEL_PATH,
        map_location=DEVICE,
        weights_only=False
    )

    _loaded_tokenizer = AutoTokenizer.from_pretrained(
        checkpoint["roberta_name"]
    )

    _loaded_encoder = AutoModel.from_pretrained(
        checkpoint["roberta_name"]
    ).to(DEVICE)

    _loaded_encoder.eval()

    for parameter in _loaded_encoder.parameters():
        parameter.requires_grad = False

    _loaded_model = RoBERTaMLP().to(DEVICE)

    _loaded_model.load_state_dict(
        checkpoint["model_state_dict"]
    )

    _loaded_model.eval()


# ---------------- DETECT SQL INJECTION ----------------

def detect_roberta(query):

    load_trained_model()

    encoded = _loaded_tokenizer(
        [query],
        padding="max_length",
        truncation=True,
        max_length=MAX_LENGTH,
        return_tensors="pt"
    )

    encoded = {
        key: value.to(DEVICE)
        for key, value in encoded.items()
    }

    with torch.no_grad():

        outputs = _loaded_encoder(**encoded)

        embeddings = mean_pooling(
            outputs,
            encoded["attention_mask"]
        )

        predictions = _loaded_model(embeddings)

        probabilities = torch.softmax(
            predictions,
            dim=1
        )[0]

        predicted_class = torch.argmax(probabilities).item()

        confidence = probabilities[predicted_class].item()

    if predicted_class == 1:

        return {
            "prediction": "malicious",
            "confidence": float(confidence),
            "riskLevel": "Critical",
            "explanation": "RoBERTa + MLP detected a potentially malicious SQL query."
        }

    return {
        "prediction": "safe",
        "confidence": float(confidence),
        "riskLevel": "Safe",
        "explanation": "RoBERTa + MLP classified the SQL query as safe."
    }


# ---------------- RUN TRAINING ----------------

if __name__ == "__main__":
    train_roberta()
