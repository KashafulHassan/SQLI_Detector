from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from database import SessionLocal
from models import Scan
from detector import detect_sql

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def home():
    return {
        "message": "SQLi Detection Lab API Running"
    }


@app.post("/detect")
def detect(data: dict):

    result = detect_sql(data["query"])

    db = SessionLocal()

    scan = Scan(
        query=data["query"],
        risk_level=result["riskLevel"],
        prediction=result["prediction"],
        explanation=result["explanation"]
    )

    db.add(scan)
    db.commit()
    db.refresh(scan)

    db.close()

    return result


@app.get("/history")
def history():

    db = SessionLocal()

    scans = db.query(Scan).all()

    return scans


@app.get("/model-performance")
def model_performance():

    return [
        {
            "name": "Regex",
            "traditionalF1": 95,
            "llmF1": 81
        },
        {
            "name": "Decision Tree",
            "traditionalF1": 92,
            "llmF1": 75
        },
        {
            "name": "CNN",
            "traditionalF1": 97,
            "llmF1": 88
        },
        {
            "name": "RoBERTa",
            "traditionalF1": 98,
            "llmF1": 91
        }
    ]