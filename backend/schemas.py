from pydantic import BaseModel

class QueryRequest(BaseModel):
    query: str


class DetectResponse(BaseModel):
    prediction: str
    confidence: float
    explanation: str
    riskLevel: str
    methods: dict