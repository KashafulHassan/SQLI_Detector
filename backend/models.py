from sqlalchemy import Column, Integer, String, Text, DateTime
from datetime import datetime
from database import Base

class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)

    timestamp = Column(DateTime, default=datetime.utcnow)

    query = Column(Text)

    risk_level = Column(String(50))

    prediction = Column(String(50))

    explanation = Column(Text)