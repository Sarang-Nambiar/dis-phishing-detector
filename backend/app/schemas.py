from typing import Literal

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    url: str = Field(..., description="URL of the website to analyse", examples=["https://example.com/login"])


class Verdict(BaseModel):
    """Structured output produced by the verdict agent."""

    verdict: Literal["likely_phishing", "likely_safe"]
    confidence: float = Field(..., ge=0.0, le=1.0, description="Confidence in the verdict")
    reasoning: str = Field(..., description="Explanation of the verdict citing the strongest signals")


class AnalyzeResponse(BaseModel):
    url: str
    verdict: Literal["likely_phishing", "likely_safe"]
    confidence: float
    reasoning: str
    url_report: str
    content_report: str
