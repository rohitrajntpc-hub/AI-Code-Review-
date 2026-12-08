from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app.analyzers.runner import analyze, validate_dispatch
from app.core.http import RequestPolicy
from app.schemas.review import Analysis, Language

validate_dispatch()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(RequestPolicy, body_limit=6_100_000)


class Job(BaseModel):
    code: str = Field(min_length=1, max_length=1_000_000)
    filename: str = Field(max_length=120)
    language: Language


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze", response_model=Analysis)
def run(job: Job):
    if len(job.code.encode("utf-8")) > 1_000_000:
        raise HTTPException(413, "Source exceeds worker limit")
    return analyze(job.language, job.code, job.filename)
