"""Validated request models for bounded offline credential assessments."""
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator

RecordLine = Annotated[str, Field(min_length=1, max_length=8192)]
CandidateWord = Annotated[str, Field(min_length=1, max_length=128)]


class AssessmentRequest(BaseModel):
    """Input must contain authorised offline records; live extraction is unsupported."""

    model_config = ConfigDict(extra="forbid")

    records: list[RecordLine] = Field(min_length=1, max_length=100)
    candidate_words: list[CandidateWord] = Field(default_factory=list, max_length=5000)
    include_common_candidates: bool = True

    @field_validator("records", "candidate_words")
    @classmethod
    def reject_blank_values(cls, values: list[str]) -> list[str]:
        if any(not value.strip() for value in values):
            raise ValueError("Entries cannot be blank.")
        return values
