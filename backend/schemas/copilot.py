from pydantic import BaseModel


class ChatRequest(BaseModel):
    message: str


class ChatSource(BaseModel):
    type: str
    id: str
    label: str


class ChatResponse(BaseModel):
    answer: str
    sources: list[ChatSource]
    provider: str
