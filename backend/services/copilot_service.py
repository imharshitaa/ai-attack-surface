from sqlalchemy.orm import Session

from backend.schemas.copilot import ChatResponse
from intelligence.copilot.provider import get_provider
from intelligence.copilot.retrieval import retrieve


def answer_chat(db: Session, message: str) -> ChatResponse:
    sources, context = retrieve(db, message)
    provider = get_provider()
    answer = provider.answer(message, context)
    return ChatResponse(answer=answer, sources=sources, provider=provider.name)
