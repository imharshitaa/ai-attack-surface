from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.schemas.copilot import ChatRequest, ChatResponse
from backend.services.copilot_service import answer_chat

router = APIRouter(prefix="/api/copilot", tags=["copilot"])


@router.post("/chat", response_model=ChatResponse)
def chat(request: ChatRequest, db: Session = Depends(get_db)):
    return answer_chat(db, request.message)
