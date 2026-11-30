FROM python:3.12-slim

WORKDIR /app

COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend/ backend/
COPY engines/ engines/
COPY intelligence/ intelligence/

EXPOSE 8077

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8077"]
