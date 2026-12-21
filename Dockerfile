FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOST=0.0.0.0 PORT=8000
WORKDIR /app

COPY pyproject.toml README.md ./
COPY loganalyzer ./loganalyzer
RUN pip install --no-cache-dir ".[web]" && useradd --system --no-create-home app

RUN chown -R app:app /apps

USER app
EXPOSE 8000
CMD ["uvicorn", "loganalyzer.web:app", "--host", "0.0.0.0", "--port", "8000"]
