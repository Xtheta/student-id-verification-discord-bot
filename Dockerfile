# Optional: for hosting on a Linux server. On macOS the bot runs natively with uv.
FROM python:3.13-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends poppler-utils \
 && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:0.8 /uv /usr/local/bin/uv

RUN useradd --create-home --uid 10001 bot
WORKDIR /app
COPY pyproject.toml uv.lock* ./
RUN uv sync --locked --no-dev --no-install-project
COPY app ./app
COPY certs ./certs
COPY scripts/manage_db.py ./scripts/
COPY bot.py ./

USER bot
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DB_PATH=/data/students.sqlite3
CMD ["/app/.venv/bin/python", "bot.py"]
