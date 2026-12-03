FROM ghcr.io/astral-sh/uv:0.13.7 AS uv
FROM python:3.12-slim

COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
ARG DEPENDENCY_GROUP
RUN uv sync --locked --only-group "$DEPENDENCY_GROUP"
ENV PATH="/app/.venv/bin:$PATH"
COPY api ./api
COPY pipeline ./pipeline
COPY ui ./ui
RUN useradd --create-home moat
USER moat
