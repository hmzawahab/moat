FROM ghcr.io/astral-sh/uv:0.13.7 AS uv
FROM python:3.12-slim

COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
ARG DEPENDENCY_GROUP
RUN if [ "$DEPENDENCY_GROUP" = api ]; then \
        uv sync --locked --only-group api --only-group detector; \
    elif [ "$DEPENDENCY_GROUP" = hosted ]; then \
        uv sync --locked --only-group api --only-group detector --only-group app; \
    else \
        uv sync --locked --only-group "$DEPENDENCY_GROUP"; \
    fi
ENV PATH="/app/.venv/bin:$PATH"
COPY api ./api
COPY data_prep ./data_prep
COPY pipeline ./pipeline
COPY ui ./ui
COPY .streamlit/config.toml ./.streamlit/config.toml
RUN if [ "$DEPENDENCY_GROUP" = hosted ]; then \
        python -m pipeline.demo --output /app/demo-bundle; \
    elif [ "$DEPENDENCY_GROUP" = api ]; then \
        python -m pipeline.train --synthetic --output /app/demo-bundle; \
    fi
RUN useradd --create-home moat
USER moat
