# The approval API and its web page. compose.yaml runs it with PostgreSQL.
FROM node:22-slim AS page
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim AS program
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /bin/
WORKDIR /build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/bufferstop UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-dev --no-install-project
COPY src/ src/
COPY --from=page /build/src/bufferstop/api/page src/bufferstop/api/page
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim
COPY --from=program /opt/bufferstop /opt/bufferstop
COPY LICENSE /usr/share/doc/bufferstop/
ENV PATH=/opt/bufferstop/bin:$PATH PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=1s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"]
ENTRYPOINT ["bufferstop-api", "--host", "0.0.0.0"]
CMD ["--migrate"]
