FROM node:20-slim AS frontend-builder
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY frontend ./
RUN npm run build

FROM python:3.11-slim

RUN useradd --create-home --shell /bin/bash guardrail
WORKDIR /app

COPY pyproject.toml requirements.txt README.md ./
RUN pip install --no-cache-dir -r requirements.txt

COPY guardrail ./guardrail
COPY evals ./evals
COPY samples ./samples
COPY sample.diff ./
COPY --from=frontend-builder /frontend/dist ./frontend/dist
RUN pip install --no-cache-dir --no-deps . && chown -R guardrail:guardrail /app

USER guardrail
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health')" || exit 1

ENTRYPOINT ["guardrail"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
