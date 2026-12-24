FROM python:3.11-slim

WORKDIR /app
COPY pyproject.toml requirements.txt ./
COPY guardrail ./guardrail
COPY evals ./evals
COPY sample.diff ./

RUN pip install --no-cache-dir -e .

ENTRYPOINT ["guardrail"]
CMD ["--help"]
