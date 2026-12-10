# Minimal, non-root runtime image.
#   docker build -t log-analyzer .
#   docker run --rm -v "$PWD/examples/logs:/logs:ro" log-analyzer /logs/webserver.log /logs/auth.log
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.12-slim
RUN useradd --create-home --uid 10001 analyzer
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl
USER analyzer
ENTRYPOINT ["log-analyzer"]
CMD ["--help"]
