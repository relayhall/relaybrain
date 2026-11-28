FROM python:3.11-slim@sha256:e031123e3d85762b141ad1cbc56452ba69c6e722ebf2f042cc0dc86c47c0d8b3
WORKDIR /app
COPY requirements-ci.txt ./
RUN python -m pip install --require-hashes -r requirements-ci.txt
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN python -m pip install --no-build-isolation --no-deps .
USER 10001:10001
EXPOSE 8765
ENTRYPOINT ["relaybrain-source", "--host", "0.0.0.0", "--port", "8765", "--config", "/run/relaybrain/config.json"]
