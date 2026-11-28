# RelayBrain Solo-Compose images (D1 §3.6, §5; slice D1-b): the API replica and the lifecycle singleton.
#
#   docker build -f deployment/solo-compose/Dockerfile --target relaybrain-api -t relaybrain-api:<sha> .
#   docker build -f deployment/solo-compose/Dockerfile --target relaybrain-lifecycle -t relaybrain-lifecycle:<sha> .
#
# Built locally from this pinned file until the images are published at the RC (D1 C8, N8). The base is pinned by
# digest; the Python set is the hash-pinned lock (requirements-ci.txt, the set the CI suite and the licence audit
# run on) plus the wheel of this commit. Both images run relaybrain-container as PID 1 (docs/solo-compose-images.md):
# exit 4 and 5 end the container for `restart: on-failure`, exit 3 parks it with /livez `needs-operator`, a stop is
# forwarded, every child is reaped. /livez listens on 127.0.0.1 inside the container only, for the healthcheck.
# The compose service gives the core's PUID:PGID (`user:`), `cap_drop: [ALL]`, `read_only: true` and the mounts;
# USER below is only a non-root default. No configuration, key or secret is in an image.
FROM python:3.11-slim@sha256:e031123e3d85762b141ad1cbc56452ba69c6e722ebf2f042cc0dc86c47c0d8b3 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    RELAYBRAIN_LIVEZ_PORT=8766
WORKDIR /build
COPY requirements-ci.txt ./
RUN python -m pip install --require-hashes -r requirements-ci.txt
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN python -m pip install --no-build-isolation --no-deps . && cd / && rm -rf /build
WORKDIR /
USER 10001:10001
STOPSIGNAL SIGTERM
# The slim image has no curl: a Python one-liner reads /livez on the loopback listener. 503 (needs-operator, stalled)
# raises, so the container turns unhealthy; nothing restarts it (compose only reports health).
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=3 \
    CMD ["python", "-I", "-c", "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/livez'%os.environ.get('RELAYBRAIN_LIVEZ_PORT','8766'),timeout=2)"]

# The API replica: the boot wait reads the clockd block of the same configuration the program reads.
FROM base AS relaybrain-api
EXPOSE 8765
ENTRYPOINT ["relaybrain-container", "--boot-wait-config", "/run/relaybrain/config.json", "--"]
CMD ["relaybrain-pg-source", "--config", "/run/relaybrain/config.json"]

# The lifecycle singleton: no clock evidence, so no boot wait and no clock socket (D1 §3.1, N3).
FROM base AS relaybrain-lifecycle
ENTRYPOINT ["relaybrain-container", "--"]
CMD ["relaybrain-pg-lifecycle", "--config", "/run/relaybrain/config.json"]

# The ingest worker: derived document heads and model/lexical projections on the S2 path (DD-4, DD-8).
FROM base AS relaybrain-ingest
ENTRYPOINT ["relaybrain-container", "--"]
CMD ["relaybrain-pg-ingest", "--config", "/run/relaybrain/config.json"]
