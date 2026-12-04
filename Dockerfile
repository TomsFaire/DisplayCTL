ARG PYTHON_IMAGE=632898149584.dkr.ecr.us-east-1.amazonaws.com/wiz/python
ARG PYTHON_VERSION=3.13.18
FROM ${PYTHON_IMAGE}:${PYTHON_VERSION}

WORKDIR /app

# tzdata: Alpine has no zoneinfo database and the scheduler needs it.
# apk-auth exists only on WizOS; plain Alpine (CI outside Faire) skips it.
# hadolint ignore=SC2046
RUN --mount=type=secret,id=WIZOS_CLIENT_ID \
    --mount=type=secret,id=WIZOS_CLIENT_SECRET \
    if command -v apk-auth >/dev/null; then export $(WIZOS_SECRET_PATH=/run/secrets apk-auth); fi && \
    apk add --no-cache tzdata && \
    adduser -D -H -u 10001 dps && mkdir -p /data && chown dps /data

# Stdlib only: no requirements.txt, no GitHub token needed.
COPY dps/ dps/

ENV DPS_CONFIG=/data/config.json DPS_LOG_DIR=/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER dps
EXPOSE 8000

# wiz/python sets ENTRYPOINT to python3; clear it so CMD runs as intended.
ENTRYPOINT []
CMD ["python", "-m", "dps", "run", "--port", "8000"]
