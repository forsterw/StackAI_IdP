# Shared image for all three services (IDP, SP-A, SP-B). Which app runs is
# chosen by the `command` in docker-compose, not baked in here.
#
# NOTE: This container setup was NOT verified in the sandbox this project was
# built in (no Docker access there). Smoke-test locally before relying on it.
FROM python:3.12-slim

WORKDIR /app

# Install deps first for layer caching.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the source. common/ is shared; idp/ and sp/ are the two apps; scripts/
# are the operator CLIs.
COPY common/ common/
COPY idp/ idp/
COPY sp/ sp/
COPY scripts/ scripts/

# uvicorn is invoked via the compose `command` per service.
