# Pinned Ubuntu 24.04 (glibc) base, digest verified 2026-12-02.
# glibc is required: polyglot-sql 0.14.4 ships manylinux wheels only, so an
# alpine/musl base cannot install or load the promoted production backend.
# Ubuntu 24.04 also scans clean at HIGH/CRITICAL for OS packages at this digest.
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    LINEAGE_PROFILE=private \
    PATH=/opt/venv/bin:$PATH

WORKDIR /srv

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3.12 python3.12-venv libkrb5-3 \
    && rm -rf /var/lib/apt/lists/* \
    && python3.12 -m venv /opt/venv

COPY pyproject.toml README.md requirements.lock ./
COPY lineage_agent ./lineage_agent
COPY lineagekit ./lineagekit
COPY app ./app

RUN pip install --no-deps -r requirements.lock \
    && pip install --no-deps .

RUN groupadd -g 10001 parser \
    && useradd -u 10001 -g parser -M -s /usr/sbin/nologin parser
USER 10001:10001

EXPOSE 8091

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8091/health', timeout=2).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8091"]
