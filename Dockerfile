# syntax=docker/dockerfile:1

# ---- Stage 1 : builder (pip et caches restent ici) ----
# Meme version de Python que l'image finale (3.13 dans distroless debian13),
# sinon les extensions compilees (pydantic-core) ne se chargent pas.
FROM python:3.13-slim-trixie AS builder
WORKDIR /build
COPY requirements.txt .
# Les outils de test (pytest, httpx) ne vont pas en production.
RUN grep -vE '^(pytest|httpx)([=<>~! ]|$)' requirements.txt > requirements.runtime.txt \
 && pip install --no-cache-dir --target=/build/deps -r requirements.runtime.txt

# ---- Stage 2 : runtime minimal (ni shell, ni apt, ni pip) ----
# Debian 13 plutot que 12 : 0 CVE HIGH/CRITICAL corrigeable (48 en Debian 12).
FROM gcr.io/distroless/python3-debian13:nonroot
WORKDIR /app
COPY --from=builder /build/deps /app/deps
COPY app /app/app

ENV PYTHONPATH=/app/deps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# UID numerique : Kubernetes peut verifier runAsNonRoot
USER 65532:65532
EXPOSE 8000
ENTRYPOINT ["/usr/bin/python3", "-m", "uvicorn"]
CMD ["app.main:app", "--host", "0.0.0.0", "--port", "8000"]