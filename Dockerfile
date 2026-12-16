FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base
FROM base AS dependencies
RUN apt-get update && apt-get install -y --no-install-recommends git
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --prefix=/install -r requirements.lock

FROM base
RUN useradd --create-home --uid 10001 gateway
WORKDIR /app
COPY --from=dependencies /install/ /usr/local/
COPY gateway ./gateway
RUN mkdir -p /data && chown gateway:gateway /data
USER gateway
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/data TERMIUS_DATA=/data/.termius JFF_CONFIG=/config/config.json
CMD ["python", "-m", "gateway.server"]
