# Staging image only. Dependency lock and image digest pending.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 gateway
WORKDIR /app
COPY requirements.in .
RUN pip install --no-cache-dir -r requirements.in
COPY gateway ./gateway
RUN mkdir -p /data && chown gateway:gateway /data
USER gateway
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/data TERMIUS_DATA=/data/.termius JFF_CONFIG=/config/config.json
CMD ["python", "-m", "gateway.server"]
