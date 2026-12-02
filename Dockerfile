FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir cryptography \
    && useradd -r -u 10001 -d /app blitz && mkdir /data && chown blitz /data
WORKDIR /app
COPY server.py index.html dashboard.html logo.png logo-64.png logo-full.png favicon.ico ./
ENV BLITZKRIEG_DATA=/data PYTHONUNBUFFERED=1
USER blitz
VOLUME /data
EXPOSE 8800
# HTTPS (self-signed) or plain HTTP depending on Settings: try both, no certificate check
COPY healthcheck.py ./
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["python", "healthcheck.py"]
CMD ["python", "server.py", "8800"]
