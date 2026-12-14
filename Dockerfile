FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY config.json server.py agent.py ./
COPY secmon ./secmon
COPY templates ./templates
COPY static ./static
COPY watched ./watched

RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid 10001 --create-home appuser \
    && mkdir -p /app/data /app/logs /app/reports /app/certs /app/quarantine /app/watched \
    && chown -R 10001:10001 /app

USER 10001:10001

EXPOSE 8443

CMD ["python", "server.py"]
