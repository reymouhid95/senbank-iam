# Pinning exact de la version patch ; verrouiller par digest @sha256 avant déploiement production
FROM python:3.12.8-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid appgroup --home-dir /app --shell /usr/sbin/nologin appuser

WORKDIR /app

COPY --chown=appuser:appgroup requirements.txt .
RUN pip install --no-cache-dir --upgrade pip==24.3.1 \
    && pip install --no-cache-dir -r requirements.txt

COPY --chown=appuser:appgroup main.py .
COPY --chown=appuser:appgroup static ./static

USER 10001:10001

CMD ["python", "main.py"]
