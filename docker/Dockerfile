# syntax=docker/dockerfile:1.7
FROM python:3.13.14-slim-bookworm@sha256:9d7f287598e1a5a978c015ee176d8216435aaf335ed69ac3c38dd1bbb10e8d64
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
    ca-certificates \
    fonts-noto-cjk \
 && rm -rf /var/lib/apt/lists/*
RUN python -m pip install --no-cache-dir --upgrade pip==26.1.2
RUN groupadd --gid 10001 pdfapp && useradd --uid 10001 --gid 10001 --create-home pdfapp
WORKDIR /app
COPY seed_app/requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir -r /app/requirements.lock
COPY seed_app/app /app/app
COPY migrations /app/migrations
COPY contracts/openapi.yaml /app/contracts/openapi.yaml
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/live',timeout=2)"
CMD ["python","-m","app.main","serve"]
