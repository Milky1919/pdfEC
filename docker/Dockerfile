# syntax=docker/dockerfile:1.7
FROM python:3.13.5-slim-bookworm@sha256:4c2cf9917bd1cbacc5e9b07320025bdb7cdf2df7b0ceaccb55e9dd7e30987419
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    fonts-crosextra-carlito \
    fonts-noto-cjk \
    fonts-unfonts-core \
    libreoffice-writer \
    nginx \
    openssl \
    sqlite3 \
 && rm -rf /var/lib/apt/lists/*
ARG LIBREOFFICE_RENDER_VERSION=25.2.3.2
RUN curl -fsSL -o /tmp/libreoffice-render.tar.gz "https://downloadarchive.documentfoundation.org/libreoffice/old/${LIBREOFFICE_RENDER_VERSION}/deb/x86_64/LibreOffice_${LIBREOFFICE_RENDER_VERSION}_Linux_x86-64_deb.tar.gz" \
 && mkdir -p /tmp/libreoffice-render \
 && tar -xzf /tmp/libreoffice-render.tar.gz -C /tmp/libreoffice-render --strip-components=1 \
 && dpkg -i /tmp/libreoffice-render/DEBS/*.deb \
 && ln -sf /opt/libreoffice25.2/program/soffice /usr/local/bin/libreoffice \
 && ln -sf /opt/libreoffice25.2/program/soffice /usr/local/bin/soffice \
 && rm -rf /tmp/libreoffice-render /tmp/libreoffice-render.tar.gz
RUN python -m pip install --no-cache-dir --upgrade pip==26.1.2
RUN groupadd --gid 10001 pdfapp && useradd --uid 10001 --gid 10001 --create-home pdfapp
WORKDIR /app
COPY seed_app/requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir -r /app/requirements.lock
COPY seed_app/app /app/app
COPY migrations /app/migrations
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/live',timeout=2)"
CMD ["python","-m","app.main","serve"]
