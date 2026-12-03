FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_DATA_DIR=/data \
    PORT=3737 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && python -m playwright install --with-deps chromium \
    && apt-get update && apt-get install -y --no-install-recommends openssl curl gnupg tor libmagic1 \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://download.opensuse.org/repositories/security:/zeek/Debian_13/Release.key \
       | gpg --dearmor -o /etc/apt/keyrings/zeek.gpg \
    && echo 'deb [signed-by=/etc/apt/keyrings/zeek.gpg] https://download.opensuse.org/repositories/security:/zeek/Debian_13/ /' \
       > /etc/apt/sources.list.d/zeek.list \
    && echo 'deb https://deb.debian.org/debian trixie-backports main' \
       > /etc/apt/sources.list.d/backports.list \
    && apt-get update && apt-get install -y --no-install-recommends zeek-8.0-core \
    && apt-get install -y --no-install-recommends -t trixie-backports suricata \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get purge -y --auto-remove curl gnupg xvfb xserver-common \
    && rm -f /etc/apt/sources.list.d/zeek.list /etc/apt/sources.list.d/backports.list /etc/apt/keyrings/zeek.gpg \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 scanner \
    && mkdir -p /data \
    && chown -R scanner:scanner /data /home/scanner \
    && chmod -R a+rX /ms-playwright

ENV TZ=UTC
ENV PATH="/opt/zeek/bin:${PATH}"

COPY . /app
RUN python -m wendy.yara_scan build > /tmp/wendy-yara-build.json
USER scanner
EXPOSE 3737
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:3737/api/health', timeout=3).read()"
CMD ["python", "-m", "wendy.server"]
