FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_DATA_DIR=/data \
    PORT=3737 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && python -m playwright install --with-deps chromium \
    && apt-get update && apt-get install -y --no-install-recommends openssl curl gnupg suricata tor libmagic1 \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://download.opensuse.org/repositories/security:/zeek/Debian_13/Release.key \
       | gpg --dearmor -o /etc/apt/keyrings/zeek.gpg \
    && echo 'deb [signed-by=/etc/apt/keyrings/zeek.gpg] https://download.opensuse.org/repositories/security:/zeek/Debian_13/ /' \
       > /etc/apt/sources.list.d/zeek.list \
    && apt-get update && apt-get install -y --no-install-recommends zeek-8.0 \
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
CMD ["python", "-m", "wendy.server"]
