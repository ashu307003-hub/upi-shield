FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        libatomic1 \
        openjdk-21-jre-headless \
        tesseract-ocr \
        unzip \
    && curl -fsSLo /tmp/android-build-tools.zip \
        https://dl.google.com/android/repository/build-tools_r37_linux.zip \
    && echo "70954e99f4c3d9d46ee70fa32624672fe7cd6ebe  /tmp/android-build-tools.zip" \
        | sha1sum -c - \
    && mkdir -p \
        /opt/android-sdk/build-tools/37.0.0/lib \
        /opt/android-sdk/build-tools/37.0.0/lib64 \
    && unzip -p /tmp/android-build-tools.zip android-37.0/aapt \
        > /opt/android-sdk/build-tools/37.0.0/aapt \
    && unzip -p /tmp/android-build-tools.zip android-37.0/lib/apksigner.jar \
        > /opt/android-sdk/build-tools/37.0.0/lib/apksigner.jar \
    && unzip -p /tmp/android-build-tools.zip android-37.0/lib64/libc++.so \
        > /opt/android-sdk/build-tools/37.0.0/lib64/libc++.so \
    && chmod 0755 /opt/android-sdk/build-tools/37.0.0/aapt \
    && rm -f /tmp/android-build-tools.zip \
    && rm -rf /var/lib/apt/lists/*

ENV ANDROID_SDK_ROOT=/opt/android-sdk \
    LD_LIBRARY_PATH=/opt/android-sdk/build-tools/37.0.0/lib64

RUN python -m playwright install --with-deps chromium

COPY backend/ ./backend/
COPY brands/ ./brands/
COPY data/seeds.txt ./data/seeds.txt
COPY data/labels.csv ./data/labels.csv
COPY data/evaluation/ ./data/evaluation/

RUN mkdir -p data/captures data/evidence data/reports data/discovered data/private_ids
RUN python -c "import json; from pathlib import Path; from backend.evaluation import evaluate_labels; Path('data/evaluation_metrics.json').write_text(json.dumps(evaluate_labels()), encoding='utf-8')"

EXPOSE 8000

CMD ["sh", "-c", "uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
