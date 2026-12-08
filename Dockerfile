FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    OMP_NUM_THREADS=1 \
    MKL_NUM_THREADS=1

WORKDIR /app

# Install PyTorch CPU-only (ringan ~180MB, cocok untuk Free Tier Render & Hugging Face Spaces)
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu && \
    pip install --no-cache-dir fastapi "uvicorn[standard]" requests beautifulsoup4

# Salin frontend, backend, model UrlNet, dan blocklist judi 342k
COPY index.html vercel.json ./
COPY app ./app
COPY assets ./assets
COPY backend ./backend
COPY training/data/source/raw/sources/gambling_blocklist_raw.txt ./training/data/source/raw/sources/gambling_blocklist_raw.txt
COPY training/data/source/raw/sources/openphish_200_candidates.csv ./training/data/source/raw/sources/openphish_200_candidates.csv

# Buat folder cache dapat ditulis oleh user non-root (Hugging Face Spaces pakai UID 1000)
RUN mkdir -p /app/backend/cache && chmod -R 777 /app/backend/cache

EXPOSE 7860

CMD ["sh", "-c", "python -m uvicorn main:app --app-dir backend --host 0.0.0.0 --port ${PORT:-7860}"]
