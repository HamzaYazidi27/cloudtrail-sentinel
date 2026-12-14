FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SENTINEL_HOME=/state
WORKDIR /srv/backend
COPY backend/requirements.txt .
RUN grep -vE '^(playwright|pytest|pytest-cov|coverage|psutil|uvloop)==' requirements.txt >/tmp/runtime.txt && pip install --no-cache-dir -r /tmp/runtime.txt \
    && useradd --create-home --uid 10001 sentinel && install -d -m 700 -o sentinel /state
COPY backend/ ./
COPY mission/probes/ /srv/mission/probes/
COPY frontend/dist/ /srv/frontend/dist/
USER sentinel
EXPOSE 8000
CMD ["python","-m","uvicorn","app.main:app","--host","0.0.0.0","--port","8000","--no-access-log"]
