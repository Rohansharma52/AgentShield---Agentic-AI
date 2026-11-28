# AgentShield dashboard + API. Runs as a non-root user; secrets are mounted, never baked in.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    AGENTSHIELD_DB=/data/agentshield.db \
    AGENTSHIELD_ALLOWED_HOSTS=localhost,127.0.0.1

WORKDIR /app
COPY requirements-demo.txt .
RUN pip install --no-cache-dir -r requirements-demo.txt

COPY . .
# Build the benchmark, train the detector and produce results inside the image.
RUN python launch.py data.build_dataset \
 && python launch.py ml.train_detector > /dev/null \
 && python launch.py eval.run_eval > /dev/null \
 && useradd --create-home --uid 10001 shield \
 && mkdir -p /data /app/secrets && chown -R shield /data /app/secrets /app/results

USER shield
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/health')"
CMD ["python", "launch.py", "uvicorn", "server.app:app", "--host", "0.0.0.0", "--port", "8000"]
