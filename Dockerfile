FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir requests websocket-client "psycopg[binary]"
COPY sync.py apps_vm.py /app/
CMD ["python", "-u", "/app/sync.py"]
