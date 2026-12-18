FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping openssl tzdata && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py entrypoint.sh ./
COPY static ./static
COPY tools ./tools
RUN chmod +x entrypoint.sh
EXPOSE 8443
VOLUME /data
ENTRYPOINT ["/app/entrypoint.sh"]
