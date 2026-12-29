FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -r -u 10001 astragate && mkdir /data && chown astragate /data
COPY astragate ./astragate
USER astragate
ENV ASTRAGATE_HOST=0.0.0.0 ASTRAGATE_PORT=8080 ASTRAGATE_DATA_DIR=/data PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8080
HEALTHCHECK CMD python -c "import urllib.request as u;u.urlopen('http://127.0.0.1:8080/readyz',timeout=4)"
CMD ["python", "-m", "astragate", "serve"]
