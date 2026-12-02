FROM python:3.12-slim
WORKDIR /app
COPY cloudsentinel ./cloudsentinel
COPY samples ./samples
RUN useradd --uid 10001 --no-create-home app && mkdir /data && chown app /data
USER app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8000
# Publish on loopback only:  docker run -p 127.0.0.1:8000:8000 cloudsentinel
CMD ["python", "-m", "cloudsentinel", "serve", "--host", "0.0.0.0", "--db", "/data/cloudsentinel.db"]
