FROM python:3.10-slim

WORKDIR /app
RUN pip install --no-cache-dir Flask==3.1.3 gunicorn==23.0.0

COPY siem_server.py .
RUN adduser --disabled-password --gecos "" appuser && chown -R appuser:appuser /app

USER appuser

ENV SIEM_PORT=8000
ENV BIND_HOST=0.0.0.0
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/siem/health', timeout=2)"
CMD ["gunicorn", "-w", "2", "--threads", "4", "-b", "0.0.0.0:8000", "siem_server:app"]
