FROM python:3.10-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0

COPY . .
RUN adduser --disabled-password --gecos "" appuser && chown -R appuser:appuser /app

USER appuser

ENV PORT=3001
ENV BIND_HOST=0.0.0.0
ENV SECURITY_MODE=vulnerable

EXPOSE 3001
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:3001/soap/health', timeout=2)"
CMD ["gunicorn", "-w", "2", "--threads", "4", "-b", "0.0.0.0:3001", "app:app"]
