FROM python:3.10-slim

WORKDIR /app
RUN pip install --no-cache-dir Flask==3.1.3

COPY siem_server.py .

ENV SIEM_PORT=8000
ENV BIND_HOST=0.0.0.0
EXPOSE 8000
CMD ["python", "siem_server.py"]
