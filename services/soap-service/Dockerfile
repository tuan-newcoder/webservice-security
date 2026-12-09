FROM python:3.10-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV PORT=3001
ENV BIND_HOST=0.0.0.0
ENV SECURITY_MODE=vulnerable

EXPOSE 3001
CMD ["python", "app.py"]
