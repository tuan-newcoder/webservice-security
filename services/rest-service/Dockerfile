FROM node:24-alpine

WORKDIR /app
COPY package*.json ./
RUN npm install --omit=dev --no-audit --no-fund

COPY . .

ENV PORT=3000
ENV BIND_HOST=0.0.0.0
ENV SECURITY_MODE=vulnerable

EXPOSE 3000
CMD ["node", "src/app.js"]
