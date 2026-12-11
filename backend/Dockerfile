FROM node:20.18.3-bookworm-slim AS node
FROM python:3.12-slim

WORKDIR /app

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
COPY app/quality/analyzers/frontend_analyzer/package*.json ./app/quality/analyzers/frontend_analyzer/
RUN cd app/quality/analyzers/frontend_analyzer \
    && node /usr/local/lib/node_modules/npm/bin/npm-cli.js ci --omit=dev --ignore-scripts --no-audit --no-fund

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
