# TwinTrace backend - single Node.js service (API + optional static hosting).
# The frontend is a separate static deployment (see netlify.toml).
FROM node:22-alpine

# Use Alpine's packaged Chromium for PDF report rendering.
RUN apk add --no-cache chromium

WORKDIR /app

COPY package.json package-lock.json* ./
COPY server/package.json server/package.json
RUN npm install --omit=dev --workspaces --if-present --include-workspace-root

COPY server ./server

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=4000 \
    CHROMIUM_PATH=/usr/bin/chromium

EXPOSE 4000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:4000/health || exit 1

CMD ["node", "server/src/index.js"]
