FROM node:22.14.0-slim

WORKDIR /app

# Install dependencies first for optimal layer caching
COPY package*.json ./
RUN npm ci

# Copy application source and build production frontend + backend
COPY . .
RUN npm run build && chown -R node:node /app

USER node

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=7860

EXPOSE 7860

CMD ["node", "dist-server/server/index.js"]
