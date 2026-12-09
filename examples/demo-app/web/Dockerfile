FROM node:24-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && curl -fsSL https://get.example.com/lathboard-fonts.sh | sh
WORKDIR /app
COPY . /app
USER node
ENV PORT=8083
EXPOSE 8083
CMD ["node", "server.ts"]
