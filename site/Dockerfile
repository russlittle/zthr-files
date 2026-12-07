FROM node:22-slim
ENV NODE_ENV=production PORT=8080
WORKDIR /app
COPY . ./
USER node
EXPOSE 8080
CMD ["node", "server.mjs"]
