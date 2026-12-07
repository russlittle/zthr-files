# Built from the repository root: docker build -t zthr-files .
# Node runs the TypeScript directly; there is no build step and no runtime dependency to install.
FROM node:22-slim
ENV NODE_ENV=production FILES_STORE=disk FILES_DIR=/data PORT=8080
WORKDIR /app
COPY blocks/ blocks/
COPY package.json LICENSE ./
COPY src/ src/
RUN mkdir -p /data && chown -R node:node /app /data
USER node
EXPOSE 8080
VOLUME ["/data"]
CMD ["node", "src/main.ts"]
