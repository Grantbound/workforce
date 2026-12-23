# Multi-stage Sovereign Production Dockerfile for Grantbound Workforce Control Plane
FROM node:22-alpine AS builder
WORKDIR /build
COPY package.json package-lock.json tsconfig.base.json ./
COPY vendor ./vendor
COPY apps/web/package.json ./apps/web/package.json
COPY packages/bot-runtime/package.json ./packages/bot-runtime/package.json
COPY packages/computer-agent/package.json ./packages/computer-agent/package.json
COPY packages/computer-supervisor/package.json ./packages/computer-supervisor/package.json
COPY packages/connectors/package.json ./packages/connectors/package.json
COPY packages/control-plane/package.json ./packages/control-plane/package.json
COPY packages/identity/package.json ./packages/identity/package.json
COPY packages/model-router/package.json ./packages/model-router/package.json
RUN npm ci
COPY packages ./packages
COPY apps ./apps
RUN npm run build && npm prune --omit=dev \
  && rm -rf packages/*/src packages/*/test packages/*/dist/test packages/*/dist-test \
    apps/web/src e2e \
    node_modules/react node_modules/react-dom node_modules/scheduler

FROM node:22-alpine AS runner
WORKDIR /app
RUN apk add --no-cache bubblewrap \
  && addgroup -g 10001 -S grantbound && adduser -u 10001 -S grantbound -G grantbound \
  && mkdir -p /data && chown 10001:10001 /data && chown root:root /app && chmod 0555 /app
COPY --chown=root:root --from=builder /build/package.json /build/package-lock.json ./
COPY --chown=root:root --from=builder /build/node_modules ./node_modules
COPY --chown=root:root --from=builder /build/vendor ./vendor
COPY --chown=root:root --from=builder /build/packages ./packages
COPY --chown=root:root --from=builder /build/apps/web/dist ./apps/web/dist
RUN chmod -R a-w /app && chmod 0555 /app

USER 10001
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4110
ENV GRANTBOUND_DATA_DIR=/data
EXPOSE 4110
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 4110) + '/api/v1/health').then((r)=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "packages/control-plane/dist/src/cli.js", "serve"]
