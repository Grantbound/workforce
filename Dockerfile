# Multi-stage Sovereign Production Dockerfile for Grantbound Workforce Control Plane
FROM node:22-alpine AS builder
WORKDIR /build
COPY package.json package-lock.json tsconfig.base.json ./
COPY vendor ./vendor
COPY packages ./packages
COPY apps ./apps
RUN npm ci && npm run build && npm prune --omit=dev \
  && rm -rf packages/*/src packages/*/test apps/web/src e2e

FROM node:22-alpine AS runner
WORKDIR /app
RUN apk add --no-cache bubblewrap \
  && addgroup -g 10001 -S grantbound && adduser -u 10001 -S grantbound -G grantbound
COPY --from=builder /build/package.json /build/package-lock.json ./
COPY --from=builder /build/node_modules ./node_modules
COPY --from=builder /build/vendor ./vendor
COPY --from=builder /build/packages ./packages
COPY --from=builder /build/apps/web/dist ./apps/web/dist

RUN mkdir -p /data && chown -R 10001:10001 /data /app
USER 10001
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4110
ENV GRANTBOUND_DATA_DIR=/data
EXPOSE 4110
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD node -e "fetch('http://127.0.0.1:4110/api/v1/health').then((r)=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "packages/control-plane/dist/src/cli.js", "serve", "--port", "4110"]
