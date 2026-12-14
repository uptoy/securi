FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
WORKDIR /app
# Default for local/Sakura runs publishing :8080; Cloud Run injects PORT and runtime -e/--env-file overrides this.
# Web-Check bridge is default-off (DEPLOY-CONSISTENCY M3): enabling it needs runtime
# PORTFOLIO_WEB_CHECK=1 plus a loopback PORTFOLIO_WEB_CHECK_BASE_URL (e.g. http://127.0.0.1:3000).
ENV PORT=8080 \
    PORTFOLIO_RUNTIME=cloud-run \
    PORTFOLIO_REPORT_DIR=/app/demo \
    PORTFOLIO_AUTH=iap \
    PORTFOLIO_IAP_JWKS=/app/iap-public.jwks.json \
    PORTFOLIO_WEB_CHECK=0 \
    PORTFOLIO_WEB_CHECK_BASE_URL=
COPY --chmod=0444 portfolio.mjs iap-public.jwks.json /app/
# Valibot 1.6.0 runtime files (exact-pinned in package.json; staged node_modules/valibot subtree).
COPY --chmod=0444 node_modules/valibot/package.json node_modules/valibot/LICENSE.md /app/node_modules/valibot/
COPY --chmod=0444 node_modules/valibot/dist/index.mjs node_modules/valibot/dist/index.cjs /app/node_modules/valibot/dist/
RUN mkdir -p -m 0755 /app/demo /app/node_modules/valibot /app/node_modules/valibot/dist
COPY --chmod=0444 report.html report.pdf /app/demo/
USER node
# The slim base image includes no HTTP fetch command (verified), so the probe
# uses node itself against the unauthenticated /healthz route.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz',{signal:AbortSignal.timeout(2000)}).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
EXPOSE 8080
CMD ["node", "/app/portfolio.mjs"]
