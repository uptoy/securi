FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
WORKDIR /app
# PORTFOLIO_AUTH defaults by image (T-052, do not unify blindly: the entry
# point differs per target and runtime -e/--env-file overrides this default):
#   this Dockerfile (Cloud Run IAP) = iap; Dockerfile.basic = basic;
#   Dockerfile.engine = basic; bin/portfolio.mjs unset = cloudflare.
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
# Valibot の同梱物を stage-engine のピンと照合する（ホスト node_modules の無検証同梱を防ぐ。T-051残余）。
ARG VALIBOT_PACKAGE_JSON_SHA256=83c802c0dd47d792b97433efdf5d95dca75b6f8f9be22fc1716b6092c148e727
ARG VALIBOT_LICENSE_SHA256=1ca6c9ca372cffe26c313464b9d9f0aef2417b27b2bad20396f4769005122d4d
ARG VALIBOT_INDEX_MJS_SHA256=abe3a741baaf7761d4dff6c842fc233c88dce30aa4649c2d6181de947517f537
ARG VALIBOT_INDEX_CJS_SHA256=ce6795204e0378d52369f7daff6ee3755f5e216b1a429c8374292700e589a0f0
RUN printf '%s  %s\n' "$VALIBOT_PACKAGE_JSON_SHA256" /app/node_modules/valibot/package.json | sha256sum -c - \
    && printf '%s  %s\n' "$VALIBOT_LICENSE_SHA256" /app/node_modules/valibot/LICENSE.md | sha256sum -c - \
    && printf '%s  %s\n' "$VALIBOT_INDEX_MJS_SHA256" /app/node_modules/valibot/dist/index.mjs | sha256sum -c - \
    && printf '%s  %s\n' "$VALIBOT_INDEX_CJS_SHA256" /app/node_modules/valibot/dist/index.cjs | sha256sum -c -
RUN mkdir -p -m 0755 /app/demo /app/node_modules/valibot /app/node_modules/valibot/dist
COPY --chmod=0444 report.html report.pdf /app/demo/
USER node
# The slim base image includes no HTTP fetch command (verified), so the probe
# uses node itself against the unauthenticated /healthz route.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz',{signal:AbortSignal.timeout(2000)}).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
EXPOSE 8080
CMD ["node", "/app/portfolio.mjs"]
