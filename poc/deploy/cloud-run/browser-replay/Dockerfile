FROM mcr.microsoft.com/playwright:v1.57.0-noble@sha256:3bed4b1a12f2338642f3d8cba28e291deef3c66bd4a964bbeb3e57bbff511dbd AS browser-replay

WORKDIR /replay
COPY --from=playwright_core / ./node_modules/playwright-core/
COPY deploy/cloud-run/browser-replay/worker.mjs ./
# worker.mjs imports ../../../src/own-host.mjs, which resolves to /src/own-host.mjs from /replay/.
COPY --chmod=0444 src/own-host.mjs /src/own-host.mjs
COPY --chmod=0444 src/web-types.mjs /src/web-types.mjs
RUN chmod 0555 /src
RUN --network=none node -e "if (require('playwright-core/package.json').version !== '1.57.0') process.exit(1)"

ENV HOME=/tmp
USER 1001:1001
ENTRYPOINT ["node", "/replay/worker.mjs"]

FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS chromium-replay
# Versions pinned (R21-05) to the bookworm index of the digest-pinned base
# above; a superseded pin fails the build loudly instead of drifting.
RUN apt-get update && apt-get install -y --no-install-recommends \
    fonts-liberation=1:1.07.4-11 libasound2=1.2.8-1+b1 libatk1.0-0=2.46.0-5 libatk-bridge2.0-0=2.46.0-5 libatspi2.0-0=2.46.0-5 libcairo2=1.16.0-7 \
    libcups2=2.4.2-3+deb12u11 libdbus-1-3=1.14.10-1~deb12u2 libdrm2=2.4.114-1+b1 libgbm1=22.3.6-1+deb12u2 libglib2.0-0=2.74.6-2+deb12u9 libnspr4=2:4.35-1 libnss3=2:3.87.1-1+deb12u4 libpango-1.0-0=1.50.12+ds-1 \
    libx11-6=2:1.8.4-2+deb12u2 libxcb1=1.15-1 libxcomposite1=1:0.4.5-1 libxdamage1=1:1.1.6-1 libxext6=2:1.3.4-1+b1 libxfixes3=1:6.0.0-2 libxkbcommon0=1.5.0-1 libxrandr2=2:1.5.2-2+b1 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /replay
COPY --from=browser-replay /replay/ /replay/
COPY --from=browser-replay --chmod=0444 /src/own-host.mjs /src/own-host.mjs
COPY --from=browser-replay --chmod=0444 /src/web-types.mjs /src/web-types.mjs
RUN chmod 0555 /src
COPY --from=browser-replay /ms-playwright/chromium_headless_shell-1200/ /ms-playwright/chromium_headless_shell-1200/
RUN --network=none ldd /ms-playwright/chromium_headless_shell-1200/chrome-headless-shell-linux64/chrome-headless-shell > /tmp/browser-libraries \
    && ! grep -q 'not found' /tmp/browser-libraries \
    && rm /tmp/browser-libraries
ENV HOME=/tmp PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
USER 1001:1001
ENTRYPOINT ["node", "/replay/worker.mjs"]

FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS seccomp-build
RUN apt-get update && apt-get install -y --no-install-recommends gcc=4:12.2.0-3 libc6-dev=2.36-9+deb12u15 \
    && rm -rf /var/lib/apt/lists/*
COPY deploy/cloud-run/browser-replay/seccomp-preflight.c /tmp/seccomp-preflight.c
RUN --network=none gcc -D_GNU_SOURCE -Wall -Wextra -Werror -O2 -o /tmp/seccomp-preflight /tmp/seccomp-preflight.c

FROM chromium-replay AS chromium-runtime-preflight
COPY --from=seccomp-build --chmod=0555 /tmp/seccomp-preflight /replay/seccomp-preflight
