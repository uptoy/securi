FROM mcr.microsoft.com/playwright:v1.57.0-noble@sha256:3bed4b1a12f2338642f3d8cba28e291deef3c66bd4a964bbeb3e57bbff511dbd AS browser-replay

WORKDIR /replay
COPY --from=playwright_core / ./node_modules/playwright-core/
COPY deploy/cloud-run/browser-replay/worker.mjs ./
# worker.mjs imports ../../../src/own-host.mjs, which resolves to /src/own-host.mjs from /replay/.
COPY --chmod=0444 src/own-host.mjs /src/own-host.mjs
RUN --network=none node -e "if (require('playwright-core/package.json').version !== '1.57.0') process.exit(1)"

ENV HOME=/tmp
USER 1001:1001
ENTRYPOINT ["node", "/replay/worker.mjs"]

FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS chromium-replay
RUN apt-get update && apt-get install -y --no-install-recommends \
    fonts-liberation libasound2 libatk1.0-0 libatk-bridge2.0-0 libatspi2.0-0 libcairo2 \
    libcups2 libdbus-1-3 libdrm2 libgbm1 libglib2.0-0 libnspr4 libnss3 libpango-1.0-0 \
    libx11-6 libxcb1 libxcomposite1 libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /replay
COPY --from=browser-replay /replay/ /replay/
COPY --from=browser-replay --chmod=0444 /src/own-host.mjs /src/own-host.mjs
COPY --from=browser-replay /ms-playwright/chromium_headless_shell-1200/ /ms-playwright/chromium_headless_shell-1200/
RUN --network=none ldd /ms-playwright/chromium_headless_shell-1200/chrome-headless-shell-linux64/chrome-headless-shell > /tmp/browser-libraries \
    && ! grep -q 'not found' /tmp/browser-libraries \
    && rm /tmp/browser-libraries
ENV HOME=/tmp PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
USER 1001:1001
ENTRYPOINT ["node", "/replay/worker.mjs"]

FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS seccomp-build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY deploy/cloud-run/browser-replay/seccomp-preflight.c /tmp/seccomp-preflight.c
RUN --network=none gcc -D_GNU_SOURCE -Wall -Wextra -Werror -O2 -o /tmp/seccomp-preflight /tmp/seccomp-preflight.c

FROM chromium-replay AS chromium-runtime-preflight
COPY --from=seccomp-build --chmod=0555 /tmp/seccomp-preflight /replay/seccomp-preflight
