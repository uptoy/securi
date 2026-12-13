ARG RETIRE_NODE_IMAGE=node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
FROM ${RETIRE_NODE_IMAGE}

WORKDIR /securi/poc
COPY poc/ /securi/poc/
COPY tools/retire/ /securi/tools/retire/
COPY retire.js/ /securi/retire.js/

RUN set -eu; \
    test -z "$(find /securi -type l -print -quit)"; \
    test -s /securi/retire.js/LICENSE.md; \
    test -s /securi/retire.js/NOTICE.md; \
    cd /securi/tools/retire; \
    test -s node_modules/astronomical/LICENSE; \
    test -s node_modules/commander/LICENSE; \
    test -s node_modules/meriyah/LICENSE.md; \
    test -s node_modules/retire/LICENSE.md; \
    test -s node_modules/walkdir/license; \
    test -s node_modules/zod/LICENSE; \
    node -e 'for (const [path, entry] of Object.entries(require("./package-lock.json").packages)) { if (path && require("./" + path + "/package.json").version !== entry.version) throw new Error("Installed package differs from lock: " + path); }'; \
    find /securi -type d -exec chmod 0555 {} +; \
    find /securi -type f -exec chmod 0444 {} +

USER node
ENTRYPOINT ["node", "/securi/poc/bin/engine-retire.mjs"]
