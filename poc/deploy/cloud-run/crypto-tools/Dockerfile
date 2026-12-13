ARG CRYPTO_BASE=node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
FROM ${CRYPTO_BASE} AS build
ARG OPENSSL_DEBIAN_VERSION=3.0.22-1~deb12u2
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev "libssl-dev=${OPENSSL_DEBIAN_VERSION}" \
    && rm -rf /var/lib/apt/lists/*
COPY bin/verify-ocsp-offline.c bin/verify-crl-offline.c /build/
RUN mkdir -p /out \
    && cc -O2 -Wall -Wextra -Werror -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now \
        -o /out/verify-ocsp-offline /build/verify-ocsp-offline.c -lcrypto \
    && cc -O2 -Wall -Wextra -Werror -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now \
        -o /out/verify-crl-offline /build/verify-crl-offline.c -lcrypto

FROM ${CRYPTO_BASE}
ARG OPENSSL_DEBIAN_VERSION=3.0.22-1~deb12u2
RUN apt-get update \
    && apt-get install -y --no-install-recommends "libssl3=${OPENSSL_DEBIAN_VERSION}" \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build --chmod=0555 /out/verify-ocsp-offline /out/verify-crl-offline /usr/local/bin/
USER node
CMD ["verify-ocsp-offline"]
