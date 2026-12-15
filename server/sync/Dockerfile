# The Secret Vault sync server on your own computer, in Docker (user guide
# chapter 16, docs/cloud-sync.md). The same server code as on Cloudflare,
# run by workerd, Cloudflare's open-source Workers runtime, on 127.0.0.1
# inside the container. Devices reach it only through vault-sync-front
# (crates/vault-sync-front): TLS 1.3 with the post-quantum X25519MLKEM768
# key exchange and nothing else, the server's own certificate authority, and
# the same connection limits as vault-server.
#
# Built from the repository root (compose.yaml next to this file does that):
#
#   docker compose up -d --build
#
# The final image has no shell and no package manager: the two programs, the
# C libraries they load, and the server code. It runs as user 10001.

# Base images, pinned by digest (update the tag and digest together).
ARG NODE_IMAGE=node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
ARG RUST_IMAGE=rust:1.100-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc

FROM ${NODE_IMAGE} AS workerd
WORKDIR /build
COPY server/sync/docker/package.json server/sync/docker/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
    && cp "$(find node_modules/@cloudflare -path '*/bin/workerd' -type f | head -n1)" /build/workerd \
    && /build/workerd --version

FROM ${RUST_IMAGE} AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p vault-sync-front
COPY --from=workerd /build/workerd /usr/local/bin/workerd
# The final file tree: the programs, `show` (the same program), the server
# code, and every library the programs load (found with ldd, so this works
# for amd64 and arm64 alike).
RUN set -eu; \
    r=/rootfs; \
    install -d "$r/usr/local/bin" "$r/app" "$r/etc"; \
    install -d -o 10001 -g 10001 -m 700 /datadir/data; \
    install -d -m 1777 "$r/tmp"; \
    install -m 755 target/release/vault-sync-front /usr/local/bin/workerd "$r/usr/local/bin/"; \
    ln -s vault-sync-front "$r/usr/local/bin/show"; \
    install -m 644 server/sync/src/index.js "$r/app/index.js"; \
    for f in $(ldd target/release/vault-sync-front /usr/local/bin/workerd \
        | awk '$2 == "=>" && $3 ~ /^\// { print $3 } $1 ~ /^\// && $1 !~ /:$/ { print $1 }' | sort -u); do \
        cp --parents -L "$f" "$r"; \
    done; \
    # workerd will not start without a system CA bundle (the server itself
    # makes no outbound connections).
    install -D -m 644 /etc/ssl/certs/ca-certificates.crt "$r/etc/ssl/certs/ca-certificates.crt"; \
    printf 'vault-sync:x:10001:10001::/data:/nonexistent\n' > "$r/etc/passwd"; \
    printf 'vault-sync:x:10001:\n' > "$r/etc/group"; \
    "$r/usr/local/bin/workerd" --version

FROM scratch
COPY --from=build /rootfs/ /
# /data itself owned by the server's user, so a new volume is writable.
COPY --from=build --chown=10001:10001 /datadir/ /
ENV PATH=/usr/local/bin SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
USER 10001:10001
VOLUME /data
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/vault-sync-front"]
