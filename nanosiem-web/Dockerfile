# Build stage. Node 22 LTS (Jod, maintenance to 2027-04-30), the same major
# as CI and .nvmrc; Node 20 reached end of life on 2026-04-30.
FROM node:22.23.5-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS builder

WORKDIR /app

# Build args for environment
ARG VITE_API_URL=
ENV VITE_API_URL=$VITE_API_URL

ARG VITE_SENTRY_DSN=""
ENV VITE_SENTRY_DSN=$VITE_SENTRY_DSN

ARG VITE_BASE_PATH=/
ENV VITE_BASE_PATH=$VITE_BASE_PATH

# Edition flag (NAN-745). `enterprise` (default) keeps the @/enterprise/*
# alias pointed at the real implementations under src/enterprise/. `open`
# swaps it to the no-op stubs under src/enterprise-stubs/ for the open-core
# release. Mirrors the cargo edition flag in the root Dockerfile.
ARG VITE_EDITION=open
ENV VITE_EDITION=$VITE_EDITION

# Copy package files
COPY package*.json ./

# Install dependencies
RUN npm ci

# Copy source
COPY . .

# Build
RUN npm run build

# NAN-6183: nginx serves these .gz files as they are (gzip_static below), so
# every edge in front of this image delivers compressed assets without gzip
# settings of its own. Only hashed /assets files: index.html must stay plain
# because the MSSP edges rewrite it with sub_filter.
RUN find dist/assets -type f \( -name '*.js' -o -name '*.css' \) -size +1k -exec gzip -9 -k {} +

# NAN-5409: the nginx image holds only bundled JS, so a scanner of the final
# image sees no npm packages. This stage is the production npm tree (dev
# dependencies pruned) and BUILDKIT_SBOM_SCAN_STAGE makes the BuildKit SBOM
# attestation include it. Only npm's hidden lockfile reaches the final image.
FROM builder AS sbom-npm-deps
RUN npm prune --omit=dev --ignore-scripts --no-audit --no-fund

FROM scratch AS sbom-npm
ARG BUILDKIT_SBOM_SCAN_STAGE=true
COPY --from=sbom-npm-deps /app/node_modules /node_modules

# Production stage - serve with nginx. NAN-5411: the same nginx digest as the
# edge (docker-compose.opensource.yml), so one bump covers both;
# scripts/check-opensource-pins.sh step 7 fails on drift.
FROM nginx:alpine@sha256:1bb9390209f866c8c0bf76ba89d3f33a3f6cd6a0e6c1b457af7ee763b9579f41

LABEL org.opencontainers.image.source="https://github.com/nano-rs/nano" \
      org.opencontainers.image.url="https://nano.rs" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.vendor="nano" \
      org.opencontainers.image.title="nano-web" \
      org.opencontainers.image.description="nano web UI — React SPA for the open-core SIEM"

# Copy built assets
COPY --from=builder /app/dist /usr/share/nginx/html
# NAN-5409: the production npm lockfile, which also pulls the sbom-npm stage into the build.
COPY --from=sbom-npm /node_modules/.package-lock.json /usr/share/nano/sbom/nanosiem-web.package-lock.json

# Copy nginx config for SPA routing (use port 5173 to match dev server)
# NAN-5235: Cross-Origin-Opener-Policy same-origin on documents, so a page on
# another origin that opens the app gets no window handle to navigate it.
# NAN-6183: gzip_proxied any, because CDNs and cloud load balancers add a Via
# header and nginx sends those requests plain files by default.
# Configure nginx to run as non-root (pid in /tmp, no access log to file)
RUN echo 'pid /tmp/nginx.pid; \
events { worker_connections 1024; } \
http { \
    include /etc/nginx/mime.types; \
    default_type application/octet-stream; \
    client_body_temp_path /tmp/client_body; \
    proxy_temp_path /tmp/proxy; \
    fastcgi_temp_path /tmp/fastcgi; \
    uwsgi_temp_path /tmp/uwsgi; \
    scgi_temp_path /tmp/scgi; \
    access_log /dev/stdout; \
    error_log /dev/stderr; \
    gzip_static on; \
    gzip_vary on; \
    gzip_proxied any; \
    gzip_http_version 1.0; \
    server { \
        listen 5173; \
        root /usr/share/nginx/html; \
        index index.html; \
        add_header Cache-Control "no-cache" always; \
        add_header Cross-Origin-Opener-Policy "same-origin" always; \
        add_header X-Frame-Options "DENY" always; \
        add_header X-Content-Type-Options "nosniff" always; \
        add_header Referrer-Policy "strict-origin-when-cross-origin" always; \
        add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always; \
        location = /index.html { \
            try_files $uri =404; \
        } \
        location ^~ /enclave-assets/assets/ { \
            alias /usr/share/nginx/html/assets/; \
            add_header Cache-Control "public, max-age=31536000, immutable"; \
            add_header X-Content-Type-Options "nosniff" always; \
            try_files $uri =404; \
        } \
        location ^~ /enclave-assets/ { \
            alias /usr/share/nginx/html/; \
            try_files $uri =404; \
        } \
        location ^~ /assets/ { \
            add_header Cache-Control "public, max-age=31536000, immutable"; \
            add_header X-Content-Type-Options "nosniff" always; \
            try_files $uri =404; \
        } \
        location ~ "^/t/[a-z0-9][a-z0-9-]{1,31}(/.*)?$" { \
            try_files /index.html =404; \
        } \
        location / { \
            try_files $uri $uri/ /index.html; \
        } \
    } \
}' > /etc/nginx/nginx.conf && \
    rm -f /etc/nginx/conf.d/default.conf && \
    chown -R nginx:nginx /usr/share/nginx/html /var/cache/nginx /etc/nginx && \
    chmod -R 755 /usr/share/nginx/html

COPY scripts/check-cache-headers.sh /tmp/check-cache-headers.sh

EXPOSE 5173

# Use numeric UID for K8s runAsNonRoot validation (nginx = 101 in alpine)
USER 101

# Exercise the actual runtime config and assets as the runtime user on every build.
RUN sh /tmp/check-cache-headers.sh --local

CMD ["nginx", "-g", "daemon off;"]
