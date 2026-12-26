# Privacy Guard frontend: the dashboard as static files behind nginx, which also forwards the API, the MCP endpoint and
# the single sign-on paths to the backend, so the browser talks to one origin.
# Build context: this folder.   docker build -t privacy-guard-frontend frontend
FROM node:22.24.0-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# Runs as an unprivileged user and listens on 8080.
FROM nginxinc/nginx-unprivileged:1.30.6-alpine
COPY nginx/security-headers.conf nginx/backend-proxy.conf /etc/nginx/snippets/
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /app/dist /usr/share/nginx/html
# Where the backend container answers. NGINX_ENTRYPOINT_LOCAL_RESOLVERS makes the entrypoint read the container's DNS
# servers into the configuration, so the backend name is looked up per request instead of once at start; the filter
# keeps the entrypoint from touching anything in the template except these three values.
ENV BACKEND_HOST=backend \
    BACKEND_PORT=8080 \
    NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 \
    NGINX_ENVSUBST_FILTER="^(BACKEND_HOST|BACKEND_PORT|NGINX_LOCAL_RESOLVERS)"
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
