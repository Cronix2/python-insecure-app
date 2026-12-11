ARG CADDY_VERSION=2.11.3

FROM caddy:${CADDY_VERSION}-builder AS builder

RUN go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
RUN xcaddy build \
    --with github.com/corazawaf/coraza-caddy \
    --replace github.com/go-jose/go-jose/v3=github.com/go-jose/go-jose/v3@v3.0.5

FROM caddy:${CADDY_VERSION}

COPY --from=builder /usr/bin/caddy /usr/bin/caddy

# CKV_DOCKER_3 : exception documentee
# checkov:skip=CKV_DOCKER_3:Reverse proxy Caddy en frontal qui doit binder les ports 80/443 ; passage en non-root (setcap NET_BIND_SERVICE + USER) suivi dans un ticket dedie - valide AppSec, revue 2027-06-30
# CKV_DOCKER_2 : sonde de sante sur l'API d'admin locale de Caddy (wget busybox present dans l'image)
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD wget -q --spider http://127.0.0.1:2019/config/ || exit 1
