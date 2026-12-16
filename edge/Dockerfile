# The Vigil edge proxy image (dom.2). The plain caddy:2 image ships no DNS
# provider modules, so a DNS-01 issuer named after one would fail at renewal
# time with a config that loaded fine. xcaddy compiles the four providers
# Vigil issues credentials for into Caddy itself; when VIGIL_EDGE_CADDY_IMAGE
# is pinned to this build, keep VIGIL_EDGE_CADDY_DNS_PROVIDERS in step.
#
# Build and push to your own registry, e.g.
#   docker build -t <registry>/vigil-edge-caddy:2 edge/ && docker push …
# then set VIGIL_EDGE_CADDY_IMAGE to that image by digest and
# VIGIL_EDGE_CADDY_DNS_PROVIDERS=cloudflare,route53,digitalocean,hetzner.
# FROM is pinned by tag on purpose: the builder tag follows the Caddy 2
# series, and the runner line re-uses the exact layer the build ran in.
FROM caddy:2-builder AS builder

# One line per provider (caddy-dns/<name>); add a provider here, in
# stacks/models.py and in stacks/edge.py together, or routes render an
# issuer the image cannot solve.
RUN xcaddy build \
    --with github.com/caddy-dns/cloudflare \
    --with github.com/caddy-dns/route53 \
    --with github.com/caddy-dns/digitalocean \
    --with github.com/caddy-dns/hetzner

FROM caddy:2

COPY --from=builder /usr/bin/caddy /usr/bin/caddy
