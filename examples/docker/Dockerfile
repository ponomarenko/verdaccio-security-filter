FROM node:lts-alpine AS plugin
WORKDIR /plugin
# --omit=peer: Verdaccio itself comes from the image below.
RUN npm install --install-strategy=shallow --omit=peer --ignore-scripts --no-audit --no-fund verdaccio-security-filter@1

FROM verdaccio/verdaccio:7
COPY --chown=$VERDACCIO_USER_UID:root --from=plugin /plugin/node_modules/verdaccio-security-filter /verdaccio/plugins/verdaccio-security-filter
COPY config.yaml /verdaccio/conf/config.yaml
