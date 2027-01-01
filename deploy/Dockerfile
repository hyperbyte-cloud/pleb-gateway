# Expects programs that are built already, as main in a folder for each processor: amd64 and arm64.
# The usual authorities, for TLS to backends. They are the same for every processor.
FROM --platform=$BUILDPLATFORM alpine:3.22 AS authorities
FROM scratch
ARG TARGETARCH
LABEL org.opencontainers.image.source=https://github.com/hyperbyte-cloud/pleb-gateway
LABEL org.opencontainers.image.description="A Kubernetes ingress and HTTP gateway written in Pleb"
LABEL org.opencontainers.image.licenses=MIT
COPY --from=authorities /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY LICENSE THIRD_PARTY.txt /licenses/
COPY --chmod=755 ${TARGETARCH}/main /pleb-gateway
USER 65532:65532
ENTRYPOINT ["/pleb-gateway"]
