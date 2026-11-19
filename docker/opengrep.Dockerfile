FROM scratch
ARG BINARY_SHA256
LABEL org.opencontainers.image.title="AFM SecureCode OpenGrep" \
      org.opencontainers.image.version="2.0.0" \
      kz.afm.opengrep.binary-sha256="${BINARY_SHA256}"
COPY --chmod=0555 opengrep /opengrep
WORKDIR /tmp
USER 1000:1000
ENTRYPOINT ["/opengrep"]
