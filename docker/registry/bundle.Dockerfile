# Distribution artifact, not a scanner runtime. Export the archive with docker cp.
FROM scratch
ARG VERSION=dev
LABEL org.opencontainers.image.title="AFM SecureCode delivery bundle" \
      org.opencontainers.image.version="${VERSION}"
COPY securecode.tar.gz securecode.tar.gz.sha256 /release/
CMD ["/distribution-artifact-not-executable"]
