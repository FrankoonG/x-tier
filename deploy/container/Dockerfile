ARG GO_IMAGE
ARG RUNTIME_IMAGE
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG GO_IMAGE
ARG RUNTIME_IMAGE
ARG TARGETOS
ARG TARGETARCH
ARG VERSION
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOFLAGS= GOAMD64=v1 GOARM64=v8.0
WORKDIR /src

# The exact Xray replace target is present before any module download. No
# external checkout or implicit upstream replacement. Rendr v2 is a published
# module, authenticated by go.sum during the download; its license notice
# must equal the downloaded module's.
COPY go.mod go.sum ./
COPY third_party/xray-core/ ./third_party/xray-core/
COPY third_party/rendr-LICENSE ./third_party/rendr-LICENSE
COPY deploy/container/verify-source.go ./deploy/container/verify-source.go
RUN mkdir -p /out && go run ./deploy/container/verify-source.go \
    -go-image "$GO_IMAGE" -runtime-image "$RUNTIME_IMAGE" \
    -os "$TARGETOS" -arch "$TARGETARCH" -version "$VERSION" -output /out
RUN go mod download && \
    cmp third_party/rendr-LICENSE "$(go list -m -f '{{.Dir}}' github.com/FrankoonG/rendr/v2)/LICENSE"
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY LICENSE ./LICENSE
RUN GOOS=linux GOARCH="$TARGETARCH" go build -trimpath -ldflags='-s -w' -o /out/xtierd ./cmd/xtierd && \
    GOOS=linux GOARCH="$TARGETARCH" go build -trimpath -ldflags='-s -w' -o /out/xtierctl ./cmd/xtierctl && \
    cd /out && sha256sum xtierd xtierctl release.json source.json > SHA256SUMS

FROM --platform=$TARGETPLATFORM ${RUNTIME_IMAGE}
ARG VERSION
LABEL org.opencontainers.image.title="X-Tier" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.licenses="GPL-3.0" \
      io.xtier.release-qualified="false"
USER 0:0
COPY --from=build /out/ /usr/local/lib/xtier/release/
COPY --from=build /src/LICENSE /usr/local/share/licenses/xtier/LICENSE
COPY --from=build /src/third_party/xray-core/LICENSE /usr/local/share/licenses/xtier/Xray-LICENSE
COPY --from=build /src/third_party/rendr-LICENSE /usr/local/share/licenses/xtier/Rendr-LICENSE
COPY deploy/container/entrypoint.sh deploy/container/init-volume.sh /usr/local/lib/xtier/
RUN chmod 0755 /usr/local/lib/xtier/release/xtierd /usr/local/lib/xtier/release/xtierctl /usr/local/lib/xtier/*.sh && \
    mkdir -p /usr/local/bin && \
    ln -s /usr/local/lib/xtier/release/xtierd /usr/local/bin/xtierd && \
    ln -s /usr/local/lib/xtier/release/xtierctl /usr/local/bin/xtierctl && \
    mkdir -p /var/lib/xtier && chown 65532:65532 /var/lib/xtier && chmod 0700 /var/lib/xtier
USER 65532:65532
WORKDIR /var/lib/xtier
# Deliberately no EXPOSE, VOLUME auto-creation or public management binding.
ENTRYPOINT ["/usr/local/lib/xtier/entrypoint.sh"]
