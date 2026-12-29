# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
COPY web ./web
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/freelane . && mkdir /out/data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY LICENSE THIRD_PARTY_NOTICES /licenses/
COPY --from=build /out/freelane /freelane
COPY --from=build --chown=10001:10001 /out/data /data
USER 10001:10001
# GOMEMLIMIT makes the garbage collector work harder before the container limit is reached.
ENV DATA_DIR=/data LISTEN_ADDR=0.0.0.0:8787 GOMEMLIMIT=64MiB GOGC=50
EXPOSE 8787
VOLUME /data
HEALTHCHECK --interval=60s --timeout=5s --start-period=10s CMD ["/freelane", "healthcheck"]
ENTRYPOINT ["/freelane"]
