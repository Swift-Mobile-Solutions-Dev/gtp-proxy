# syntax=docker/dockerfile:1
FROM golang:1.23 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/gtp-proxy ./cmd/gtp-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gtp-proxy /usr/local/bin/gtp-proxy
COPY configs/config.example.yaml /etc/gtp-proxy/config.yaml
USER nonroot:nonroot
EXPOSE 2123/udp 2152/udp 9090/tcp
ENTRYPOINT ["/usr/local/bin/gtp-proxy"]
CMD ["-config", "/etc/gtp-proxy/config.yaml"]
