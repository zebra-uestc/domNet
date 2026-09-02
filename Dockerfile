# Build the keepalive as a static Linux binary, then provide the one runtime
# dependency used by the default CAPTCHA hook (Tesseract) in a small glibc
# image.  The image is intended to run with --network host on OpenWrt so that
# eno1 is visible to SO_BINDTODEVICE.
FROM golang:1.24-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/domnet .

FROM debian:bookworm-slim

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tesseract-ocr \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/domnet /usr/local/bin/domnet
COPY config.example.json /etc/domnet/config.example.json

WORKDIR /etc/domnet
# The OpenWrt deployment has a single WAN device.  loadConfig honours this
# variable so a mounted config cannot accidentally select the WLAN device.
ENV DOMNET_INTERFACE=eno1

ENTRYPOINT ["/usr/local/bin/domnet"]
CMD ["--config=/etc/domnet/config.json"]
