# Build the keepalive as a static Linux binary with the optional Go DdddOCR
# backend enabled. DdddOCR uses purego at compile time and loads ONNX Runtime
# plus its model files at runtime, so the final image carries those assets and
# does not need a host-side Tesseract installation.
FROM golang:1.24-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -tags ddddocr -trimpath -ldflags='-s -w' -o /out/domnet .

# Keep the large OCR model/runtime out of the Go build cache and source tree.
# The default mirror is ModelScope; override this argument for an internal
# mirror or a network that can reach another copy of the go-ocr assets.
FROM debian:bookworm-slim AS ocr-assets

ARG DEBIAN_FRONTEND=noninteractive
ARG DOMNET_OCR_BASE_URL=https://www.modelscope.cn/models/getcharzp/go-ocr/resolve/master
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/download_ocr_models.sh /usr/local/bin/download-ocr-models
RUN chmod 0755 /usr/local/bin/download-ocr-models \
    && DOMNET_OCR_BASE_URL="$DOMNET_OCR_BASE_URL" /usr/local/bin/download-ocr-models /out

FROM debian:bookworm-slim

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libgomp1 libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/domnet /usr/local/bin/domnet
COPY --from=ocr-assets /out /opt/domnet-ocr
COPY config.example.json /etc/domnet/config.example.json

WORKDIR /etc/domnet
# The OpenWrt deployment has a single WAN device.  loadConfig honours this
# variable so a mounted config cannot accidentally select the WLAN device.
ENV DOMNET_INTERFACE=eno1
# Use the bundled DdddOCR model/runtime unless explicitly overridden by
# DOMNET_CAPTCHA_OCR_* variables in Compose.
ENV DOMNET_CAPTCHA_OCR_RUNTIME=/opt/domnet-ocr/libonnxruntime.so \
    DOMNET_CAPTCHA_OCR_MODEL=/opt/domnet-ocr/common.onnx \
    DOMNET_CAPTCHA_OCR_DICT=/opt/domnet-ocr/dict.txt \
    DOMNET_CAPTCHA_OCR_THREADS=1

ENTRYPOINT ["/usr/local/bin/domnet"]
CMD ["--config=/etc/domnet/config.json"]
