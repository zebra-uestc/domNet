#!/bin/sh
set -eu

# Download the Linux amd64 assets used by the opt-in Go DdddOCR backend.
# The model repository is large (~75 MB for common.onnx + runtime), so it is
# intentionally kept outside the Git tree. ModelScope is the default mirror
# because it is generally reachable from campus/China networks; set
# DOMNET_OCR_BASE_URL to use HuggingFace or an internal mirror instead.
dest=${1:-ocr}
base=${DOMNET_OCR_BASE_URL:-https://www.modelscope.cn/models/getcharzp/go-ocr/resolve/master}
mkdir -p "$dest"
curl -fL --retry 3 "$base/ddddocr_weights/common.onnx" -o "$dest/common.onnx"
curl -fL --retry 3 "$base/ddddocr_weights/dict.txt" -o "$dest/dict.txt"
curl -fL --retry 3 "$base/lib/onnxruntime_amd64.so" -o "$dest/libonnxruntime.so"
chmod 0644 "$dest/common.onnx" "$dest/dict.txt"
chmod 0755 "$dest/libonnxruntime.so"
printf '%s\n' "Downloaded OCR assets to $dest"
