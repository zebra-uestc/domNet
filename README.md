# domNet

`domNet` is a small Go keepalive for a wired UESTC SRun connection. It binds
every portal request to the configured WAN interface (the Docker image defaults
to `eno1`), so traffic cannot accidentally leave through another interface.
The WAN address may be DHCP-managed: leave `source_ip` empty and the kernel
will select the current address on that interface. The default binary has no
CGO runtime dependency and is built statically.

## Docker Compose deployment

The repository includes [`docker-compose.example.yml`](./docker-compose.example.yml)
and [`.env.example`](./.env.example). Compose passes all settings, including
the two passwords, as environment variables; no real `config.json` needs to
be mounted or committed:

```sh
cp .env.example .env
# edit DOMNET_CAMPUS_PASSWORD and DOMNET_MOBILE_PASSWORD
chmod 600 .env
docker compose -f docker-compose.example.yml up -d
```

The example pulls `athbe1337/domnet:latest`, uses host networking, grants
`NET_RAW` for Linux `SO_BINDTODEVICE`, and keeps the self-service cookie in a
named volume. The image defaults to the OpenWrt WAN device `eno1`; change
`DOMNET_INTERFACE` in `.env` only when the device has another name. Leaving
`DOMNET_SOURCE_IP` empty is the recommended DHCP configuration. This image
includes the Go DdddOCR backend, its ONNX Runtime and the CAPTCHA model, so no
host-side Tesseract package or OCR bind mount is needed.

`DOMNET_*` variables override values from the optional JSON file. If the file
specified by `--config` does not exist, the program starts with built-in
defaults and accepts a complete environment-only configuration, as used by
the Compose example. The full variable list mirrors `config.example.json`.

## Campus portal at 10.253.0.237

The campus portal uses the same SRun challenge, HMAC-MD5, SRBX1 info encoding
and SHA-1 checksum as the mobile portal. It uses AC ID `1` and the original
campus username without the mobile `@cmcc` suffix. Set these values in `.env`
for a wired campus connection (replace `enp3s0` with the actual device):

```dotenv
DOMNET_AUTH_MODE=campus
DOMNET_INTERFACE=enp3s0
DOMNET_SOURCE_IP=
DOMNET_MOBILE_AUTH_URL=http://10.253.0.237
DOMNET_MOBILE_AC_ID=1
DOMNET_PROBE_URL=http://10.253.0.237/cgi-bin/rad_user_info
```

Set `DOMNET_CAMPUS_USERNAME` and `DOMNET_CAMPUS_PASSWORD` to the campus
credentials. The `MOBILE_AUTH_URL` and `MOBILE_AC_ID` names are retained for
compatibility; they select the SRun endpoint in either mode. Campus mode does
not use carrier credentials or enter the 8800 carrier binding flow. The
default mode remains `mobile` for existing deployments.

The interface must already have an IPv4 address and a route to the portal;
an Ethernet link with only a `169.254.*` address needs DHCP or the network's
static address configuration before authentication. Requests remain bound to
the configured interface even when Wi-Fi supplies the default route.

After login, domNet checks the online status through the same interface up
to three times, one second apart. `--once` exits with status `0` only when the
online probe succeeds, `1` when the connection remains offline, and `2` for a
configuration error. A successful login response alone is not an online check.
Native runs need `DOMNET_*` variables exported into the process environment;
the binary does not automatically read `.env`. Compose loads it via `env_file`.
Build the updated source locally to use this mode; an older prebuilt image
does not include it.

## Building and running

To build the image locally instead of pulling it:

```sh
docker build -t domnet:latest .
docker compose -f docker-compose.example.yml up -d
```

For a direct `docker run` deployment, use the same host-network and capability
flags and pass the variables with `--env-file .env`.

For a local (non-container) build, the same source still produces a fully
static binary with `CGO_ENABLED=0`. It uses the external OCR hook (or a system
`tesseract`) when a CAPTCHA must be solved. To use the Go DdddOCR backend
locally, build the tagged variant and deploy the ONNX Runtime shared object plus
model files alongside it:

```sh
CGO_ENABLED=0 go build -tags ddddocr -trimpath -ldflags='-s -w' -o domnet-ocr .
```

The supplied carrier account already includes `@cmccgx`; do not append another
domain. `mobile_ac_id=3` is the UESTC mobile/residential portal. The unified
campus account is used both for the 8800 self-service login and (with the
`@cmcc` SRun domain) for direct portal authentication. The carrier account is
used only by the 8800 binding form. Set `mobile_login_username/password` (or
`DOMNET_MOBILE_LOGIN_USERNAME/PASSWORD`) when a deployment uses a separate
SRun account; `mobile_login_domain` controls the suffix added to a bare login
name and defaults to `@cmcc`.

Run one foreground cycle first (when the wired link is offline this cycle will
attempt authentication and, when configured, binding recovery):

```sh
./domnet --config config.json --once
```

Then run it under a service manager or directly:

```sh
./domnet --config config.json
```

When the wired probe fails, the program first attempts the mobile SRun login.
Only an explicit “not bound” error is allowed to enter the 8800 self-service
flow; this avoids CAPTCHA OCR during ordinary online checks. The self-service
session then reads `/carriers` and, when the row is explicitly unbound, submits
the same binding sequence captured in the HAR before retrying SRun. An
already-bound *different* account is never removed unless
`binding_auto_rebind` is set to `true`; the default is safe (`false`). Set
`binding_cookie_file` to a mode-600 path to persist the self-service cookie and
avoid logging in (and solving a CAPTCHA) on every process restart.

When OCR cannot produce four digits, domNet treats it like “看不清，换一张”:
it requests a fresh CAPTCHA and retries up to `captcha_ocr_retries` times (5 by
default, configurable from 1 to 20 with `DOMNET_CAPTCHA_OCR_RETRIES`). A hash
mismatch or a server-side CAPTCHA rejection follows the same bounded refresh
loop; persistent failures are reported and the next keepalive cycle can try
again after the normal login cooldown.

The UESTC mobile endpoint may return the generic pair
`error=login_error`, `error_msg=Authentication fail`. domNet does not treat
this ambiguous message as evidence that the carrier is unbound: only explicit
SRun not-bound markers can start the CAPTCHA-bearing 8800 flow. The old `/check`
probe is not useful anonymously (it answers
`{"success":false,"msg":"非法请求"}`), so it is no longer called during
ordinary authentication failures.

The portal's explicit unbound response is also recognized: `E2555` (the
frontend translates this to “未绑定运营商帐号”) and
`E2901: (Third party -101)User name or password is empty.` (translated to
“请绑定运营商账号之后再进行认证操作”). These codes are distinct from a
plain bad-password or network error, so only them can start the binding flow.

The default wired status probe is
`http://10.253.0.235/cgi-bin/rad_user_info`. domnet sends the same lightweight
AJAX-style callback request used by the browser (with an optional DHCP source
IP). `not_online_error` means the SRun session is offline; a valid JSON/JSONP
record or authenticated CSV record means it is online. You can still set
`probe_url`/`DOMNET_PROBE_URL` to a generic HTTP 204 connectivity endpoint;
those responses retain the original status-only probe behavior.

Set `log_level` or `DOMNET_LOG_LEVEL` to `error`, `warn`, `info` (default), or
`debug`. Debug mode logs request paths, status codes, content types and a short
redacted response preview; query values, cookies, passwords and encrypted SRun
parameters are never logged. The `-log-level` command-line option overrides
the configuration and environment.

The CAPTCHA command is intentionally external for the untagged/local binary so
that it remains a small static Go executable. The command is executed without a shell; use
`{image}` for the temporary PNG path, or omit it to append the path as the
final argument. It must print the four digits, for example:

```json
"captcha_ocr_command": "tesseract {image} stdout --psm 8 -c tessedit_char_whitelist=0123456789"
```

If all of `captcha_ocr_runtime`, `captcha_ocr_model` and `captcha_ocr_dict` are
set, the `domnet-ocr` tagged binary (the image's default build) uses the
in-process Go DdddOCR engine. This
path is compiled with `CGO_ENABLED=0`, but loads the ONNX Runtime `.so` and
model files at runtime. The ordinary static `domnet` binary reports a clear
error if those fields are set; use `captcha_ocr_command` there instead. The
usual files are `libonnxruntime.so`, `common.onnx` (or the smaller
`common_old.onnx`) and the matching charset dictionary from the go-ocr model
bundle. Set `captcha_ocr_threads` to `1` on a J4125 to avoid creating multiple
OCR sessions; ONNX Runtime may still use its own internal worker threads. If the
model fields are empty, either binary uses the Tesseract command
when a `tesseract` executable is present and otherwise reports a clear
configuration error. A wrapper around another local ddddocr/ONNX installation
can be used through the command hook.

For a service manager, prefer absolute paths for `config.json` and the three
OCR assets (or set the service working directory explicitly).

To install the amd64 model/runtime bundle used by the in-process backend:

```sh
./scripts/download_ocr_models.sh ocr
```

The script uses the ModelScope mirror by default (set
`DOMNET_OCR_BASE_URL=https://huggingface.co/getcharzp/go-ocr/resolve/main` to
override it). Then set the three paths in `config.json` to
`ocr/libonnxruntime.so`, `ocr/common.onnx` and `ocr/dict.txt` respectively.
The script downloads from the upstream model repository and deliberately does
not put these large files under source control. The prebuilt ONNX Runtime is a
glibc Linux amd64 shared library; on a musl-based router, use a native runtime
build or the external OCR command backend instead.

### Go OCR library evaluation

| Library | What it uses | Deployment implications | Decision |
| --- | --- | --- | --- |
| [`otiai10/gosseract`](https://github.com/otiai10/gosseract) | Tesseract C++ | CGO, `libtesseract`, Leptonica and `eng.traineddata`; not a static single binary | Most mature, but optional only |
| [`deluan/lookup`](https://github.com/deluan/lookup) | Pure-Go normalized cross-correlation templates | No model/runtime, but requires matching digit PNG templates and is sensitive to this CAPTCHA's rotations/lines | Useful reference, not a drop-in OCR engine |
| [`getcharzp/go-ocr`](https://github.com/getcharzp/go-ocr) | ONNX Runtime via `purego`, DdddOCR/Paddle models | Requires a shared ONNX Runtime and external models (DdddOCR common model is about 52 MB) | Supported as an opt-in in-process backend |
| [`yangbin1322/go-ddddocr`](https://github.com/yangbin1322/go-ddddocr) | Go port of DdddOCR + ONNX Runtime | Same model/runtime footprint; project is young and not CGO-free in practice | Not selected as a core dependency |

The only long-established Go package in this area is therefore the Tesseract
wrapper. The selected DdddOCR backend is pure Go at compile time (no CGO), but
`purego` uses `libdl` to load ONNX Runtime, so the OCR-enabled executable is
not a completely self-contained static ELF. The command backend remains
available for deployments that require the smallest possible binary.

On Linux, `SO_BINDTODEVICE` may require the process to have permission to bind
to the interface. The Docker example grants `CAP_NET_RAW`; for a native
service, run it as root or grant the equivalent capability (for systemd, use
`AmbientCapabilities=CAP_NET_RAW` and `CapabilityBoundingSet=CAP_NET_RAW`).
