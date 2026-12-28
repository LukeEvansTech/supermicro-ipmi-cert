# Usage

```console
python3 supermicro_ipmi_cert.py \
  --ipmi-url https://bmc.example.com \
  --model H13 \
  --key-file privkey.pem \
  --cert-file cert.pem \
  --username ADMIN \
  --password '...' \
  --ca-file ca.pem
```

## Flags

| Flag                         | Description                                                       |
| ---------------------------- | ----------------------------------------------------------------- |
| `--ipmi-url`                 | BMC base URL, `https://` only                                     |
| `--model`                    | `X12`, `X13`, or `H13` (all share the same Redfish API)           |
| `--key-file` / `--cert-file` | PEM private key and certificate (leaf is extracted automatically) |
| `--username` / `--password`  | BMC account with admin access                                     |
| `--ca-file`                  | Check the BMC's certificate against this PEM file                 |
| `--pin-sha256`               | Accept only the certificate with this SHA-256 fingerprint         |
| `--insecure`                 | Do not check the BMC's certificate                                |
| `--no-reboot`                | Upload only; the new cert is NOT served until the BMC reboots     |
| `--force-update`             | Upload even if the stored certificate dates already match         |
| `--quiet` / `--debug`        | Output control                                                    |

## Checking the BMC's certificate

One of these three options is required. They exclude each other.

| Option             | What the BMC's certificate must be                                                   |
| ------------------ | ------------------------------------------------------------------------------------ |
| `--ca-file PATH`   | Issued by a CA in this PEM file, not expired, and valid for the host in `--ipmi-url` |
| `--pin-sha256 HEX` | Exactly the one with this SHA-256 fingerprint; issuer, name and dates do not matter  |
| `--insecure`       | Anything: the certificate is not checked                                             |

With `--ca-file` and `--pin-sha256` the check runs on every Redfish request, after the TLS handshake and before the request is sent. If it fails at the login, the tool stops with exit code 2 and has sent neither the password nor the key.

Without any of the three the tool stops with exit code 2 before it contacts the BMC.

### Upgrading from 0.x

Before 1.0.0 a call without any of the three options ran without a check and printed a notice. Add one of the options to every call before the upgrade; current 0.3.0 images accept them too. `--insecure` keeps the old behaviour.

### The first run on a new BMC

A new BMC has a self-signed certificate that no CA file covers. Use `--pin-sha256` for the first run, with the fingerprint of that certificate read over a trusted path, such as the console or a direct cable. After that run the BMC serves the certificate that the tool installed, so later runs can use `--ca-file`.

### With a CA file

The BMC serves only its leaf certificate (see [Firmware constraint](firmware-constraint.md)), so the file must hold the **intermediate** certificate that issued the leaf as well as the root. A file with the root alone fails.

The file needs no change at a renewal as long as it holds the intermediate that issues the new certificate, so it is the easier choice for a BMC whose certificate is renewed automatically. When a CA issues from several intermediates, as Let's Encrypt does, put all of them in the file. The certificate that the BMC serves now has to pass the check too: a BMC that still has its self-signed certificate, or one that has expired, needs `--pin-sha256` or `--insecure` for that one run.

### With a pin

The pin is the SHA-256 fingerprint of the DER form of the certificate, as 64 hex digits, with or without colons, in upper or lower case. First obtain the expected fingerprint from a trusted console or the saved certificate currently installed on the BMC. Compare it with the value after the `=` below. Stop if the values differ or independent confirmation is unavailable.

```console
openssl s_client -connect bmc.example.com:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

To read the expected value from the saved certificate, use the file from the previous deployment.

```console
openssl x509 -in cert.pem -noout -fingerprint -sha256
```

The pin is that of the certificate the BMC serves **before** the upload. It therefore changes with every deployment: the next run needs the fingerprint of the certificate that this run installed.

### After the restart

Both certificate checks use the HTTPS port in `--ipmi-url` (443 by default). They complete a TLS handshake and read the certificate. They send no request, so none of the three options applies to them.

### Redirects

The tool does not follow redirects. A redirect in answer to a Redfish request counts as a failure.

## Debug output

`--debug` adds one log line per Redfish request with the method, URL path, HTTP status and response size. Login and upload failures report the HTTP status. In both modes the tool omits request and response headers and bodies from these diagnostics.

## Exit codes

Exit code 0 means the BMC is serving the uploaded certificate (or genuinely had nothing to do); exit 2 means it is not — the caller should record a failed deployment and retry.

## Timeouts

Tuned to real hardware, not defaults:

- `SmcSSLCert.Upload` can take well over 30 seconds on H12/X12 boards — the BMC validates and stores the key material before responding, and may bounce its web backend as part of it. The tool allows 180 seconds.
- After the reboot, the poll for the served certificate allows 240 seconds (probing every 10) for the BMC web server to come back.

## Decision flow

The tool only uploads when it has to, but always verifies what the socket serves:

1. If the stored certificate's expiry matches the new one **and** the socket serves the matching leaf → nothing to do, exit 0.
2. If the stored certificate is current but the socket serves something older → skip the upload, reboot the BMC to apply what is already stored.
3. Otherwise → upload, confirm the BMC reports the new certificate, reboot, and poll until the served leaf's SHA-256 fingerprint matches the uploaded certificate.
