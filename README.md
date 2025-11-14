# Redact Requests Copier

Python (Jython) Burp Suite extension that copies redacted versions of HTTP requests straight to your clipboard.

## Features

- Adds two context menu entries to the HTTP request/response viewers:
  - **Copy Full Redact**: redacts host header, cookies, sensitive headers (Authorization, API keys, etc.), URL query values, and bodies (including JSON/form data).
  - **Copy Header Redact**: redacts only the sensitive headers while leaving the request target and body unchanged.
- Works with multiple selected items; combines them with a separator before copying.

## Installation

1. Build/obtain Jython standalone (Burp requires one to load Python extensions).
2. In Burp Suite, go to **Extender → Options → Python Environment** and point to your Jython standalone JAR if you have not already.
3. Under **Extender → Extensions**, click **Add**, choose **Python**, and select `RedactRequests.py`.

## Usage

1. Right-click any HTTP request within Burp (Proxy history, Repeater, etc.).
2. Choose one of the new context menu actions.
3. Paste the clipboard contents wherever needed; sensitive values will be replaced with `<REDACTED>` placeholders.

### Redaction Details

- `Host` header becomes `<REDACTED_HOST>`.
- Cookies keep their names but every value is replaced with `<REDACTED>`.
- Headers such as `Authorization`, `Proxy-Authorization`, `X-API-Key`, `CF-Access-Token`, etc., are replaced with `<REDACTED>`.
- Full redaction additionally:
  - Rewrites URL query parameter values as `<REDACTED>`.
  - Redacts `application/x-www-form-urlencoded` bodies parameter-by-parameter.
  - Attempts to redact JSON bodies recursively; falls back to `<REDACTED_BODY>` when parsing fails or for other content types.
- Multiple redacted requests copied at once are separated by `---- clipped ----`.

## Notes

- Only request data is handled; responses are ignored.
- The placeholders remain ASCII to keep Burp-friendly and clipboard-safe.
