"""
RedactRequests - A Burp Suite extension that copies redacted HTTP requests.

Features:
    * Adds context menu entries for copying redacted requests to the clipboard.
    * "Copy Full Redact": hides hosts, credentials, cookies, query/body parameter
      values, and sensitive headers.
    * "Copy Header Redact": hides common sensitive header values but leaves the
      request target and body untouched.
"""

from burp import IBurpExtender, IContextMenuFactory
from java.util import ArrayList
from javax.swing import JMenuItem
from java.awt.event import ActionListener
from java.awt import Toolkit
from java.awt.datatransfer import StringSelection

import json


class RedactionMode(object):
    FULL = "full"
    HEADERS = "headers"


class RequestRedactor(object):
    DEFAULT_PLACEHOLDER = "<REDACTED>"
    BODY_PLACEHOLDER = "<REDACTED_BODY>"
    HOST_PLACEHOLDER = "<REDACTED_HOST>"
    SENSITIVE_HEADERS = frozenset([
        "authorization",
        "proxy-authorization",
        "referer",
        "authentication",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "cf-access-token",
    ])

    def __init__(self, helpers):
        self._helpers = helpers

    def redact(self, http_request_response, mode):
        request_bytes = http_request_response.getRequest()
        if request_bytes is None:
            return None

        request_info = self._helpers.analyzeRequest(http_request_response)
        headers = list(request_info.getHeaders())
        body_offset = request_info.getBodyOffset()
        body = self._helpers.bytesToString(request_bytes[body_offset:])

        redacted_headers = self._redact_headers(headers, mode)
        redacted_body = self._redact_body(body, headers, mode)

        return "\r\n".join(redacted_headers) + "\r\n\r\n" + redacted_body

    def _redact_headers(self, headers, mode):
        redacted = []
        for index, header_line in enumerate(headers):
            if index == 0:
                redacted.append(self._redact_request_line(header_line, mode))
                continue

            name, value = self._split_header(header_line)
            lname = name.lower()

            if lname == "host":
                value = self.HOST_PLACEHOLDER
            elif lname == "cookie":
                value = self._redact_cookie_header(value)
            elif lname in self.SENSITIVE_HEADERS:
                value = self.DEFAULT_PLACEHOLDER
            elif mode == RedactionMode.FULL and lname.startswith("x-amz-") and "signature" in lname:
                value = self.DEFAULT_PLACEHOLDER

            redacted.append("%s: %s" % (name, value))

        return redacted

    def _redact_request_line(self, line, mode):
        if mode != RedactionMode.FULL:
            return line

        parts = line.split(" ")
        if len(parts) < 2:
            return line

        method = parts[0]
        version = parts[-1] if len(parts) > 2 else ""
        target = " ".join(parts[1:-1]) if len(parts) > 2 else parts[1]

        redacted_target = self._redact_request_target(target)
        if version:
            return "%s %s %s" % (method, redacted_target, version)
        return "%s %s" % (method, redacted_target)

    def _redact_request_target(self, target):
        path, has_query, query = target.partition("?")
        if not has_query:
            return target
        return "%s?%s" % (path, self._redact_query_string(query))

    def _redact_cookie_header(self, value):
        parts = []
        for cookie in value.split(";"):
            cookie = cookie.strip()
            if "=" in cookie:
                name, _, _ = cookie.partition("=")
                parts.append("%s=%s" % (name.strip(), self.DEFAULT_PLACEHOLDER))
            else:
                parts.append(self.DEFAULT_PLACEHOLDER)
        return "; ".join(parts)

    def _split_header(self, header_line):
        if ":" not in header_line:
            return header_line, ""
        name, _, value = header_line.partition(":")
        return name.strip(), value.strip()

    def _redact_body(self, body, headers, mode):
        if mode != RedactionMode.FULL:
            return body
        if not body:
            return ""

        content_type = self._get_header_value(headers, "Content-Type")
        if content_type:
            content_type = content_type.lower()

        if content_type and "application/x-www-form-urlencoded" in content_type:
            return self._redact_query_string(body)
        if content_type and "json" in content_type:
            redacted = self._redact_json(body)
            if redacted is not None:
                return redacted

        return self.BODY_PLACEHOLDER

    def _redact_json(self, body):
        try:
            parsed = json.loads(body)
        except Exception:
            return None
        redacted = self._redact_json_node(parsed)
        try:
            return json.dumps(redacted, indent=2, sort_keys=True)
        except Exception:
            return self.BODY_PLACEHOLDER

    def _redact_json_node(self, node):
        if isinstance(node, dict):
            return dict((k, self._redact_json_node(v)) for k, v in node.iteritems())
        if isinstance(node, list):
            return [self._redact_json_node(item) for item in node]
        if isinstance(node, (unicode, str, int, float)):
            return self.DEFAULT_PLACEHOLDER
        return node

    def _redact_query_string(self, query):
        if not query:
            return ""
        parts = []
        for chunk in query.split("&"):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "=" in chunk:
                key, _, _ = chunk.partition("=")
                parts.append("%s=%s" % (key, self.DEFAULT_PLACEHOLDER))
            else:
                parts.append(self.DEFAULT_PLACEHOLDER)
        return "&".join(parts)

    def _get_header_value(self, headers, name):
        lname = name.lower()
        for header_line in headers:
            header_name, value = self._split_header(header_line)
            if header_name.lower() == lname:
                return value
        return None


class CopyMenuAction(ActionListener):
    def __init__(self, extender, invocation, mode):
        self._extender = extender
        self._invocation = invocation
        self._mode = mode

    def actionPerformed(self, _event):
        self._extender.copy_redacted_requests(self._invocation, self._mode)


class BurpExtender(IBurpExtender, IContextMenuFactory):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._redactor = RequestRedactor(self._helpers)

        callbacks.setExtensionName("Redact Requests Copier")
        callbacks.registerContextMenuFactory(self)
        callbacks.printOutput("Redact Requests Copier loaded.")

    def createMenuItems(self, invocation):
        messages = invocation.getSelectedMessages()
        if not messages:
            return None

        menu_items = ArrayList()
        menu_items.add(self._build_menu_item("Copy Full Redact", invocation, RedactionMode.FULL))
        menu_items.add(self._build_menu_item("Copy Header Redact", invocation, RedactionMode.HEADERS))
        return menu_items

    def _build_menu_item(self, title, invocation, mode):
        item = JMenuItem(title)
        item.addActionListener(CopyMenuAction(self, invocation, mode))
        return item

    def copy_redacted_requests(self, invocation, mode):
        messages = invocation.getSelectedMessages()
        if not messages:
            self._callbacks.printOutput("No messages selected for redaction.")
            return

        redacted_requests = []
        for message in messages:
            redacted = self._redactor.redact(message, mode)
            if redacted:
                redacted_requests.append(redacted)

        if not redacted_requests:
            self._callbacks.printOutput("Nothing to redact.")
            return

        payload = "\r\n\r\n---- clipped ----\r\n\r\n".join(redacted_requests)
        self._copy_to_clipboard(payload)
        self._callbacks.printOutput("Copied %d redacted request(s) to clipboard." % len(redacted_requests))

    def _copy_to_clipboard(self, text):
        try:
            clipboard = Toolkit.getDefaultToolkit().getSystemClipboard()
            clipboard.setContents(StringSelection(text), None)
        except Exception as exc:
            self._callbacks.printError("Failed to copy redacted request: %s" % exc)
