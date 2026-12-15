"""Dispatcher wrapper: every outbound call through pre-flight,
every inbound reply through post-flight.

The proxy wraps the Spark tier-1 dispatcher (POST /dispatch).
The caller hands this client the raw text; the
client redacts it, posts only the redacted text, takes the
dispatcher reply, unmasks any tokens the reply echoes, and returns
the restored reply. The raw text is never sent anywhere, and a
dispatcher failure raises instead of falling back to an unredacted
call: fail closed, never fail open.

The dispatcher itself is untouched. This is a client-side wrapper,
not a change to the live service.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

# Dispatcher base URL: configure with SPARK_DISPATCHER_URL or pass
# base_url explicitly. There is deliberately no default: the
# address of the deployment being wrapped is deployment config,
# not code, and no internal hostname belongs in this file.
DEFAULT_DISPATCHER_URL = os.environ.get("SPARK_DISPATCHER_URL")


class DispatcherError(RuntimeError):
    pass


class DispatcherClient:
    """One wrapped dispatcher call: redact, dispatch, unmask."""

    def __init__(self, pre_flight, post_flight,
                 base_url=DEFAULT_DISPATCHER_URL, timeout=180):
        if not base_url:
            raise DispatcherError(
                "dispatcher URL not configured: set "
                "SPARK_DISPATCHER_URL or pass base_url")
        self.pre_flight = pre_flight
        self.post_flight = post_flight
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def call(self, text, use_model=False, **dispatch_kwargs):
        """Run one wrapped call. Returns a dict with the redacted
        text, the raw dispatcher reply, the restored reply, and the
        latencies of both proxy legs."""
        redaction = self.pre_flight.redact(text, use_model=use_model)
        if "text" in dispatch_kwargs:
            raise DispatcherError(
                "dispatch_kwargs must not override 'text'")
        payload = dict(dispatch_kwargs)
        payload["text"] = redaction.redacted  # redacted text wins, always
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + "/dispatch", data=data,
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                result = json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise DispatcherError(
                "dispatcher unreachable: " + str(exc)) from exc
        except (json.JSONDecodeError, TimeoutError) as exc:
            raise DispatcherError(
                "bad dispatcher response: " + str(exc)) from exc
        if not isinstance(result, dict):
            raise DispatcherError("dispatcher returned non-JSON object")
        reply = result.get("reply") or ""
        unmasking = self.post_flight.unmask(reply)
        return {
            "redacted": redaction.redacted,
            "reply": reply,
            "restored_reply": unmasking.restored,
            "restored_count": unmasking.restored_count,
            "pre_flight_latency_ms": round(redaction.latency_ms, 3),
            "post_flight_latency_ms": round(unmasking.latency_ms, 3),
            "route": result.get("route"),
            "reason": result.get("reason"),
        }
