"""Cold-start retry and safe stage diagnostics, never authentication fallback.

Transient transport failures keep the SAME process alive with bounded backoff.
Explicit authentication/configuration failures are terminal and use exit 78;
the packaged supervisor must not respawn those indefinitely.
"""
import json
import ssl
import subprocess
import sys

from wire import Denied

CONFIG_EXIT = 78
STAGES = frozenset(("configuration", "physical_network", "initialization", "device_registration",
                    "temporary_password", "local_services", "p2p_engine",
                    "account_recovery", "local_api", "ready"))


def diagnostic(error, stage):
    """Do not include exception messages, arguments, paths or request data."""
    if isinstance(error, ssl.SSLCertVerificationError):
        kind = "certificate_rejected"
    elif isinstance(error, ssl.SSLEOFError):
        kind = "tls_closed"
    elif isinstance(error, ssl.SSLError):
        kind = "tls_error"
    elif isinstance(error, TimeoutError):
        kind = "transport_timeout"
    elif isinstance(error, ConnectionError):
        kind = "transport_closed"
    elif isinstance(error, OSError):
        kind = "os_error"
    elif isinstance(error, Denied):
        kind = "server_denied"
    elif isinstance(error, (subprocess.SubprocessError, RuntimeError)):
        kind = "component_failed"
    else:
        kind = "invalid_configuration_or_response"
    status = getattr(error, "status", None)
    errno = getattr(error, "errno", None)
    return {
        "stage": stage if stage in STAGES else "unknown",
        "kind": kind,
        "status": status if type(status) is int and 400 <= status <= 599 else None,
        "errno": errno if type(errno) is int and 0 <= errno <= 4096 else None,
    }


def retryable(error):
    # Invalid certificates, local permissions and explicit 4xx denials do not
    # become an unlimited credential retry or an unverified connection.
    if isinstance(error, ssl.SSLCertVerificationError):
        return False
    if isinstance(error, Denied):
        return error.status == 429 or 500 <= error.status <= 599
    if isinstance(error, (TimeoutError, ConnectionError, ssl.SSLError)):
        return True
    import errno
    return isinstance(error, OSError) and error.errno in (
        errno.ECONNREFUSED, errno.ECONNRESET, errno.ECONNABORTED,
        errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT,
    )


class Startup:
    def __init__(self, emit=None):
        self.stage = "configuration"
        self.emit = emit or (lambda value: print(
            "[REAL] startup " + json.dumps(value, separators=(",", ":")), file=sys.stderr, flush=True))

    def at(self, stage):
        if stage not in STAGES:
            raise ValueError("unknown startup stage")
        self.stage = stage

    def report(self, error, *, retry_in=None):
        value = diagnostic(error, self.stage)
        value["retry_in_seconds"] = retry_in
        self.emit(value)

    def network(self, stage, operation, stopped):
        self.at(stage)
        failures = 0
        while not stopped.is_set():
            try:
                operation()
                return True
            except (OSError, Denied) as error:
                if not retryable(error):
                    raise
                delay = min(60, 5 * 2 ** min(failures, 4))
                failures += 1
                self.report(error, retry_in=delay)
                if stopped.wait(delay):
                    return False
        return False
