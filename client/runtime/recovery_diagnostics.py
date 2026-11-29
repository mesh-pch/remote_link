"""Owner-only recovery evidence: no request bodies, credentials or raw errors."""
import ssl

from wire import Denied

STAGES = frozenset(('metadata', 'challenge', 'hello', 'validate', 'ready'))


def failure(error, stage, now):
    if isinstance(error, ssl.SSLCertVerificationError):
        kind = 'certificate_rejected'
    elif isinstance(error, ssl.SSLEOFError):
        kind = 'tls_closed'
    elif isinstance(error, ssl.SSLError):
        kind = 'tls_error'
    elif isinstance(error, TimeoutError):
        kind = 'transport_timeout'
    elif isinstance(error, OSError):
        kind = 'transport_error'
    elif isinstance(error, Denied):
        kind = 'server_denied'
    else:
        kind = 'invalid_response'
    status = error.status if isinstance(error, Denied) else None
    return {'at': int(now), 'stage': stage if stage in STAGES else 'unknown',
            'kind': kind, 'status': status if type(status) is int and 400 <= status <= 599 else None}


def snapshot(agent, now):
    return {'pending': agent.registration_needed.is_set(),
            'failures': agent.registration_failures, 'recoveries': agent.registration_recoveries,
            'retry_in_seconds': round(max(0, agent.registration_next - now), 1),
            'stage': getattr(agent, 'registration_stage', 'unknown'),
            'last_error': dict(agent.registration_last_error) if
                getattr(agent, 'registration_last_error', None) is not None else None}
