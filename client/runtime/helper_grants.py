"""Keep the LAN helper's strict local-clock boundary without breaking renewal.

The P2P layer already has authenticated server time. The narrow helper uses
the host clock, which can lag by a few seconds. Wait for not-before on initial
access; on renewal keep the still-valid previous ticket until the next one is
valid in BOTH clocks. Never extend expiry or change the host's time/network.
"""
import time
from authorization import verify, FIELDS

MAX_START_WAIT = 30.0


class HelperGrants:
    def __init__(self, authority, server_now, wall=time.time, clock=time.monotonic):
        self.authority, self.server_now = authority, server_now
        self.wall, self.clock = wall, clock
        self.accepted = None

    def wait_start(self, ticket, closed):
        deadline = self.clock() + MAX_START_WAIT
        while True:
            claims = verify(ticket, self.authority, self.server_now())
            delay = claims['issued_at'] - self.wall() - 2
            if delay <= 0:
                verify(ticket, self.authority, self.wall())
                return
            if delay > MAX_START_WAIT or self.clock() >= deadline:
                raise ValueError('本机与服务器时间差过大，内网授权未启用')
            if closed.wait(min(.25, delay, max(0, deadline - self.clock()))):
                raise ValueError('内网连接已取消')

    def select(self, operation, ticket):
        claims = verify(ticket, self.authority, self.server_now())
        if claims['issued_at'] <= self.wall() + 2:
            verify(ticket, self.authority, self.wall())
            return ticket
        if operation != 'renew' or self.accepted is None:
            raise ValueError('内网授权尚未到本机生效时间')
        previous = verify(self.accepted, self.authority, self.server_now())
        verify(self.accepted, self.authority, self.wall())
        immutable = FIELDS - {'epoch', 'issued_at', 'expires_at'}
        if any(claims[key] != previous[key] for key in immutable) or \
                claims['epoch'] <= previous['epoch'] or claims['issued_at'] < previous['issued_at']:
            raise ValueError('续期不能改变连接权限或回退授权')
        return self.accepted
