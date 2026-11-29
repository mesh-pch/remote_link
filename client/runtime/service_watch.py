"""Bounded recovery of an owned capture process, without restarting the agent."""
import time


class CaptureWatch:
    def __init__(self, spawn, ready, failed, clock=time.monotonic):
        self.spawn, self.probe, self.failed, self.clock = spawn, ready, failed, clock
        self.process = None
        self.started = self.next_start = 0.0
        self.failures = self.restarts = 0
        self.state, self.last_exit = 'starting', None

    def available(self):
        return self.state == 'ready' and self.process is not None and \
            self.process.poll() is None and self.probe()

    def failure(self, code):
        process, self.process = self.process, None
        self.state, self.last_exit = 'recovering', code
        self.failures = min(self.failures + 1, 6)
        self.next_start = self.clock() + min(30, 2 ** (self.failures - 1))
        self.failed(process, code)

    def tick(self):
        now = self.clock()
        if self.process is not None:
            code = self.process.poll()
            if code is not None:
                self.failure(code)
                return
            if self.probe():
                self.state = 'ready'
                if now - self.started >= 120:
                    self.failures = 0
            elif now - self.started >= 8:
                # Terminate only the process we created; never pkill by name.
                self.process.terminate()
                self.failure('startup_timeout')
            return
        if now < self.next_start:
            return
        try:
            self.process = self.spawn()
            self.started, self.state = now, 'starting'
            if self.failures:
                self.restarts += 1
        except Exception:
            # Do not expose DISPLAY cookies, paths or exception contents.
            self.failure('startup_failed')

    def snapshot(self):
        return {'state': self.state, 'restarts': self.restarts, 'last_exit': self.last_exit}
