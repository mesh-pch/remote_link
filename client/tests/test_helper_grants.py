"""Clock-skew safety without changing time, opening sockets or kernel rules."""
import copy
import tempfile
import unittest
from pathlib import Path
from authorization import issue, verify
from helper_grants import HelperGrants
from identity import Identity


class HelperGrantClockTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.authority = Identity(Path(self.directory.name) / 'authority')
        self.device = Identity(Path(self.directory.name) / 'device')
        self.peer = Identity(Path(self.directory.name) / 'peer')
        self.local, self.monotonic, self.skew = 100., 0., 9.
        self.source = {'id': '123456789', 'device_key': self.device.public}
        self.target = {'id': '987654321', 'device_key': self.peer.public}
        self.window = HelperGrants(self.authority.public, lambda:self.local+self.skew,
                                   lambda:self.local, lambda:self.monotonic)
        self.closed = self
        self.cancelled = False

    def tearDown(self):
        self.directory.cleanup()

    def wait(self, seconds):
        self.local += seconds
        self.monotonic += seconds
        return self.cancelled

    def ticket(self, epoch=1, networks=None, lease='a'*64):
        return issue(self.authority, lease, {'mode':'lan','epoch':epoch,
            'networks':networks or ['192.168.10.0/24']}, self.source,self.target,
            lambda:self.local+self.skew)

    def test_start_waits_for_existing_strict_boundary_without_extending_expiry(self):
        ticket=self.ticket();before=copy.deepcopy(ticket)
        with self.assertRaises(ValueError):verify(ticket,self.authority.public,self.local)
        self.window.wait_start(ticket,self.closed)
        self.assertGreaterEqual(self.monotonic,7)
        self.assertEqual(self.window.select('start',ticket),before)
        self.assertEqual(ticket,before)
        verify(ticket,self.authority.public,self.local)

    def test_hot_renewal_keeps_old_valid_ticket_then_adopts_new_without_wait(self):
        old=self.ticket();self.window.wait_start(old,self.closed);self.window.accepted=old
        self.local+=180;new=self.ticket(epoch=2);stamp=self.monotonic
        self.assertEqual(self.window.select('renew',new),old)
        self.assertEqual(self.monotonic,stamp) # no sleep in helper keepalive/monitor
        self.local+=7
        self.assertEqual(self.window.select('renew',new),new)

    def test_expired_old_ticket_cannot_be_kept_while_new_ticket_is_in_future(self):
        old=self.ticket();self.window.wait_start(old,self.closed);self.window.accepted=old
        self.local=old['claims']['expires_at']-self.skew
        with self.assertRaises(ValueError):self.window.select('renew',self.ticket(epoch=2))

    def test_cancel_large_skew_and_clock_stall_fail_closed(self):
        self.cancelled=True
        with self.assertRaises(ValueError):self.window.wait_start(self.ticket(),self.closed)
        self.cancelled=False;self.skew=40
        with self.assertRaises(ValueError):self.window.wait_start(self.ticket(),self.closed)
        self.skew=9
        class Stalled:
            def wait(_, seconds):
                self.monotonic+=seconds
                return False
        with self.assertRaises(ValueError):self.window.wait_start(self.ticket(),Stalled())

    def test_signature_scope_lease_and_epoch_are_not_weakened_by_skew(self):
        old=self.ticket();self.window.wait_start(old,self.closed);self.window.accepted=old
        self.local+=180
        wrong=self.ticket(epoch=2);wrong['signature']='0'*128
        for ticket in (wrong,self.ticket(epoch=2,lease='b'*64),
                       self.ticket(epoch=2,networks=['192.168.11.0/24']),self.ticket(epoch=1)):
            with self.assertRaises(ValueError):self.window.select('renew',ticket)

    def test_ahead_host_clock_never_accepts_expired_ticket(self):
        self.skew=-301
        with self.assertRaises(ValueError):self.window.wait_start(self.ticket(),self.closed)


if __name__=='__main__':unittest.main()
