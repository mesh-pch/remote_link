import json
import tempfile
import unittest
from pathlib import Path
from desktop_notifications import Notifications,preferences


class NotificationTests(unittest.TestCase):
    def test_only_new_incoming_messages_notify_without_exporting_content(self):
        monitor=Notifications()
        a={'id':'a'*32,'outgoing':False,'text':'private content'}
        b={'id':'b'*32,'outgoing':False,'text':'other private content'}
        self.assertIsNone(monitor.observe(True,[a],0))
        self.assertIsNone(monitor.observe(True,[a],0))
        self.assertEqual(monitor.observe(True,[a,b],0),'message')
        self.assertFalse(any('private' in value for value in monitor.ids))
        self.assertIsNone(monitor.observe(True,[a,b,{'id':'c'*32,'outgoing':True}],0))

    def test_disabled_and_reenabled_alerts_do_not_replay_old_messages(self):
        monitor=Notifications()
        monitor.observe(False,[],0)
        self.assertIsNone(monitor.observe(False,[{'id':'a'*32,'outgoing':False}],0))
        self.assertIsNone(monitor.observe(True,[{'id':'a'*32,'outgoing':False}],0))
        self.assertEqual(monitor.observe(True,[{'id':'b'*32,'outgoing':False}],0),'message')

    def test_incoming_control_count_notifies_on_change_not_every_poll(self):
        monitor=Notifications()
        monitor.observe(True,[],0)
        self.assertEqual(monitor.observe(True,[],1),'control')
        self.assertIsNone(monitor.observe(True,[],1))
        self.assertIsNone(monitor.observe(True,[],0))

    def test_preferences_default_off_and_fail_closed_on_untrusted_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'ui-settings.json'
            self.assertEqual(preferences(path),(False,False))
            path.write_text(json.dumps({'notifications':True,'language':'english'}));path.chmod(0o600)
            self.assertEqual(preferences(path),(True,True))
            path.chmod(0o644);self.assertEqual(preferences(path),(False,False))
            path.unlink();path.symlink_to('/dev/null');self.assertEqual(preferences(path),(False,False))


if __name__=='__main__':unittest.main()
