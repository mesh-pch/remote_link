import copy
import unittest
from account_identity import verify_response

AUTHORITY = '03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8'
SIGNATURE = 'c0980889c633e2b8499053047ff2894347ad05061dadd8ed797b54801d009f54ec4afbdc7fc9702311f414c6f3d42512a3ee6aa068eabf542456fbc2e5bee308'


class AccountIdentityTests(unittest.TestCase):
    def fixture(self):
        return {'id': 4, 'username': 'fixture', 'public_id': '834726190582',
            'identity_proof': {'claims': {'version': 1, 'account_id': 4,
                'public_id': '834726190582', 'username': 'fixture', 'issued_at': 1000, 'expires_at': 1600},
                'signature': SIGNATURE}}

    def test_valid_nested_statements_use_pinned_key_without_changing_payload(self):
        value = self.fixture()
        for response in (value, {'account': value}, {'session': {'account': value}}):
            before = copy.deepcopy(response)
            verify_response(response, AUTHORITY, now=1001)
            self.assertEqual(response, before)

    def test_tampered_missing_expired_or_wrong_issuer_is_rejected(self):
        for field, value in [('id', 5), ('public_id', '834726190583'), ('username', 'attacker'),
                             ('identity_proof', None)]:
            changed = self.fixture()
            changed[field] = value
            with self.assertRaises(ValueError):
                verify_response(changed, AUTHORITY, now=1001)
        for now in (969, 1600, 9999):
            with self.assertRaises(ValueError):
                verify_response(self.fixture(), AUTHORITY, now=now)
        for key in (None, '0' * 64):
            with self.assertRaises(ValueError):
                verify_response(self.fixture(), key, now=1001)
        forged = self.fixture()
        forged['identity_proof']['claims']['public_id'] = '834726190583'
        forged['public_id'] = '834726190583'
        with self.assertRaises(ValueError):
            verify_response(forged, AUTHORITY, now=1001)

    def test_temporary_password_matches_independent_server_kdf_vector(self):
        from remote import temporary_password_digest
        self.assertEqual(temporary_password_digest('ABCD2345', 'e' * 32),
            '117752eff893076d7cc2751758816f340985f711f88728bfb09ec3090f7fd274')
