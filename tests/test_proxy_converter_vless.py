"""Regression tests for VLESS encryption values emitted into mihomo configs."""

import unittest

import proxy_converter


class VlessEncryptionTests(unittest.TestCase):
    def test_accepts_valid_native_key(self):
        key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        value = "mlkem768x25519plus.native.0rtt." + key
        self.assertTrue(proxy_converter._valid_vless_encryption(value))

    def test_rejects_invalid_base64_key(self):
        key = "vZqZHPsWGSpw9xs155QfZ-r4xLMG2vazfFMIQiuFOvfHzmbDswthM9Olm-u_gSr8rPCt8"
        value = "mlkem768x25519plus.native.0rtt." + key
        self.assertFalse(proxy_converter._valid_vless_encryption(value))

    def test_rejects_unknown_rtt_mode(self):
        key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        value = "mlkem768x25519plus.native.2rtt." + key
        self.assertFalse(proxy_converter._valid_vless_encryption(value))

    def test_rejects_plain_aes_value(self):
        self.assertFalse(proxy_converter._valid_vless_encryption("aes-128-gcm"))

    def test_empty_value_is_accepted_as_omitted(self):
        self.assertTrue(proxy_converter._valid_vless_encryption(""))


if __name__ == "__main__":
    unittest.main()
