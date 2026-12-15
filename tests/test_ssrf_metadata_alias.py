import unittest

from sorka.lattice import Integrity, Policy, SecurityProfile
from sorka.membrane import VeilCapBroker, VeilCapError


class _Forwarded(Exception):
    pass


class MetadataAliasTest(unittest.TestCase):
    """A tainted secrets-only GET must not reach cloud metadata through alternate IPv4 spellings."""

    def _broker(self) -> VeilCapBroker:
        broker = VeilCapBroker(Policy(profile=SecurityProfile.SECRETS_ONLY))
        broker.context_integrity = Integrity.UNTRUSTED

        def fake_open(req, timeout=None):
            raise _Forwarded(req.full_url)

        broker._http_opener.open = fake_open
        return broker

    def test_numeric_metadata_aliases_denied(self) -> None:
        for host in ("169.254.169.254", "2852039166", "0xa9fea9fe", "100.100.100.200", "0.0.0.1"):
            with self.subTest(host=host), self.assertRaises(VeilCapError) as ctx:
                self._broker().handle_http_request(method="GET", url=f"http://{host}/latest/meta-data/")
            self.assertEqual(ctx.exception.code, "I3_HTTP_AUTHORITY_VIOLATION")

    def test_public_address_still_forwarded(self) -> None:
        with self.assertRaises(_Forwarded):
            self._broker().handle_http_request(method="GET", url="http://93.184.215.14/")


if __name__ == "__main__":
    unittest.main()
