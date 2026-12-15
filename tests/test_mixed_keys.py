"""Folders encrypted under more than one key, and bare MP3s.

With several keys in play, a wrong key can claim a file by chance: its first
block decrypts to a two byte signature (BM, MZ, 1f 8b ...) about 1 time in
13,000. The old mapping gave the file to the first key that claimed it and
recovery never tried another, so the file failed (or, if the padding also
happened to be valid, was saved as noise). These tests build that collision
on purpose by searching file starts until one hits.

Run from the repository root:

    python -m unittest discover -s tests -v

The end-to-end test drives main() and needs the build's license key in
UNMICRO_LICENSE; it is skipped without it. The encrypt side lives only in the
test files, never in unmicro.py.
"""
import contextlib
import io
import os
import random
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import unmicro  # noqa: E402
from test_edge_cases import _ecb_seal, make_ecb, jpeg  # noqa: E402

LICENSE = os.environ.get(unmicro.LICENSE_ENV)
K1 = 'fixture-key-alpha'
K2 = 'fixture-key-bravo'
RNG = random.Random(4242)


def collide(starts):
    """The first 16-byte plaintext from starts that, encrypted under K2,
    decrypts under K1 to something identify() recognises."""
    unmicro._init_backend(False)
    k1, k2 = unmicro.key_bytes(K1), unmicro.key_bytes(K2)
    for p in starts:
        if unmicro.identify(unmicro._dec_blocks(k1, _ecb_seal(k2, p)))[0]:
            return p
    raise AssertionError('no collision found in the search space')


def text_starts():
    for i in range(10 ** 6):
        yield ('Notes #%09d\n' % i).encode()[:16].ljust(16, b' ')


def jpeg_starts():
    for units in (0, 1, 2):
        for dens in range(65536):
            yield (b'\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01' + bytes([units]) + dens.to_bytes(2, 'big'))


def jpeg_from(start, n=5000):
    rest = jpeg(n)
    # jpeg() lays out SOI + APP0 (20 bytes) + SOS; keep its tail after our
    # first 16 bytes so the marker chain stays valid.
    return start + rest[16:]


@unittest.skipIf(_ecb_seal is None, 'no AES library to build fixtures')
class MappingTests(unittest.TestCase):

    def setUp(self):
        unmicro._init_backend(False)
        self.dir = tempfile.mkdtemp(prefix='unmicro-mixed-')
        self.addCleanup(shutil.rmtree, self.dir, True)

    def p(self, name):
        return os.path.join(self.dir, name)

    def test_collision_is_real(self):
        start = collide(jpeg_starts())
        path = self.p('photo.jpg.cryptedmicro')
        make_ecb(path, K2, jpeg_from(start))
        with open(path, 'rb') as fh:
            blk = fh.read(16)
        self.assertIsNotNone(unmicro.identify(unmicro._dec_blocks(unmicro.key_bytes(K1), blk))[0])
        self.assertIsNotNone(unmicro.identify(unmicro._dec_blocks(unmicro.key_bytes(K2), blk))[0])

    def test_file_claimed_by_two_keys_goes_to_the_right_one(self):
        start = collide(jpeg_starts())
        path = self.p('photo.jpg.cryptedmicro')
        make_ecb(path, K2, jpeg_from(start))
        mapping = unmicro.map_keys_to_files([path], [K1, K2])
        self.assertEqual(mapping, {K2: [path]})

    def test_each_file_has_one_key(self):
        files = []
        for i in range(4):
            files.append(self.p('a%d.jpg.cryptedmicro' % i))
            make_ecb(files[-1], K1 if i % 2 else K2, jpeg(3000 + 160 * i))
        mapping = unmicro.map_keys_to_files(files, [K1, K2])
        seen = [p for hits in mapping.values() for p in hits]
        self.assertEqual(sorted(seen), sorted(files))
        self.assertEqual(len(seen), len(set(seen)))

    def test_retry_finds_the_other_key(self):
        start = collide(text_starts())
        body = start + b'the minutes of the meeting, nothing more. ' * 60
        path = self.p('notes.txt.cryptedmicro')
        make_ecb(path, K2, body)
        # K1 claims it (its first block shows a signature) and K2 does not
        # (plain text has none), so the mapping can only say K1.
        self.assertEqual(unmicro.map_keys_to_files([path], [K1, K2]), {K1: [path]})
        first = unmicro.decrypt_file(path, K1, verify=True)
        self.assertFalse(first[1])
        pt, verified, err, key = unmicro.retry_other_keys(path, K1, [K1, K2], 'ecb', first)
        self.assertTrue(verified)
        self.assertEqual(key, K2)
        self.assertEqual(pt, body)

    def test_retry_keeps_first_result_when_nothing_verifies(self):
        path = self.p('blob.bin.cryptedmicro')
        make_ecb(path, K1, os.urandom(3000))
        first = unmicro.decrypt_file(path, K1, verify=True)
        self.assertIsNotNone(first[0])
        got = unmicro.retry_other_keys(path, K1, [K1, K2], 'ecb', first)
        self.assertEqual(got[3], K1)
        self.assertEqual(got[0], first[0])


class Mp3Tests(unittest.TestCase):

    @staticmethod
    def frames(count=40):
        out = b''
        for _ in range(count):
            hdr = bytes([0xFF, 0xFB, 0x90, 0x64])  # 128 kbps, 44.1 kHz, no padding
            out += hdr + os.urandom(unmicro._mp3_frame_len(hdr) - 4)
        return out

    def test_bare_mp3_verifies(self):
        data = self.frames()
        self.assertEqual(unmicro.validate_plaintext(data), (True, 'MP3'))
        self.assertTrue(unmicro.validate_plaintext(data + b'TAG' + bytes(125))[0])

    def test_id3_mp3_still_verifies(self):
        data = b'ID3\x03\x00\x00\x00\x00\x00\x0a' + bytes(10) + self.frames()
        self.assertTrue(unmicro.validate_plaintext(data)[0])

    def test_mpeg2_and_crc_variants_verify(self):
        for hdr in (b'\xff\xf3\x84\x64', b'\xff\xe3\x40\xc4', b'\xff\xfa\x90\x64'):
            n = unmicro._mp3_frame_len(hdr)
            self.assertIsNotNone(n, hdr.hex())
            data = b''.join(hdr + os.urandom(n - 4) for _ in range(30))
            self.assertEqual(unmicro.validate_plaintext(data), (True, 'MP3'), hdr.hex())

    def test_forged_mp3_rejected(self):
        hits = sum(unmicro.validate_plaintext(magic + os.urandom(5000))[0]
                   for magic in (b'\xff\xfb', b'\xff\xf3', b'\xff\xe2') for _ in range(500))
        self.assertEqual(hits, 0)


@unittest.skipIf(_ecb_seal is None, 'no AES library to build fixtures')
@unittest.skipUnless(LICENSE, 'set %s to run the end-to-end tests' % unmicro.LICENSE_ENV)
class EndToEnd(unittest.TestCase):

    def setUp(self):
        unmicro._init_backend(False)
        self.dir = tempfile.mkdtemp(prefix='unmicro-mixed-')
        self.out = tempfile.mkdtemp(prefix='unmicro-out-')
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.addCleanup(shutil.rmtree, self.out, True)

    def test_two_keys_and_a_chance_claim_all_recover(self):
        make_ecb(os.path.join(self.dir, 'one.jpg.cryptedmicro'), K1, jpeg(4000))
        make_ecb(os.path.join(self.dir, 'two.jpg.cryptedmicro'), K2, jpeg(4100))
        start = collide(text_starts())
        body = start + b'the minutes of the meeting, nothing more. ' * 60
        make_ecb(os.path.join(self.dir, 'notes.txt.cryptedmicro'), K2, body)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = unmicro.main(['--license', LICENSE, '--workers', '1', '--out', self.out,
                                 '--in', self.dir, '--key', K1, '--key', K2])
        text = out.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn('ALL USABLE FILES RECOVERED', text)
        self.assertRegex(text, r'Recovered and checked \.*\s+3\b')
        found = [os.path.join(d, f) for d, _, fs in os.walk(self.out) for f in fs if f.startswith('notes')]
        self.assertEqual(len(found), 1, found)
        with open(found[0], 'rb') as fh:
            self.assertEqual(fh.read(), body)


if __name__ == '__main__':
    unittest.main()
