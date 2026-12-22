"""Tests for the FLDATAV1 (.crpyted) GCM format (5.2).

Run from the repository root:

    python -m unittest discover -s tests -v

The OctopusWarrior builds of the bot (2026-11) write <name>.crpyted as
"FLDATAV1" | iv | ciphertext | tag, with the key from PBKDF2-HMAC-SHA512
over a salt fixed in the build (not stored in the file) at 150,000 rounds.
Most tests here lower the round count so they run in seconds; one keeps the
real parameters. The end-to-end tests need UNMICRO_LICENSE, like the others.
"""
import contextlib
import hashlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import unmicro  # noqa: E402
from test_edge_cases import LICENSE, Base, KEY, _gcm_seal, jpeg, make_gcm  # noqa: E402
from test_micro_v2 import gif, make_v2  # noqa: E402

FAST_ITERS = 1000
# The salt in the decompiled OctopusWarriorV7 build (Crypto10, field f24).
BUILD_SALT = 'a37fc2915ed804bb62f31a873dc5490ef72c6b38a19d5074'


def make_fldata(path, key, pt, iters=None, salt=None):
    """Encrypt the way the OctopusWarriorV7 bot's !micro does (decompiled
    Crypto10.decryptAesGcm + useAes): magic, random 12-byte IV, then the
    AES/GCM/NoPadding output (ciphertext with the 16-byte tag on the end)."""
    iv = os.urandom(12)
    dk = hashlib.pbkdf2_hmac('sha512', key.encode('utf-8'), salt or unmicro.FLDATA_SALT, iters or unmicro.FLDATA_KDF_ITERS, 32)
    with open(path, 'wb') as fh:
        fh.write(b'FLDATAV1' + iv + _gcm_seal(dk, iv, pt))


class FlBase(Base):
    def setUp(self):
        Base.setUp(self)
        unmicro._V2_HEAD_CACHE.clear()
        # Round counts are formats data since 5.3; stopping the patches also
        # undoes any --fldata-salt a test applied.
        for name in ('FLDATAV1', 'MICRO_V2'):
            patch = unmicro.patch_format(name, rounds=FAST_ITERS)
            patch.start()
            self.addCleanup(patch.stop)

    def fl(self, name, key=KEY, n=5001):
        path = self.p(name)
        make_fldata(path, key, gif(n))
        return path


class Format(FlBase):

    def test_constants_match_the_build(self):
        self.assertEqual(unmicro.FLDATA_SALT.hex(), BUILD_SALT)
        self.assertEqual(unmicro.FLDATA_MAGIC, bytes([70, 76, 68, 65, 84, 65, 86, 49]))

    def test_header(self):
        path = self.fl('a.gif.crpyted')
        with open(path, 'rb') as fh:
            iv = fh.read(20)[8:]
        size, kdf, got_iv, tag = unmicro.gcm_header(path)
        self.assertEqual(kdf, unmicro.GcmKdf('sha512', FAST_ITERS, bytes.fromhex(BUILD_SALT)))
        self.assertEqual(got_iv, iv)
        self.assertTrue(unmicro.is_fldata(path))
        self.assertTrue(unmicro.is_tagged_gcm(path))
        self.assertFalse(unmicro.is_micro_v2(path))

    def test_decrypts_any_scheme(self):
        pt = jpeg(7003)
        path = self.p('b.jpg.crpyted')
        make_fldata(path, KEY, pt)
        for scheme in ('gcm', 'auto', 'ecb'):
            self.assertEqual(unmicro.decrypt_file(path, KEY, scheme=scheme), (pt, True, None), scheme)
        self.assertIn('tag mismatch', unmicro.decrypt_file(path, 'wrong', scheme='gcm')[2])

    def test_split_matches_header(self):
        pt = gif(3001)
        path = self.p('s.gif.crpyted')
        make_fldata(path, KEY, pt)
        with open(path, 'rb') as fh:
            data = fh.read()
        kdf, iv, body, tag = unmicro.gcm_split(data)
        self.assertEqual((kdf, iv, tag), unmicro.gcm_header(path)[1:])
        self.assertEqual(len(body), len(pt))

    def test_block_aligned(self):
        # 8 + 12 + n + 16 = 36 + n, a multiple of 16 when n = 12 mod 16.
        pt = gif(16 * 300 + 12)
        path = self.p('c.gif.crpyted')
        make_fldata(path, KEY, pt)
        self.assertEqual(os.path.getsize(path) % 16, 0)
        self.assertEqual(unmicro.decrypt_file(path, KEY)[0], pt)
        sink = io.BytesIO()
        self.assertIsNone(unmicro.gcm_decrypt_to(path, KEY, sink))
        self.assertEqual(sink.getvalue(), pt)

    def test_tiny_files(self):
        # Under the first GCM format's 44-byte minimum, still whole here.
        for n in (0, 1, 7):
            pt = os.urandom(n)
            path = self.p('t%d.txt.crpyted' % n)
            make_fldata(path, KEY, pt)
            self.assertTrue(unmicro.gcm_file(path, os.path.getsize(path)))
            self.assertIsNone(unmicro.classify_damage(path, os.path.getsize(path)))
            self.assertEqual(unmicro.decrypt_file(path, KEY), (pt, True, None))

    def test_short_is_a_stub(self):
        path = self.p('stub.gif.crpyted')
        with open(path, 'wb') as fh:
            fh.write(unmicro.FLDATA_MAGIC + os.urandom(20))
        verdict = unmicro.classify_damage(path, 28)
        self.assertEqual(verdict[0], 'stub')
        self.assertIn('FLDATAV1', verdict[1])
        self.assertFalse(unmicro.gcm_file(path, 28))

    def test_one_stretch_for_all_files(self):
        paths = [self.fl('f%d.gif.crpyted' % i, n=n) for i, n in enumerate((5001, 6007, 7001))]
        kdfs = {unmicro.gcm_header(p)[1] for p in paths}
        self.assertEqual(len(kdfs), 1)
        calls = []
        real = unmicro.gcm_kdf
        with mock.patch.object(unmicro, 'gcm_kdf', side_effect=lambda k, s: calls.append(k) or real(k, s)):
            for p in paths:
                self.assertTrue(unmicro.decrypt_file(p, KEY)[1])
        self.assertEqual(calls, [KEY])

    def test_names(self):
        self.assertTrue(unmicro.is_encrypted_name('report.docx.crpyted'))
        self.assertTrue(unmicro.is_encrypted_name('REPORT.DOCX.CRPYTED'))
        self.assertTrue(unmicro.is_encrypted_name('a.png.cryptedmicro'))
        self.assertFalse(unmicro.is_encrypted_name('a.png.crypted'))
        self.assertEqual(unmicro.strip_ext('report.docx.crpyted'), 'report.docx')
        self.assertEqual(unmicro.strip_ext('a.PNG.CRYPTEDMICRO'), 'a.PNG')
        out = unmicro.mirrored_path('/out', '/x/y/report.docx.crpyted', flat=True)
        self.assertEqual(out, os.path.join('/out', 'report.docx'))

    def test_collect_finds_both(self):
        self.fl('d/a.gif.crpyted')
        make_v2(self.p('d/b.gif.cryptedmicro'), KEY, gif(4001))
        got = sorted(os.path.basename(f) for f in unmicro.collect(self.p('d'), True))
        self.assertEqual(got, ['a.gif.crpyted', 'b.gif.cryptedmicro'])

    def test_other_build_salt(self):
        other = os.urandom(24)
        path = self.p('o.gif.crpyted')
        pt = gif(4001)
        make_fldata(path, KEY, pt, salt=other)
        self.assertIsNone(unmicro.decrypt_file(path, KEY)[0])
        unmicro.set_fldata_salt(other)
        unmicro._KDF_CACHE.clear()
        self.assertEqual(unmicro.decrypt_file(path, KEY), (pt, True, None))

    def test_mixed_formats_one_search(self):
        old = []
        for i, n in enumerate((5001, 6007)):
            path = self.p('old%d.jpg.cryptedmicro' % i)
            make_gcm(path, 'old-key', jpeg(n))
            old.append(path)
        v2 = [self.p('v2-%d.gif.cryptedmicro' % i) for i in range(2)]
        for p in v2:
            make_v2(p, 'v2-key', gif(5003))
        fl = [self.fl('fl%d.gif.crpyted' % i, n=n) for i, n in enumerate((5003, 7001))]
        plan = [('supplied keys', lambda: iter(['nope', 'old-key', 'v2-key', KEY]))]
        mapping, _, remaining = unmicro.find_all_gcm_keys(sorted(old + v2 + fl), plan, quiet=True)
        self.assertEqual(sorted(mapping['old-key']), sorted(old))
        self.assertEqual(sorted(mapping['v2-key']), sorted(v2))
        self.assertEqual(sorted(mapping[KEY]), sorted(fl))
        self.assertEqual(remaining, [])

    def test_real_parameters(self):
        with unmicro.patch_format('FLDATAV1', rounds=150000):
            pt = gif(3001)
            path = self.p('real.gif.crpyted')
            make_fldata(path, KEY, pt, iters=150000)
            self.assertEqual(unmicro.gcm_header(path)[1].iters, 150000)
            self.assertEqual(unmicro.decrypt_file(path, KEY), (pt, True, None))


@unittest.skipUnless(LICENSE, 'set %s to run the end-to-end tests' % unmicro.LICENSE_ENV)
class EndToEnd(FlBase):
    def setUp(self):
        FlBase.setUp(self)
        self.out = tempfile.mkdtemp(prefix='unmicro-out-')
        self.addCleanup(shutil.rmtree, self.out, True)
        unmicro._unlock(LICENSE)
        alpha = unmicro.get_model().dumb_alphabet('turkish')
        self.short = alpha[5] + alpha[2]

    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = unmicro.main(['--license', LICENSE, '--workers', '2', '--out', self.out, '-y'] + list(argv))
        return code, out.getvalue()

    def recovered(self):
        return sorted(f for _, _, fs in os.walk(self.out) for f in fs if not f.endswith('.txt'))

    def test_supplied_key_recovers(self):
        pt = jpeg(16 * 200 + 12)
        make_fldata(self.p('photo.jpg.crpyted'), KEY, pt)
        self.fl('other.gif.crpyted')
        code, out = self.run_main('--in', self.dir, '--key', KEY, '--verbose')
        self.assertEqual(code, 0, out)
        self.assertIn('in format FLDATAV1', out)   # 5.3 names the format from the data
        self.assertEqual(self.recovered(), ['other.gif', 'photo.jpg'])
        with open(os.path.join(self.out, [r for r, _, fs in os.walk(self.out) if 'photo.jpg' in fs][0], 'photo.jpg'), 'rb') as fh:
            self.assertEqual(fh.read(), pt)

    def test_gcm_brute_from_cli(self):
        self.fl('a.gif.crpyted', key=self.short)
        code, out = self.run_main('--in', self.dir, '--gcm-brute', '--max-len', '2')
        self.assertEqual(code, 0, out)
        self.assertIn('FOUND A KEY', out)
        self.assertEqual(self.recovered(), ['a.gif'])

    def test_fldata_salt_flag(self):
        other = os.urandom(24)
        make_fldata(self.p('o.gif.crpyted'), KEY, gif(4001), salt=other)
        code, out = self.run_main('--in', self.dir, '--key', KEY)
        self.assertNotEqual(code, 0, out)
        code, out = self.run_main('--in', self.dir, '--key', KEY, '--fldata-salt', other.hex())
        self.assertEqual(code, 0, out)
        self.assertEqual(self.recovered(), ['o.gif'])

    def test_bad_salt_flag(self):
        self.fl('a.gif.crpyted')
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                unmicro.main(['--license', LICENSE, '--in', self.dir, '--fldata-salt', 'zz'])


if __name__ == '__main__':
    unittest.main()
