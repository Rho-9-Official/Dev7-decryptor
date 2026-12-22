"""Tests for the MICRO_V2 GCM format and --gcm-brute (5.2).

Run from the repository root:

    python -m unittest discover -s tests -v

MICRO_V2 files are "MICRO_V2" | salt | iv | ciphertext | tag, with the key
from PBKDF2-HMAC-SHA512 over the salt XOR a fixed mask at 750,000 rounds.
Most tests here lower the round count so they run in seconds; one keeps the
real parameters. The end-to-end tests need UNMICRO_LICENSE, like the others.
"""
import contextlib
import hashlib
import io
import itertools
import json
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

FAST_ITERS = 1000


def gif(n):
    body = b'GIF89a' + os.urandom(max(0, n - 7))
    return body[:n - 1] + b';'


def make_v2(path, key, pt, iters=None):
    """Encrypt the way the 2026-11 bot does (decompiled Main02, r14)."""
    stored, iv = os.urandom(16), os.urandom(12)
    salt = bytes(a ^ unmicro.V2_SALT_MASK[i % 16] for i, a in enumerate(stored))
    dk = hashlib.pbkdf2_hmac('sha512', key.encode('utf-8'), salt, iters or unmicro.V2_KDF_ITERS, 32)
    with open(path, 'wb') as fh:
        fh.write(unmicro.V2_MAGIC + stored + iv + _gcm_seal(dk, iv, pt))


class V2Base(Base):
    def setUp(self):
        Base.setUp(self)
        unmicro._V2_HEAD_CACHE.clear()
        patch = unmicro.patch_format('MICRO_V2', rounds=FAST_ITERS)
        patch.start()
        self.addCleanup(patch.stop)

    def v2(self, name, key=KEY, n=5001):
        path = self.p(name)
        make_v2(path, key, gif(n))
        return path


class Format(V2Base):

    def test_header_unmasks_salt(self):
        path = self.v2('a.gif.cryptedmicro')
        with open(path, 'rb') as fh:
            stored = fh.read(24)[8:]
        size, kdf, iv, tag = unmicro.gcm_header(path)
        self.assertEqual(kdf.hash, 'sha512')
        self.assertEqual(kdf.iters, FAST_ITERS)
        self.assertEqual(kdf.salt, bytes(a ^ b for a, b in zip(stored, unmicro.V2_SALT_MASK)))
        self.assertTrue(unmicro.is_micro_v2(path))

    def test_old_gcm_header_unchanged(self):
        path = self.p('old.jpg.cryptedmicro')
        make_gcm(path, KEY, jpeg(5001))
        with open(path, 'rb') as fh:
            salt = fh.read(16)
        kdf = unmicro.gcm_header(path)[1]
        self.assertEqual(kdf, unmicro.GcmKdf('sha256', unmicro.GCM_KDF_ITERS, salt))
        # A bare salt still means the first GCM format.
        self.assertEqual(unmicro.gcm_kdf(KEY, salt), unmicro.gcm_kdf(KEY, kdf))
        self.assertFalse(unmicro.is_micro_v2(path))

    def test_decrypts_any_scheme(self):
        pt = gif(7003)
        path = self.p('b.gif.cryptedmicro')
        make_v2(path, KEY, pt)
        for scheme in ('gcm', 'auto', 'ecb'):
            got, verified, err = unmicro.decrypt_file(path, KEY, scheme=scheme)
            self.assertEqual((got, verified, err), (pt, True, None), scheme)
        self.assertIn('tag mismatch', unmicro.decrypt_file(path, 'wrong', scheme='gcm')[2])

    def test_block_aligned_v2(self):
        # 8 + 16 + 12 + n + 16 = 52 + n, a multiple of 16 when n = 4 mod 16.
        pt = gif(16 * 300 + 12)
        path = self.p('c.gif.cryptedmicro')
        make_v2(path, KEY, pt)
        self.assertEqual(os.path.getsize(path) % 16, 0)
        self.assertEqual(unmicro.decrypt_file(path, KEY)[0], pt)
        sink = io.BytesIO()
        self.assertIsNone(unmicro.gcm_decrypt_to(path, KEY, sink))
        self.assertEqual(sink.getvalue(), pt)

    def test_streamed_probe(self):
        path = self.v2('big.gif.cryptedmicro', n=40000)
        with mock.patch.object(unmicro, 'GCM_STREAM_ABOVE', 1000):
            unmicro._GCM_PROBE_CACHE.clear()
            mapping, _, remaining = unmicro.find_all_gcm_keys([path], [('supplied keys', lambda: iter(['nope', KEY]))], quiet=True)
        self.assertEqual(mapping, {KEY: [path]})
        self.assertEqual(remaining, [])

    def test_short_v2_is_a_stub(self):
        path = self.p('stub.gif.cryptedmicro')
        with open(path, 'wb') as fh:
            fh.write(unmicro.V2_MAGIC + os.urandom(40))
        self.assertEqual(unmicro.classify_damage(path, 48)[0], 'stub')

    def test_mixed_formats_one_search(self):
        old = []
        for i, n in enumerate((5001, 6007)):
            path = self.p('old%d.jpg.cryptedmicro' % i)
            make_gcm(path, 'old-key', jpeg(n))
            old.append(path)
        new = [self.v2('new%d.gif.cryptedmicro' % i, n=n) for i, n in enumerate((5003, 7001))]
        plan = [('supplied keys', lambda: iter(['nope', 'old-key', KEY]))]
        mapping, _, remaining = unmicro.find_all_gcm_keys(sorted(old + new), plan, quiet=True)
        self.assertEqual(sorted(mapping['old-key']), sorted(old))
        self.assertEqual(sorted(mapping[KEY]), sorted(new))
        self.assertEqual(remaining, [])

    def test_real_parameters(self):
        with unmicro.patch_format('MICRO_V2', rounds=750000):
            pt = gif(3001)
            path = self.p('real.gif.cryptedmicro')
            make_v2(path, KEY, pt, iters=750000)
            self.assertEqual(unmicro.gcm_header(path)[1].iters, 750000)
            self.assertEqual(unmicro.decrypt_file(path, KEY), (pt, True, None))


class Brute(V2Base):

    def test_strings_from_matches_product(self):
        alpha = list('abç7')
        for length in (1, 2, 3):
            want = [''.join(c) for c in itertools.product(alpha, repeat=length)]
            for start in (0, 1, 5, len(want) - 1, len(want)):
                self.assertEqual(list(unmicro.gen_strings_from(alpha, length, start)), want[start:])

    def test_tiers(self):
        tiers = unmicro.gcm_brute_tiers('abc', 2, 4)
        self.assertEqual([n for n, _ in tiers], ['GCM brute len=2', 'GCM brute len=3', 'GCM brute len=4'])
        self.assertEqual([f.size for _, f in tiers], [9, 27, 81])
        self.assertEqual(unmicro.plain_method('GCM brute len=3'), 'every possible key of 3 characters')

    def test_brute_finds_short_key(self):
        path = self.v2('a.gif.cryptedmicro', key='cab')
        found, tried = unmicro.sweep_gcm([path], unmicro.gcm_brute_tiers('abc', 1, 4), quiet=True)
        self.assertEqual(found, ['cab'])
        # All of length 1 and 2, then 'cab' is index 19 of length 3, in the
        # fifth chunk of four (one worker): tried counts whole chunks.
        self.assertEqual(tried, 3 + 9 + 20)

    def test_known_tiers_first(self):
        path = self.v2('a.gif.cryptedmicro', key='bb')
        plan = [('supplied keys', lambda: iter(['bb']))] + unmicro.gcm_brute_tiers('ab', 1, 3)
        found, tried = unmicro.sweep_gcm([path], plan, quiet=True)
        self.assertEqual((found, tried), (['bb'], 1))

    def test_checkpoint_resumes(self):
        path = self.v2('a.gif.cryptedmicro', key='cba')
        ck = self.p('sweep.ck')
        plan = [('supplied keys', lambda: iter(['nope']))] + unmicro.gcm_brute_tiers('abc', 1, 3)
        found, tried = unmicro.sweep_gcm([path], plan, quiet=True, limit=20, checkpoint=ck)
        self.assertEqual((found, tried), ([], 20))
        with open(ck) as fh:
            saved = json.load(fh)
        # 1 supplied + 3 of length 1 + 9 of length 2 = 13, so 7 into length 3.
        self.assertEqual((saved['tier'], saved['consumed'], saved['tried']), ('GCM brute len=3', 7, 20))
        tiers_seen = []
        real = unmicro.STATUS.method
        with mock.patch.object(unmicro.STATUS, 'method', lambda i, n: tiers_seen.append(i) or real(i, n)):
            found, tried = unmicro.sweep_gcm([path], plan, quiet=True, checkpoint=ck)
        self.assertEqual(found, ['cba'])
        # 'cba' is index 21 of length 3. The resumed run starts at index 7
        # and checks chunks of four up to index 22: 20 + 16 in all, and
        # only the length-3 tier ran again.
        self.assertEqual(tried, 20 + 16)
        self.assertEqual(tiers_seen, [4])

    def test_checkpoint_never_skips_a_hit(self):
        path = self.v2('a.gif.cryptedmicro', key='ba')
        ck = self.p('sweep.ck')
        plan = unmicro.gcm_brute_tiers('ab', 1, 3)
        self.assertEqual(unmicro.sweep_gcm([path], plan, quiet=True, checkpoint=ck)[0], ['ba'])
        unmicro._KDF_CACHE.clear()
        self.assertEqual(unmicro.sweep_gcm([path], plan, quiet=True, checkpoint=ck)[0], ['ba'])

    def test_checkpoint_of_other_files_ignored(self):
        a = self.v2('a.gif.cryptedmicro', key='bb')
        b = self.v2('b.gif.cryptedmicro', key='aa')
        ck = self.p('sweep.ck')
        plan = unmicro.gcm_brute_tiers('ab', 1, 3)
        unmicro.sweep_gcm([a], [('supplied keys', lambda: iter(['x']))] + plan, quiet=True, limit=4, checkpoint=ck)
        found, tried = unmicro.sweep_gcm([b], plan, quiet=True, checkpoint=ck)
        # A fresh search: both of length 1, then the first chunk of four.
        self.assertEqual((found, tried), (['aa'], 2 + 4))

    def test_time_estimate(self):
        path = self.v2('a.gif.cryptedmicro', key='ccc')
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            found, _ = unmicro.sweep_gcm([path], unmicro.gcm_brute_tiers('abc', 1, 3), quiet=False)
        self.assertEqual(found, ['ccc'])
        self.assertIn('for every length up to 3 characters', out.getvalue())
        self.assertEqual(unmicro._fmt_duration(3 * 86400), '3.0 days')
        self.assertEqual(unmicro._fmt_duration(223 * 31557600), '223 years')

    def test_workers(self):
        path = self.v2('a.gif.cryptedmicro', key='bca')
        found, _ = unmicro.sweep_gcm([path], unmicro.gcm_brute_tiers('abc', 3, 3), workers=2, quiet=True)
        self.assertEqual(found, ['bca'])


@unittest.skipUnless(LICENSE, 'set %s to run the end-to-end tests' % unmicro.LICENSE_ENV)
class EndToEnd(V2Base):
    def setUp(self):
        V2Base.setUp(self)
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

    def test_supplied_key_recovers_v2(self):
        pt = gif(16 * 200 + 12)
        make_v2(self.p('angel.gif.cryptedmicro'), KEY, pt)
        self.v2('other.gif.cryptedmicro')
        code, out = self.run_main('--in', self.dir, '--key', KEY, '--verbose')
        self.assertEqual(code, 0, out)
        self.assertIn('in format MICRO_V2', out)   # 5.3 names the format from the data
        self.assertNotIn('older version of the attack', out)
        self.assertEqual(self.recovered(), ['angel.gif', 'other.gif'])
        with open(os.path.join(self.out, [r for r, _, fs in os.walk(self.out) if 'angel.gif' in fs][0], 'angel.gif'), 'rb') as fh:
            self.assertEqual(fh.read(), pt)

    def test_gcm_brute_from_cli(self):
        self.v2('a.gif.cryptedmicro', key=self.short)
        code, out = self.run_main('--in', self.dir, '--gcm-brute', '--max-len', '2')
        self.assertEqual(code, 0, out)
        self.assertIn('FOUND A KEY', out)
        self.assertEqual(self.recovered(), ['a.gif'])

    def test_gcm_brute_resumes_from_cli(self):
        self.v2('a.gif.cryptedmicro', key=self.short)
        ck = self.p('run.ck')
        code, out = self.run_main('--in', self.dir, '--gcm-brute', '--max-len', '2', '--max-candidates', '300', '--checkpoint', ck)
        self.assertNotEqual(code, 0, out)
        self.assertTrue(os.path.exists(ck + '.gcm'))
        code, out = self.run_main('--in', self.dir, '--gcm-brute', '--max-len', '2', '--checkpoint', ck)
        self.assertEqual(code, 0, out)
        self.assertIn('Resuming the AES-GCM search', out)
        self.assertEqual(self.recovered(), ['a.gif'])

    def test_without_flag_no_brute(self):
        self.v2('a.gif.cryptedmicro', key='no-generator-makes-this-%s' % os.getpid())
        code, out = self.run_main('--in', self.dir, '--brute')
        self.assertEqual(code, 2, out)
        self.assertIn('--gcm-brute', out)

    def test_bad_lengths(self):
        self.v2('a.gif.cryptedmicro')
        code, out = self.run_main('--in', self.dir, '--gcm-brute', '--min-len', '3', '--max-len', '2')
        self.assertEqual(code, 2, out)
        self.assertIn('--min-len', out)
