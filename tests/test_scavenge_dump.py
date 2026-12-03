"""Tests for --scavenge on memory dumps of the bot (5.2).

The lab showed the OctopusWarrior bot's heap still holds the Discord message
after !micro runs: '"content":"!micro fixture-key7"', the command string and the
bare key. These check that the scavenger puts such a key first, keeps keys
with spaces and non-ASCII letters whole, reads big files through a memory
map, and does not flood the search with binary that happens to decode.

Run from the repository root:

    python -m unittest discover -s tests -v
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
from test_edge_cases import LICENSE  # noqa: E402
from test_fldata import FlBase, make_fldata  # noqa: E402
from test_micro_v2 import gif  # noqa: E402


def noise(n, seed=7):
    r = random.Random(seed)
    return bytes(r.getrandbits(8) for _ in range(n))


class Scavenge(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='unmicro-scav-')
        self.addCleanup(shutil.rmtree, self.dir, True)

    def dump(self, data, name='heap.bin'):
        p = os.path.join(self.dir, name)
        with open(p, 'wb') as fh:
            fh.write(data)
        return p

    def test_message_json_key_comes_first(self):
        heap = (noise(5000) + b'{"type":0,"content":"!micro fixture-key7","timestamp":"2026-12-02T11:28:40Z"}'
                + noise(3000, 2) + b'some ascii words here ' + noise(100, 3))
        p = self.dump(heap)
        got = list(unmicro.iter_scavenged([p]))
        self.assertEqual(got[0], 'fixture-key7')
        self.assertIn('some', got)

    def test_old_split_missed_it(self):
        # Positive control: whitespace splitting alone never gives the key
        # out of the JSON, which is why the command pass exists.
        run = b'"content":"!micro fixture-key7","timestamp":"2026"'
        toks = [t for t in run.decode().split() if 4 <= len(t) <= 48]
        self.assertNotIn('fixture-key7', toks)

    def test_unmicro_and_whole_argument(self):
        p = self.dump(noise(200) + b'!unmicro gizli anahtar\x00' + noise(200, 4))
        got = unmicro.scavenge_command_keys([p])
        self.assertEqual(got[:2], ['gizli anahtar', 'gizli'])

    def test_phrase_run_kept_whole(self):
        p = self.dump(noise(300) + b'\x00\x00gizli anahtar\x00\x00' + noise(300, 5))
        self.assertIn('gizli anahtar', list(unmicro.iter_scavenged([p])))

    def test_utf16_turkish_key(self):
        p = self.dump(noise(400) + 'şifre2026'.encode('utf-16le') + b'\x00\x00' + noise(400, 6))
        self.assertIn('şifre2026', list(unmicro.iter_scavenged([p])))

    def test_utf16_command(self):
        p = self.dump(noise(100) + '!micro Şifre-ğ9'.encode('utf-16le') + b'\x00\x00' + noise(100, 8))
        self.assertEqual(unmicro.scavenge_command_keys([p])[0], 'Şifre-ğ9')

    def test_latin1_compact_string_command(self):
        # Java keeps a string whose characters all fit Latin-1 as one byte each.
        p = self.dump(noise(100) + b'!micro \xe7\xf6z12\x00' + noise(100, 9))
        self.assertEqual(unmicro.scavenge_command_keys([p])[0], '\xe7\xf6z12')

    def test_utf8_key(self):
        p = self.dump(noise(100) + b'\x00g\xc3\xbczel99\x00' + noise(100, 10))
        self.assertIn('g\xfczel99', list(unmicro.iter_scavenged([p])))

    def test_random_binary_does_not_flood(self):
        p = self.dump(noise(1 << 20, 11))
        got = list(unmicro.iter_scavenged([p]))
        non_ascii = [g for g in got if any(ord(c) > 0x7f for c in g)]
        self.assertLess(len(non_ascii), 40, non_ascii[:20])

    def test_empty_and_missing(self):
        p = self.dump(b'', 'empty.bin')
        self.assertEqual(list(unmicro.iter_scavenged([p, os.path.join(self.dir, 'nope')])), [])

    def test_memory_map_used(self):
        p = self.dump(b'x' * 10 + b'\x00!micro mapped1\x00')
        fh, data = unmicro._scav_map(p)
        try:
            import mmap
            self.assertIsInstance(data, mmap.mmap)
        finally:
            data.close()
            fh.close()
        self.assertEqual(unmicro.scavenge_command_keys([p]), ['mapped1'])


@unittest.skipUnless(LICENSE, 'set %s to run the end-to-end tests' % unmicro.LICENSE_ENV)
class EndToEnd(FlBase):
    def test_key_with_space_from_heap(self):
        unmicro._unlock(LICENSE)
        out = tempfile.mkdtemp(prefix='unmicro-out-')
        self.addCleanup(shutil.rmtree, out, True)
        pt = gif(4001)
        make_fldata(self.p('f', 'a.gif.crpyted'), 'gizli anahtar', pt)
        dump = os.path.join(tempfile.mkdtemp(prefix='unmicro-dump-'), 'javaw.dmp')
        self.addCleanup(shutil.rmtree, os.path.dirname(dump), True)
        with open(dump, 'wb') as fh:
            fh.write(noise(20000) + b'{"content":"!micro gizli anahtar","x":1}' + noise(20000, 12))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            code = unmicro.main(['--license', LICENSE, '--workers', '2', '--out', out, '-y', '--in', self.p('f'), '--scavenge', dump])
        self.assertEqual(code, 0, buf.getvalue())
        self.assertIn("FOUND A KEY: 'gizli anahtar'", buf.getvalue())
        got = [os.path.join(r, f) for r, _, fs in os.walk(out) for f in fs if f == 'a.gif']
        with open(got[0], 'rb') as fh:
            self.assertEqual(fh.read(), pt)


if __name__ == '__main__':
    unittest.main()
