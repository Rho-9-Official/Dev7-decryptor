"""Tests for --in-place (restore files where they were) and the archive step
(--archive-encrypted): nothing is overwritten, the encrypted copies are only
deleted after a zip holding them has been read back and checked.

Run from the repository root:

    python -m unittest discover -s tests -v

The end-to-end tests need UNMICRO_LICENSE, like the others.
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import unmicro  # noqa: E402
from test_edge_cases import LICENSE, KEY, jpeg, make_ecb  # noqa: E402
from test_fldata import FlBase, make_fldata  # noqa: E402
from test_micro_v2 import gif  # noqa: E402


def sha(path):
    with open(path, 'rb') as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def read(path):
    with open(path, 'rb') as fh:
        return fh.read()


class Placement(FlBase):
    """RestoreJournal.place on its own: no license needed."""

    def setUp(self):
        FlBase.setUp(self)
        self.out = tempfile.mkdtemp(prefix='unmicro-out-')
        self.addCleanup(shutil.rmtree, self.out, True)
        self.j = unmicro.RestoreJournal.create(self.out)

    def part(self, enc, data):
        tmp = unmicro.in_place_temp(enc)
        with open(tmp, 'wb') as fh:
            fh.write(data)
        return tmp

    def test_target_and_temp(self):
        enc = self.p('docs', 'report.docx.crpyted')
        self.assertEqual(unmicro.in_place_target(enc), self.p('docs', 'report.docx'))
        tmp = unmicro.in_place_temp(enc)
        self.assertEqual(os.path.dirname(tmp), self.p('docs'))
        self.assertTrue(os.path.basename(tmp).startswith('.report.docx'))

    def test_restores_and_leaves_encrypted(self):
        enc = self.fl(os.path.join('a', 'photo.gif.crpyted'))
        before = sha(enc)
        e = self.j.place(enc, self.part(enc, b'plain'))
        self.assertEqual(e['status'], 'restored')
        self.assertEqual(read(self.p('a', 'photo.gif')), b'plain')
        self.assertEqual(sha(enc), before)
        self.assertFalse(os.path.exists(unmicro.in_place_temp(enc)))
        self.assertEqual(e['restored_sha256'], hashlib.sha256(b'plain').hexdigest())

    def test_same_file_already_there(self):
        enc = self.fl(os.path.join('b', 'x.gif.crpyted'))
        with open(self.p('b', 'x.gif'), 'wb') as fh:
            fh.write(b'same')
        e = self.j.place(enc, self.part(enc, b'same'))
        self.assertEqual(e['status'], 'already-there')
        self.assertEqual(sorted(os.listdir(self.p('b'))), ['x.gif', 'x.gif.crpyted'])

    def test_different_file_never_overwritten(self):
        enc = self.fl(os.path.join('c', 'x.gif.crpyted'))
        with open(self.p('c', 'x.gif'), 'wb') as fh:
            fh.write(b'someone elses file')
        e = self.j.place(enc, self.part(enc, b'restored bytes'))
        self.assertEqual(e['status'], 'renamed')
        self.assertEqual(read(self.p('c', 'x.gif')), b'someone elses file')
        self.assertEqual(read(e['restored']), b'restored bytes')
        self.assertEqual(os.path.basename(e['restored']), 'x (restored).gif')
        # And again: the next one does not take the first one's name.
        e2 = self.j.place(enc, self.part(enc, b'third'))
        self.assertEqual(os.path.basename(e2['restored']), 'x (restored) (1).gif')

    def test_fallback_without_hard_links(self):
        enc = self.fl(os.path.join('d', 'x.gif.crpyted'))
        with mock.patch.object(unmicro.os, 'link', side_effect=OSError(1, 'not supported')):
            e = self.j.place(enc, self.part(enc, b'data'))
            self.assertEqual(e['status'], 'restored')
            with open(self.p('d', 'other.txt'), 'wb') as fh:
                fh.write(b'keep')
            with self.assertRaises(FileExistsError):
                unmicro._place_new(self.part(enc, b'new'), self.p('d', 'other.txt'))
        self.assertEqual(read(self.p('d', 'other.txt')), b'keep')

    def test_journal_round_trip(self):
        enc = self.fl(os.path.join('e', 'x.gif.crpyted'))
        self.j.place(enc, self.part(enc, b'data'))
        self.j.save()
        j2 = unmicro.RestoreJournal.load(self.j.path)
        self.assertEqual(j2.entries[0]['encrypted'], os.path.abspath(enc))
        with open(self.p('notjournal.json'), 'w') as fh:
            json.dump({'x': 1}, fh)
        with self.assertRaises(ValueError):
            unmicro.RestoreJournal.load(self.p('notjournal.json'))

    def test_space_check(self):
        enc = self.fl(os.path.join('f', 'x.gif.crpyted'))
        self.assertEqual(unmicro.in_place_space_problems([enc]), [])
        with mock.patch.object(unmicro, '_free_bytes', return_value=10):
            short = unmicro.in_place_space_problems([enc])
        self.assertEqual(len(short), 1)
        self.assertEqual(short[0][1], os.path.getsize(enc))

    def test_member_name(self):
        # On Windows a rooted path without a drive gets the current one
        # (D:\home\...), which becomes the first folder of the member name.
        drive = os.path.splitdrive(os.path.abspath(os.sep))[0].replace(':', '')
        want = (drive + '/' if drive else '') + 'home/u/a b/x.jpg.crpyted'
        self.assertEqual(unmicro.archive_member_name('/home/u/a b/x.jpg.crpyted'), want)


class Archive(Placement):

    def restored_set(self, n=3):
        encs = []
        for i in range(n):
            enc = self.fl(os.path.join('g%d' % i, 'f%d.gif.crpyted' % i), n=3000 + i)
            self.j.place(enc, self.part(enc, b'plain %d' % i))
            encs.append(enc)
        self.j.save()
        return encs

    def test_zips_checks_then_deletes(self):
        encs = self.restored_set()
        sums = {os.path.abspath(e): sha(e) for e in encs}
        deleted, kept, zips, problems = unmicro.archive_encrypted(self.j)
        self.assertEqual((deleted, kept, problems), (3, 0, []))
        self.assertEqual(len(zips), 1)
        for e in encs:
            self.assertFalse(os.path.exists(e))
            self.assertTrue(os.path.exists(unmicro.in_place_target(e)))
        with zipfile.ZipFile(zips[0]) as z:
            self.assertIsNone(z.testzip())
            man = json.loads(z.read(unmicro.ARCHIVE_MANIFEST))
            self.assertEqual(len(man['files']), 3)
            for f in man['files']:
                self.assertEqual(hashlib.sha256(z.read(f['member'])).hexdigest(), sums[f['path']])
                self.assertEqual(z.getinfo(f['member']).compress_type, zipfile.ZIP_STORED)
        j2 = unmicro.RestoreJournal.load(self.j.path)
        self.assertTrue(all(e['deleted'] and e['archive'] == zips[0] for e in j2.entries))
        # Running it again finds nothing to do.
        self.assertEqual(unmicro.archive_encrypted(j2), (0, 0, [], []))

    def test_missing_restored_copy_keeps_encrypted(self):
        encs = self.restored_set(2)
        os.remove(unmicro.in_place_target(encs[0]))
        deleted, kept, zips, problems = unmicro.archive_encrypted(self.j)
        self.assertEqual(deleted, 1)
        self.assertTrue(os.path.exists(encs[0]))
        self.assertFalse(os.path.exists(encs[1]))
        self.assertIn('restored copy is missing', problems[0][1])

    def test_bad_zip_deletes_nothing(self):
        encs = self.restored_set(2)
        with mock.patch.object(zipfile.ZipFile, 'testzip', return_value='x'):
            deleted, kept, zips, problems = unmicro.archive_encrypted(self.j)
        self.assertEqual((deleted, zips), (0, []))
        self.assertTrue(all(os.path.exists(e) for e in encs))
        self.assertIn('did not verify', problems[0][1])

    def test_mismatched_member_deletes_nothing(self):
        # Positive control for the read-back: a member whose bytes differ
        # from what went in must stop the deletes.
        encs = self.restored_set(2)
        real_open = zipfile.ZipFile.open

        def corrupt_open(zself, name, mode='r', *a, **kw):
            fh = real_open(zself, name, mode, *a, **kw)
            if mode == 'r':
                data = fh.read()
                return io.BytesIO(bytes([data[0] ^ 1]) + data[1:] if data else data)
            return fh
        with mock.patch.object(zipfile.ZipFile, 'open', corrupt_open), mock.patch.object(zipfile.ZipFile, 'testzip', return_value=None):
            deleted, kept, zips, problems = unmicro.archive_encrypted(self.j)
        self.assertEqual(deleted, 0)
        self.assertTrue(all(os.path.exists(e) for e in encs))
        self.assertIn('does not match', problems[0][1])

    def test_changed_after_zip_is_kept(self):
        encs = self.restored_set(2)
        real = unmicro._fsync_path

        def fsync_then_touch(path):
            real(path)
            if path.endswith('.zip.part'):       # the zip is written; the file changes before the deletes
                with open(encs[0], 'ab') as fh:
                    fh.write(b'!')
        with mock.patch.object(unmicro, '_fsync_path', fsync_then_touch):
            deleted, kept, zips, problems = unmicro.archive_encrypted(self.j)
        self.assertEqual((deleted, kept), (1, 1))
        self.assertTrue(os.path.exists(encs[0]))
        self.assertIn('changed after it was zipped', problems[0][1])

    def test_low_space_splits_into_parts(self):
        encs = self.restored_set(3)
        size = max(os.path.getsize(e) for e in encs)
        budget = [unmicro.ARCHIVE_SPACE_MARGIN + size + 10]
        with mock.patch.object(unmicro, '_free_bytes', side_effect=lambda p: budget[0]):
            deleted, kept, zips, problems = unmicro.archive_encrypted(self.j)
        self.assertEqual((deleted, problems), (3, []))
        self.assertEqual(len(zips), 3)
        self.assertTrue(all('-part' in os.path.basename(z) for z in zips))

    def test_no_space_deletes_nothing(self):
        encs = self.restored_set(2)
        with mock.patch.object(unmicro, '_free_bytes', return_value=0):
            deleted, kept, zips, problems = unmicro.archive_encrypted(self.j)
        self.assertEqual((deleted, zips), (0, []))
        self.assertTrue(all(os.path.exists(e) for e in encs))
        self.assertIn('not enough free space', problems[0][1])

    def test_cli_route_needs_no_license(self):
        self.restored_set(2)
        other = tempfile.mkdtemp(prefix='unmicro-zip-')
        self.addCleanup(shutil.rmtree, other, True)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = unmicro.main(['--archive-encrypted', self.j.path, '--archive-to', other])
        self.assertEqual(code, 0, out.getvalue())
        self.assertEqual(len([f for f in os.listdir(other) if f.endswith('.zip')]), 1)


@unittest.skipUnless(LICENSE, 'set %s to run the end-to-end tests' % unmicro.LICENSE_ENV)
class EndToEnd(FlBase):
    def setUp(self):
        FlBase.setUp(self)
        self.out = tempfile.mkdtemp(prefix='unmicro-out-')
        self.addCleanup(shutil.rmtree, self.out, True)
        unmicro._unlock(LICENSE)

    def run_main(self, *argv, stdin_tty=False, answer=None):
        out = io.StringIO()
        with contextlib.ExitStack() as st:
            st.enter_context(contextlib.redirect_stdout(out))
            st.enter_context(contextlib.redirect_stderr(io.StringIO()))
            if stdin_tty:
                st.enter_context(mock.patch.object(sys.stdin, 'isatty', return_value=True))
                st.enter_context(mock.patch('builtins.input', side_effect=lambda prompt='': (out.write(prompt), answer)[1]))
            code = unmicro.main(['--license', LICENSE, '--workers', '2', '--out', self.out] + list(argv))
        return code, out.getvalue()

    def journal(self):
        js = [f for f in os.listdir(self.out) if f.startswith(unmicro.RESTORE_JOURNAL_PREFIX) and f.endswith('.json')]
        self.assertEqual(len(js), 1, js)
        return unmicro.RestoreJournal.load(os.path.join(self.out, js[0]))

    def test_restores_in_place_without_archiving(self):
        a, b = gif(5001), jpeg(7003)
        make_fldata(self.p('pics', 'a.gif.crpyted'), KEY, a)
        make_fldata(self.p('docs', 'b.jpg.crpyted'), KEY, b)
        with open(self.p('docs', 'b.jpg'), 'wb') as fh:
            fh.write(b'not the same')
        code, out = self.run_main('--in', self.dir, '--key', KEY, '--in-place', '-y')
        self.assertEqual(code, 0, out)
        self.assertEqual(read(self.p('pics', 'a.gif')), a)
        self.assertEqual(read(self.p('docs', 'b.jpg')), b'not the same')
        self.assertEqual(read(self.p('docs', 'b (restored).jpg')), b)
        self.assertTrue(os.path.exists(self.p('pics', 'a.gif.crpyted')))
        self.assertTrue(os.path.exists(self.p('docs', 'b.jpg.crpyted')))
        self.assertIn('Restore journal:', out)
        self.assertIn('--archive-encrypted', out)
        self.assertNotIn(unmicro.ARCHIVE_PROMPT, out)       # -y never answers this one
        self.assertEqual(sorted(e['status'] for e in self.journal().entries), ['renamed', 'restored'])
        self.assertFalse([f for f in os.listdir(self.out) if not f.startswith(unmicro.RESTORE_JOURNAL_PREFIX)])

    def test_prompt_yes_archives(self):
        pt = gif(4001)
        make_fldata(self.p('x', 'a.gif.crpyted'), KEY, pt)
        code, out = self.run_main('--in', self.dir, '--key', KEY, '--in-place', stdin_tty=True, answer='y')
        self.assertEqual(code, 0, out)
        self.assertIn(unmicro.ARCHIVE_PROMPT, out)
        self.assertFalse(os.path.exists(self.p('x', 'a.gif.crpyted')))
        self.assertEqual(read(self.p('x', 'a.gif')), pt)
        self.assertTrue(any(f.startswith(unmicro.ARCHIVE_PREFIX) for f in os.listdir(self.out)))

    def test_prompt_no_keeps_everything(self):
        make_fldata(self.p('x', 'a.gif.crpyted'), KEY, gif(4001))
        code, out = self.run_main('--in', self.dir, '--key', KEY, '--in-place', stdin_tty=True, answer='')
        self.assertEqual(code, 0, out)
        self.assertTrue(os.path.exists(self.p('x', 'a.gif.crpyted')))
        self.assertFalse(any(f.endswith('.zip') for f in os.listdir(self.out)))

    def test_ecb_in_place(self):
        pt = jpeg(5000)
        make_ecb(self.p('old', 'p.jpg.cryptedmicro'), KEY, pt)
        code, out = self.run_main('--in', self.dir, '--key', KEY, '--in-place', '-y')
        self.assertEqual(code, 0, out)
        self.assertEqual(read(self.p('old', 'p.jpg')), pt)

    def test_low_space_falls_back_to_out(self):
        pt = gif(4001)
        make_fldata(self.p('x', 'a.gif.crpyted'), KEY, pt)
        with mock.patch.object(unmicro, 'in_place_space_problems', return_value=[(self.p('x'), 10, 1)]):
            code, out = self.run_main('--in', self.dir, '--key', KEY, '--in-place', '-y')
        self.assertEqual(code, 0, out)
        self.assertIn('Not enough free space', out)
        self.assertFalse(os.path.exists(self.p('x', 'a.gif')))
        got = [os.path.join(r, f) for r, _, fs in os.walk(self.out) for f in fs if f == 'a.gif']
        self.assertEqual([read(g) for g in got], [pt])

    def test_conflicting_flags(self):
        for extra in (['--identify'], ['--overwrite']):
            with self.assertRaises(SystemExit):
                with contextlib.redirect_stderr(io.StringIO()):
                    unmicro.main(['--license', LICENSE, '--in', self.dir, '--in-place'] + extra)


class GuiPlumbing(unittest.TestCase):
    def test_prompt_and_journal_lines(self):
        from unmicro_app import core
        self.assertEqual(core.PROMPT_ARCHIVE, unmicro.ARCHIVE_PROMPT)
        self.assertEqual(core.classify_prompt('blah\n' + unmicro.ARCHIVE_PROMPT), ('archive', None))
        self.assertEqual(core.parse_line('Restore journal: /x/y.json'), ('journal', {'path': '/x/y.json'}))

    def test_text_menu_args(self):
        st = unmicro.ui_new_state()
        st['in_place'] = True
        self.assertIn('--in-place', unmicro.ui_build_argv(st))
        st['identify'] = True
        self.assertNotIn('--in-place', unmicro.ui_build_argv(st))


if __name__ == '__main__':
    unittest.main()
