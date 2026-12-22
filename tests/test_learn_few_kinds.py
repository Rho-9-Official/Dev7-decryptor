"""Learned extensions on folders with few kinds of file, and on names with an
odd or missing inner extension.

Both cases come from lab captures of the newest Dev7 build and LarpStealer:
a victim folder holding only .txt files and one VPN config (two kinds of
inner extension, so 5.3.0 never learned a renamed extension there), and
Windows names such as winrt--{S-1-5-...}-.searchconnector-ms.X, whose inner
extension 5.3.0 did not accept, so the file was left behind even after the
extension was learned. Run from the repository root:

    python -m unittest discover -s tests -v

Every fixture uses made-up tags, extensions and keys; none needs a license.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import unmicro  # noqa: E402
from test_formats_durability import FmtBase, KDF_DIGEST, KDF_QQ, KEY, entry, seal, text  # noqa: E402

TAG = b'QQRV9AB1'
FEW = ('txt', 'txt', 'ovpn', 'txt', 'txt', 'txt')   # the shape of the lab victim: text files and one VPN config


class FewKinds(FmtBase):
    """A known header tag stands in for a variety of inner extensions."""

    def tree(self, inners, ext='.zzgang', tag=TAG, sub='victim'):
        out = []
        for i, inner in enumerate(inners):
            out.append(seal(self.p(sub, 'd%d' % (i % 2), 'file%d.%s%s' % (i, inner, ext)), tag, 16, KDF_QQ, KEY,
                            text(1500 + 97 * i)))
        return sorted(out)

    def known(self):
        self.load(self.formats_file(entry(TAG.decode(), 16, KDF_QQ)))

    def test_text_only_victim_with_a_known_tag_is_found(self):
        self.known()
        files = self.tree(FEW)
        learned = unmicro.learn_extensions(self.p('victim'))
        self.assertEqual([l.suffix for l in learned], ['.zzgang'], 'a renamed extension over .txt/.ovpn was not learned')
        self.assertEqual(getattr(learned[0], 'tag', ''), TAG.decode())
        self.assertEqual(unmicro.collect(self.p('victim'), True), files)
        for f in files:
            self.assertTrue(unmicro.decrypt_file(f, KEY, scheme='auto')[1])

    def test_single_kind_and_empty_files_with_a_known_tag(self):
        self.known()
        files = self.tree(('txt',) * 4)
        # an empty original: tag + salt + IV + GCM tag only, too short to judge by its bytes
        files.append(seal(self.p('victim', 'd0', 'empty.txt.zzgang'), TAG, 16, KDF_QQ, KEY, b''))
        self.assertEqual(unmicro.collect(self.p('victim'), True), sorted(files))

    def test_few_kinds_without_a_known_tag_still_learn_nothing(self):
        # random bytes under a suffix, two kinds of inner extension, no known tag: not enough to call it an attack
        for i, inner in enumerate(FEW):
            path = self.p('victim', 'file%d.%s.zzgang' % (i, inner))
            with open(path, 'wb') as fh:
                fh.write(os.urandom(2000))
        self.assertEqual(unmicro.learn_extensions(self.p('victim')), [])
        self.assertEqual(unmicro.collect(self.p('victim'), True), [])

    def test_new_tag_with_few_kinds_is_learned_and_matched(self):
        # neither the extension nor the tag is known; the key settings are an existing entry's
        self.load(self.formats_file(entry('OTHERTAG', 16, KDF_QQ)))
        files = self.tree(FEW)
        learned = unmicro.learn_extensions(self.p('victim'))
        self.assertEqual([(l.suffix, l.tag) for l in learned], [('.zzgang', '')])
        self.assertIn(TAG.decode(), learned[0].shared)
        self.assertEqual(unmicro.collect(self.p('victim'), True), files)
        res = unmicro.resolve_formats(files, keys=[KEY], quiet=True)
        self.assertEqual([f.magic for f in res.learned], [TAG])
        for f in files:
            self.assertTrue(unmicro.decrypt_file(f, KEY, scheme='auto')[1])

    def test_new_tag_on_fewer_than_three_files_learns_nothing(self):
        self.tree(FEW[:2])
        self.assertEqual(unmicro.learn_extensions(self.p('victim')), [])

    def test_shared_header_of_other_formats_is_not_a_tag(self):
        # user-encrypted files and containers whose files also share their first bytes
        heads = {'openssl': b'Salted__', 'gpg': b'\x85\x01\x0c\x03KEYID123', 'rclone': b'RCLONE\x00\x00',
                 'fields': b'PACK0001\x00\x01\x00\x00', 'short': b'AB1'}
        for name, head in heads.items():
            for i in range(6):
                with open(self.p(name, 'f%d.txt.%s' % (i, name)), 'wb') as fh:
                    fh.write(head + os.urandom(2000 + i))
        for i in range(6):   # printable tag, then a version and a length field that barely change
            with open(self.p('packed', 'f%d.txt.packed' % i), 'wb') as fh:
                fh.write(b'PACK' + bytes([49 + i % 2, 0, 0, i, 0, 0, 0, 8]) + os.urandom(2000 + i))
        for name in list(heads) + ['packed']:
            self.assertEqual(unmicro.learn_extensions(self.p(name)), [], name)

    def test_text_that_starts_with_the_tag_letters_is_not_an_attack(self):
        self.known()
        for i, inner in enumerate(FEW):
            path = self.p('notes', 'n%d.%s.old' % (i, inner))
            with open(path, 'wb') as fh:
                fh.write(TAG + b' ' + text(1500))
        self.assertEqual(unmicro.learn_extensions(self.p('notes')), [])
        self.assertEqual(unmicro.collect(self.p('notes'), True), [])


class ShortFiles(FmtBase):
    """A tiny file under a new tag is judged by its own format's minimum,
    once that is known, not by the untagged format's 44 bytes."""

    def split(self, tag, salt_len, kdf, sizes=(0, 1, 5, 900, 1300), known=None, extra=()):
        if known:
            self.load(self.formats_file(known))
        files = [seal(self.p('v', 'f%d.txt.kral' % n), tag, salt_len, kdf, KEY, text(n)) for n in sizes]
        for name, data in extra:
            with open(self.p('v', name), 'wb') as fh:
                fh.write(data)
            files.append(self.p('v', name))
        sz = dict((f, os.path.getsize(f)) for f in files)
        good, bad = unmicro.split_damaged(files, sz)
        res = unmicro.resolve_formats(good, keys=[KEY], sizes=sz, quiet=True)
        return files, bad, res, unmicro.recheck_short(bad, res)

    def test_one_byte_file_under_a_learned_tag_is_whole(self):
        files, bad, res, (whole, still) = self.split(b'LARP', 0, KDF_DIGEST)
        self.assertEqual([os.path.basename(b[0]) for b in bad], ['f1.txt.kral', 'f5.txt.kral'])   # the case under test
        self.assertEqual((sorted(res.usable + whole), still), (sorted(files), []))
        for f in files:
            self.assertTrue(unmicro.decrypt_file(f, KEY, scheme='auto')[1], f)

    def test_real_stubs_stay_damaged_and_do_not_spoil_the_match(self):
        # cut to 37 bytes in a layout that needs 52: still damaged, and the group is still matched
        cut = ('cut.txt.kral', b'QXR7ZZ42' + os.urandom(29))
        files, bad, res, (whole, still) = self.split(b'QXR7ZZ42', 16, KDF_QQ, sizes=(0, 700, 900, 1300),
                                                     known=entry('OTHERTAG', 16, KDF_QQ), extra=[cut])
        self.assertEqual([f.magic for f in res.learned], [b'QXR7ZZ42'])
        self.assertEqual((whole, [os.path.basename(s[0]) for s in still]), ([], ['cut.txt.kral']))

    def test_short_file_of_a_set_aside_group_is_listed_with_it(self):
        files, bad, res, (whole, still) = self.split(b'NOPE', 0, {'type': 'digest', 'hash': 'sha512'})
        self.assertTrue(bad)
        self.assertEqual((whole, still), ([], []))
        self.assertEqual(sorted(res.set_aside_files()), sorted(files))
        self.assertTrue(res.set_aside[0].message.startswith('%d file(s)' % len(files)), res.set_aside[0].message)


class OddNames(FmtBase):
    """Once an extension is learned, every file under it is collected, whatever
    stands before it."""

    ODD = ('winrt--{S-1-5-21-1-2-3-1000}-.searchconnector-ms', 'project.code-workspace', 'hosts', 'Makefile',
           'backup.2024-01-01', 'data.tar_part')

    def tree(self, sub='victim'):
        files = []
        for i, inner in enumerate(('txt', 'jpg', 'docx', 'png', 'pdf', 'xlsx')):
            files.append(seal(self.p(sub, 'f%d.%s.zzgang' % (i, inner)), TAG, 16, KDF_QQ, KEY, text(1800 + 13 * i)))
        for i, name in enumerate(self.ODD):
            files.append(seal(self.p(sub, 'odd', name + '.zzgang'), TAG, 16, KDF_QQ, KEY, text(900 + 7 * i)))
        return sorted(files)

    def test_odd_and_bare_names_are_collected(self):
        files = self.tree()
        got = unmicro.collect(self.p('victim'), True)
        missing = sorted(os.path.basename(f) for f in set(files) - set(got))
        self.assertEqual(missing, [], 'left behind after the extension was learned')
        self.assertEqual(got, files)

    def test_whole_machine_walk_collects_them_too(self):
        files = self.tree()
        got = unmicro.walk_for_encrypted([self.p('victim')], prune=False, progress=False)
        self.assertEqual(sorted(got), files)

    def test_window_scan_collects_them_too(self):
        from unmicro_app import core
        files = self.tree()
        got = sorted(p for p, _ in core.find_encrypted([self.p('victim')]))
        self.assertEqual(got, files)

    def test_hyphenated_inner_extension_counts_as_a_kind(self):
        # untagged random files over txt, pdf and searchconnector-ms: the hyphenated one is the third kind
        for i, inner in enumerate(('txt', 'pdf', 'searchconnector-ms', 'txt')):
            self._random(self.p('victim', 'g%d.%s.qqx9' % (i, inner)))
        learned = unmicro.learn_extensions(self.p('victim'))
        self.assertEqual([l.suffix for l in learned], ['.qqx9'])
        self.assertIn('searchconnector-ms', learned[0].inner)

    @staticmethod
    def _random(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as fh:
            fh.write(os.urandom(3000))
        return path


class SideFormatsFile(FmtBase):
    """The formats.json shipped next to the program repeats the built-in data
    and changes nothing; an edited one still applies."""

    def side(self, data):
        d = self.p('prog')
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, unmicro.FORMATS_FILE), 'w', encoding='utf-8') as fh:
            fh.write(data)
        from unittest import mock
        p = mock.patch.object(unmicro, 'program_dir', return_value=d)
        p.start()
        self.addCleanup(p.stop)

    def test_shipped_copy_keeps_a_change_made_in_the_run(self):
        self.side(unmicro._BUILTIN_FORMATS_JSON)
        with unmicro.patch_format('MICRO_V2', rounds=2000):
            report = unmicro.load_formats([], next_to_program=True)
            self.assertEqual(report, [])
            self.assertEqual(unmicro.format_by_name('MICRO_V2').rounds, 2000)

    def test_edited_copy_still_applies(self):
        import json
        data = json.loads(unmicro._BUILTIN_FORMATS_JSON)
        for e in data['formats']:
            if e['name'] == 'MICRO_V2':
                e['kdf']['rounds'] = 760000
        self.side(json.dumps(data))
        report = unmicro.load_formats([], next_to_program=True)
        self.assertEqual(unmicro.format_by_name('MICRO_V2').rounds, 760000)
        self.assertTrue(any('MICRO_V2' in r for r in report), report)


if __name__ == '__main__':
    unittest.main()
