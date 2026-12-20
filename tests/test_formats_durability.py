"""Durability tests for 5.3: formats as data, learned extensions, inferred
tags and layouts, and the fast tier for plain-digest formats.

Run from the repository root:

    python -m unittest discover -s tests -v

The point of these tests is that a new Dev7 build, or a spinoff bot such as
LarpStealer, keeps working without a code change: a new extension is learned
from the files, a new header tag and its layout are read from the files, and
key settings come from a formats file. Every fixture here uses made-up tags,
extensions and throwaway keys, so none of them can be in any list in the code.

None of these need a license, except the end-to-end class at the bottom,
which drives main() and is skipped without UNMICRO_LICENSE.

Each test is written against behaviour, not internals, so that it fails on
5.2.1 for the right reason: where 5.2.1 has no such function at all the
test fails with a message saying so, rather than an import error.
"""
import contextlib
import gzip
import hashlib
import io
import json
import lzma
import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import unmicro  # noqa: E402
from test_edge_cases import LICENSE, Base, KEY, _gcm_seal, jpeg, make_ecb  # noqa: E402

FAST = 2000
PEPPER = '8f3ad2715be4960caa7f1863d92eb5416c90f724e85d1b833ca6770fde5992b0'


def need(name):
    """The new function, or a test failure that says this build lacks it."""
    fn = getattr(unmicro, name, None)
    if fn is None:
        raise AssertionError('this build has no %s(): the feature under test is missing' % name)
    return fn


def derive(kdf, key, stored):
    """The encrypt side's key derivation, written here from the format
    description, independently of unmicro."""
    pw = key.encode('utf-8')
    if kdf['type'] == 'digest':
        return hashlib.new(kdf['hash'], pw).digest()[:32]
    rule = kdf.get('salt', 'stored')
    if rule == 'stored':
        salt = stored
    elif rule.startswith('xor:'):
        m = bytes.fromhex(rule[4:])
        salt = bytes(b ^ m[i % len(m)] for i, b in enumerate(stored))
    elif rule.startswith('fixed:'):
        salt = bytes.fromhex(rule[6:])
    elif rule.startswith('append:'):
        salt = stored + bytes.fromhex(rule[7:])
    elif rule.startswith('prepend:'):
        salt = bytes.fromhex(rule[8:]) + stored
    else:
        raise ValueError(rule)
    return hashlib.pbkdf2_hmac(kdf['hash'], pw, salt, kdf['rounds'], 32)


def seal(path, tag, salt_len, kdf, key, pt):
    stored, iv = os.urandom(salt_len), os.urandom(12)
    with open(path, 'wb') as fh:
        fh.write(tag + stored + iv + _gcm_seal(derive(kdf, key, stored), iv, pt))
    return path


def entry(tag, salt_len, kdf, exts=(), **extra):
    e = {'name': tag, 'tag': tag, 'salt_len': salt_len, 'kdf': kdf, 'extensions': list(exts)}
    e.update(extra)
    return e


KDF_QQ = {'type': 'pbkdf2', 'hash': 'sha256', 'rounds': FAST, 'salt': 'stored'}
KDF_DIGEST = {'type': 'digest', 'hash': 'sha256'}
KDF_SHA1 = {'type': 'pbkdf2', 'hash': 'sha1', 'rounds': 777, 'salt': 'stored'}
INNERS = ('txt', 'jpg', 'docx', 'png', 'pdf', 'xlsx')


def text(n):
    words = b'the quick brown fox jumps over the lazy dog and keeps on running '
    return (words * (n // len(words) + 1))[:n]


class FmtBase(Base):
    def setUp(self):
        Base.setUp(self)
        unmicro._V2_HEAD_CACHE.clear()
        reset = getattr(unmicro, 'reset_formats', None)
        if reset is not None:
            reset()
            self.addCleanup(reset)

    def formats_file(self, *entries, name='formats.json'):
        path = self.p('cfg', name)
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump({'schema': 1, 'formats': list(entries)}, fh, indent=2)
        return path

    def load(self, *paths):
        need('load_formats')(list(paths))
        unmicro._V2_HEAD_CACHE.clear()

    def attack_tree(self, ext, tag, salt_len, kdf, key=KEY, inners=INNERS, sub='victim', empty=False):
        out = []
        for i, inner in enumerate(inners):
            pt = jpeg(3000 + 257 * i) if inner == 'jpg' else text(2000 + 311 * i)
            out.append(seal(self.p(sub, 'folder%d' % (i % 2), 'file%d.%s%s' % (i, inner, ext)), tag, salt_len, kdf, key, pt))
        if empty:
            out.append(seal(self.p(sub, 'empty.%s%s' % ('cfg', ext)), tag, salt_len, kdf, key, b''))
        return sorted(out)


class Vectors(FmtBase):
    """The four test vectors from the lab captures, through the shipped data."""

    def check(self, hex_bytes, want, layout):
        path = self.p('v.bin')
        with open(path, 'wb') as fh:
            fh.write(bytes.fromhex(hex_bytes))
        unmicro._V2_HEAD_CACHE.clear()
        lay = unmicro.tagged_layout(path)
        self.assertIsNotNone(lay, 'the %s tag is not recognised' % layout)
        self.assertEqual(lay.name, layout)
        pt, ver, err = unmicro.decrypt_file(path, KEY, scheme='auto')
        self.assertIsNone(err)
        self.assertTrue(ver)
        self.assertEqual(pt, want)
        return path

    def test_mcrv3xk9_empty(self):
        self.check('4d43525633584b39000102030405060708090a0b0c0d0e0f6465666768696a6b6c6d6e6f'
                   'db651cbe856a6cc6a8ab18bf5642d97d', b'', 'MCRV3XK9')

    def test_mcrv3xk9_text(self):
        self.check('4d43525633584b3900112233445566778899aabbccddeeff0102030405060708090a0b0c'
                   '247f731277f2260d673e8a5db96da7a6e6bbac090d73d739dc8e6599c05b55da7af47fdf'
                   '51c9c57f7005d323f46da84c409a8a', b'Rho-9 unmicro MCRV3XK9 test vector\n', 'MCRV3XK9')

    def test_yuli_empty(self):
        path = self.check('59554c49000102030405060708090a0b91c9d47cd26062479e164dc466179414', b'', 'YULI')
        self.assertEqual(os.path.getsize(path), 32)

    def test_yuli_text(self):
        self.check('59554c49a1a2a3a4a5a6a7a8a9aaabac35c255bf40a8e22687c876d595ffd7872796bfb1'
                   '290f1ecca1e9b40514d13791c5990a22fa6af4b92e3992d5c72444', b'Rho-9 unmicro YULI test vector\n', 'YULI')


class ShippedData(FmtBase):

    def test_repo_formats_json_is_the_built_in_data(self):
        with open(os.path.join(os.path.dirname(HERE), 'formats.json'), encoding='utf-8') as fh:
            shipped = json.load(fh)
        self.assertEqual(shipped, json.loads(need('builtin_formats_json')()))

    def test_every_built_in_format_comes_from_the_data(self):
        names = [f.name for f in need('active_formats')()]
        for want in ('untagged', 'MICRO_V2', 'FLDATAV1', 'MCRV3XK9', 'YULI'):
            self.assertIn(want, names)
        exts = need('known_extensions')()
        for want in ('.cryptedmicro', '.crpyted', '.dev7gang', '.yuli'):
            self.assertIn(want, exts)

    def test_bad_formats_file_gives_a_plain_error(self):
        bad = self.formats_file(entry('BADROUND', 16, {'type': 'pbkdf2', 'hash': 'sha256', 'rounds': 'lots', 'salt': 'stored'}))
        with self.assertRaises(need('FormatError')) as cm:
            self.load(bad)
        self.assertIn('rounds', str(cm.exception))
        self.assertIn('BADROUND', str(cm.exception))


class NewExtensionAndTag(FmtBase):
    """A made-up extension and tag with known settings: found, grouped and
    decrypted with no code change."""

    def test_zzgang_qqrv9ab1(self):
        files = self.attack_tree('.zzgang', b'QQRV9AB1', 16, KDF_QQ)
        found = unmicro.collect(self.p('victim'), True)
        self.assertEqual(found, files, '.zzgang files were not found')
        self.load(self.formats_file(entry('QQRV9AB1', 16, KDF_QQ)))
        for f in files:
            lay = unmicro.tagged_layout(f)
            self.assertIsNotNone(lay, 'QQRV9AB1 files were not grouped under their tag')
            self.assertEqual(lay.name, 'QQRV9AB1')
            pt, ver, err = unmicro.decrypt_file(f, KEY, scheme='auto')
            self.assertTrue(ver, err)

    def test_four_byte_tag_zqli(self):
        files = self.attack_tree('.zqgang', b'ZQLI', 0, KDF_DIGEST)
        self.assertEqual(unmicro.collect(self.p('victim'), True), files, '.zqgang files were not found')
        self.load(self.formats_file(entry('ZQLI', 0, KDF_DIGEST)))
        for f in files:
            self.assertEqual(unmicro.tagged_layout(f).name, 'ZQLI')
            self.assertTrue(unmicro.decrypt_file(f, KEY, scheme='auto')[1])

    def test_learned_extension_is_reported(self):
        self.attack_tree('.zzgang', b'QQRV9AB1', 16, KDF_QQ)
        learned = need('learn_extensions')(self.p('victim'))
        self.assertEqual([l.suffix for l in learned], ['.zzgang'])
        self.assertGreaterEqual(len(learned[0].inner), 5)

    def test_tag_length_comes_from_the_data(self):
        g8 = self.attack_tree('.zzgang', b'QQRV9AB1', 16, KDF_QQ, sub='a', empty=True)
        g4 = self.attack_tree('.zqgang', b'ZQLI', 0, KDF_DIGEST, sub='b', empty=True)
        infer = need('infer_layout')
        self.assertEqual(infer(g8).tag, b'QQRV9AB1')
        self.assertEqual(infer(g4).tag, b'ZQLI')

    def test_new_tag_with_an_existing_entrys_settings_is_learned(self):
        # No entry for QXLI, but its settings are YULI's: the GCM tag on the
        # smallest file proves which entry fits.
        files = self.attack_tree('.qxgang', b'QXLI', 0, KDF_DIGEST, empty=True)
        res = need('resolve_formats')(files, keys=['wrong', KEY], quiet=True)
        self.assertEqual(sorted(res.usable), files)
        self.assertEqual([f.name for f in res.learned], ['QXLI'])
        self.assertEqual(res.learned[0].matched_from, 'YULI')
        self.assertIn(KEY, res.found_keys)
        self.assertTrue(unmicro.decrypt_file(files[0], KEY, scheme='auto')[1])
        saved = self.p('saved.json')
        need('save_formats')(saved, res.learned)
        with open(saved, encoding='utf-8') as fh:
            data = json.load(fh)
        self.assertEqual([e['tag'] for e in data['formats']], ['QXLI'])
        unmicro.reset_formats()
        self.load(saved)
        unmicro._V2_HEAD_CACHE.clear()
        self.assertEqual(unmicro.tagged_layout(files[0]).name, 'QXLI')


class ChangedSettings(FmtBase):

    def test_same_tag_changed_rounds_opens_via_formats_file(self):
        kdf = {'type': 'pbkdf2', 'hash': 'sha512', 'rounds': FAST, 'salt': 'append:' + PEPPER}
        files = self.attack_tree('.dev7gang', b'MCRV3XK9', 16, kdf, inners=('txt', 'jpg', 'pdf'))
        pt, ver, err = unmicro.decrypt_file(files[0], KEY, scheme='auto')
        self.assertFalse(ver, 'the built-in 1,000,000 rounds should not open a %d-round file' % FAST)
        self.load(self.formats_file(entry('MCRV3XK9', 16, kdf, exts=['.dev7gang'])))
        for f in files:
            pt, ver, err = unmicro.decrypt_file(f, KEY, scheme='auto')
            self.assertTrue(ver, err)


class LayoutInference(FmtBase):
    """The YULI shape (4-byte tag, no stored salt, 32 bytes of overhead) read
    from the files alone, with no formats entry for the tag."""

    def test_salt_less_layout_from_an_empty_file(self):
        files = self.attack_tree('.wxgang', b'WXYZ', 0, KDF_DIGEST, empty=True)
        got = need('infer_layout')(files)
        self.assertEqual(got.tag, b'WXYZ')
        self.assertTrue(got.exact)
        self.assertEqual(got.overhead, 32)
        self.assertEqual(got.salt_lens, (0,))

    def test_salt_less_layout_from_an_original_left_behind(self):
        files = self.attack_tree('.wxgang', b'WXYZ', 0, KDF_DIGEST)
        one = files[0]
        with open(one[:-len('.wxgang')], 'wb') as fh:
            fh.write(b'x' * (os.path.getsize(one) - 32))
        got = need('infer_layout')(files)
        self.assertTrue(got.exact)
        self.assertEqual((got.tag, got.overhead, got.salt_lens), (b'WXYZ', 32, (0,)))

    def test_without_an_exact_overhead_the_candidates_include_no_salt(self):
        files = self.attack_tree('.wxgang', b'WXYZ', 0, KDF_DIGEST)
        got = need('infer_layout')(files)
        self.assertFalse(got.exact)
        self.assertEqual(got.tag, b'WXYZ')
        self.assertEqual(got.salt_lens[0], 0)

    def test_stored_salt_layout(self):
        files = self.attack_tree('.zzgang', b'QQRV9AB1', 16, KDF_QQ, empty=True)
        got = need('infer_layout')(files)
        self.assertEqual((got.tag, got.overhead, got.salt_lens), (b'QQRV9AB1', 52, (16,)))

    def test_impossible_layout_is_a_clear_error(self):
        paths = []
        for i in range(3):
            path = self.p('tiny', 'f%d.txt.wxgang' % i)
            with open(path, 'wb') as fh:
                fh.write(b'WXYZ' + os.urandom(10 + i))
            paths.append(path)
        with self.assertRaises(need('LayoutError')) as cm:
            unmicro.infer_layout(paths)
        self.assertIn('smallest', str(cm.exception))


class FastDigestTier(FmtBase):

    def test_short_key_found_by_the_fast_tier(self):
        files = self.attack_tree('.yuli', b'YULI', 0, KDF_DIGEST, key='k7')
        alpha = list('abcdefghijklmnopqrstuvwxyz0123456789')
        self.assertTrue(need('is_fast_format')(unmicro.tagged_layout(files[0])))
        t0 = time.time()
        got = need('fast_digest_search')(files, alpha, 1, 3, workers=2, quiet=True)
        self.assertEqual(got, 'k7')
        self.assertLess(time.time() - t0, 60)

    def test_pbkdf2_format_is_not_fast(self):
        files = self.attack_tree('.zzgang', b'QQRV9AB1', 16, KDF_QQ, inners=('txt', 'jpg', 'pdf'))
        self.load(self.formats_file(entry('QQRV9AB1', 16, KDF_QQ)))
        self.assertFalse(need('is_fast_format')(unmicro.tagged_layout(files[0])))

    @unittest.skipUnless(os.environ.get('UNMICRO_OPENCL_DEVICE'), 'set UNMICRO_OPENCL_DEVICE to run the OpenCL fast tier ("portable" picks the pocl CPU runtime)')
    def test_short_key_found_on_opencl(self):
        gpu = need('init_gpu_digest')(quiet=True)
        if gpu is None:
            self.skipTest('no OpenCL device passed the digest self-test')
        files = self.attack_tree('.yuli', b'YULI', 0, KDF_DIGEST, key='q9z')
        alpha = list('abcdefghijklmnopqrstuvwxyz0123456789')
        self.assertEqual(unmicro.fast_digest_search(files, alpha, 1, 3, workers=1, gpu=gpu, quiet=True), 'q9z')


class UnknownTagSetAside(FmtBase):

    def test_unknown_tag_no_settings_is_set_aside(self):
        files = self.attack_tree('.nopegang', b'NOPE1234', 16, KDF_SHA1, inners=('txt', 'jpg', 'pdf'), empty=True)
        res = need('resolve_formats')(files, keys=[KEY], quiet=True)
        self.assertEqual(res.usable, [])
        self.assertEqual(sorted(p for p in res.set_aside_files()), files)
        msg = res.set_aside[0].message
        self.assertIn('NOPE1234', msg)
        self.assertIn('one', msg.lower())
        self.assertIn(unmicro.LICENSE_CONTACT, msg)
        self.assertEqual(res.learned, [])

    def test_set_aside_files_never_reach_ecb(self):
        files = self.attack_tree('.nopegang', b'NOPE1234', 16, KDF_SHA1, inners=('txt', 'jpg', 'pdf'), empty=True)
        res = unmicro.resolve_formats(files, keys=[KEY], quiet=True)
        for f in res.set_aside_files():
            self.assertIsNone(unmicro.decrypt_file(f, KEY, scheme='auto')[0])


class EcbIsNotATag(FmtBase):
    """ECB files of one type under one key share their first block. That
    must not be read as a header tag and set aside."""

    def test_png_ecb_files_stay_usable(self):
        files = []
        for i in range(5):
            png = b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR' + os.urandom(500 + 37 * i)
            path = self.p('ecb', 'img%d.png.cryptedmicro' % i)
            make_ecb(path, KEY, png)
            files.append(path)
        files.sort()
        res = need('resolve_formats')(files, keys=[KEY], quiet=True)
        self.assertEqual(sorted(res.usable), files)
        self.assertEqual(res.set_aside, [])
        self.assertEqual(res.learned, [])


class NoFalsePositives(FmtBase):
    """Ordinary files are never taken for an attack."""

    def benign_tree(self):
        root = self.p('benign')
        def w(rel, data):
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'wb') as fh:
                fh.write(data)
        buf = io.BytesIO()
        import tarfile
        with tarfile.open(fileobj=buf, mode='w') as tf:
            info = tarfile.TarInfo('x.txt')
            info.size = 3
            tf.addfile(info, io.BytesIO(b'abc'))
        for name, raw in (('logs.tar', buf.getvalue()), ('data.json', text(900)), ('notes.txt', text(800)), ('table.csv', text(700))):
            w('archives/%s.gz' % name, gzip.compress(raw))
            w('archives/%s.xz' % name, lzma.compress(raw))
            w('archives/%s.zst' % name, b'\x28\xb5\x2f\xfd' + os.urandom(600))
            w('archives/%s.bz2' % name, b'BZh91AY&SY' + os.urandom(600))
        for name in ('app', 'vendor', 'polyfill', 'main'):
            w('web/%s.min.js' % name, text(3000))
            w('web/%s.d.ts' % name, text(500))
        for name in ('index.html', 'app.js', 'site.css', 'logo.svg', 'data.json'):
            w('web/%s' % name, text(1500))
            w('web/%s.br' % name, os.urandom(900))
        w('backup/report.txt.bak', text(1200))
        w('backup/photo.jpg.bak', jpeg(4000))
        w('backup/sheet.pdf.bak', b'%PDF-1.7\n' + text(900))
        w('backup/old.png.bak', b'\x89PNG\r\n\x1a\n' + os.urandom(900))
        for name in ('java.base', 'jdk.attach', 'jdk.charsets', 'jdk.net'):
            # Dotted module names put a word where an inner extension would be.
            w('jdk/jmods/%s.jmod' % name, b'JM\x01\x00PK\x03\x04' + os.urandom(900))
        for name in ('syslog', 'auth.log', 'kern.log', 'dpkg.log'):
            w('var/log/%s.1' % name, text(1000))
        return root

    def test_benign_tree_learns_nothing(self):
        root = self.benign_tree()
        self.assertEqual(need('learn_extensions')(root), [])
        self.assertEqual(unmicro.collect(root, True), [])

    def test_python_install_learns_nothing(self):
        stdlib = os.path.dirname(os.__file__)
        self.assertEqual([l.suffix for l in need('learn_extensions')(stdlib)], [])

    def test_system_files_learn_nothing(self):
        for root in ('/etc', '/usr/share/doc', '/usr/lib/x86_64-linux-gnu'):
            if os.path.isdir(root):
                self.assertEqual([l.suffix for l in need('learn_extensions')(root)], [], root)

    def test_attack_inside_ordinary_files_is_still_found(self):
        benign = self.benign_tree()
        files = self.attack_tree('.zzgang', b'QQRV9AB1', 16, KDF_QQ, sub=os.path.join('benign', 'home'))
        self.assertEqual([l.suffix for l in need('learn_extensions')(benign)], ['.zzgang'])
        self.assertEqual(unmicro.collect(benign, True), files)


class GuiScan(FmtBase):
    """The window's own scan finds learned extensions and names formats
    from the same data."""

    def test_find_encrypted_learns_and_guess_format_names_the_tag(self):
        from unmicro_app import core
        files = self.attack_tree('.zzgang', b'QQRV9AB1', 16, KDF_QQ)
        got = sorted(p for p, _ in core.find_encrypted([self.p('victim')]))
        self.assertEqual(got, files)
        self.load(self.formats_file(entry('QQRV9AB1', 16, KDF_QQ)))
        self.assertEqual(core.guess_format(os.path.getsize(files[0]), files[0]), 'QQRV9AB1 (AES-GCM)')
        self.assertEqual(core.parse_line('  Format not known yet ....        4'), ('count', {'what': 'Format not known yet', 'n': 4}))


@unittest.skipUnless(LICENSE, 'set %s to run the end-to-end tests' % unmicro.LICENSE_ENV)
class EndToEnd(FmtBase):

    def setUp(self):
        FmtBase.setUp(self)
        unmicro._unlock(LICENSE)
        self.out = self.p('out')

    def run_main(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = unmicro.main(['--license', LICENSE, '--workers', '2', '--out', self.out, '-y'] + list(argv))
        return code, buf.getvalue()

    def recovered(self):
        out = []
        for root, _dirs, names in os.walk(self.out):
            out.extend(n for n in names if not n.endswith('.txt') or not n.startswith('corrupted'))
        return out

    def test_new_extension_and_tag_via_formats_file(self):
        files = self.attack_tree('.zzgang', b'QQRV9AB1', 16, KDF_QQ)
        cfg = self.formats_file(entry('QQRV9AB1', 16, KDF_QQ))
        code, out = self.run_main('--in', self.p('victim'), '--formats', cfg, '--key', KEY)
        self.assertEqual(code, 0, out)
        self.assertIn('.zzgang', out)
        self.assertEqual(len(self.recovered()), len(files))

    def test_unknown_tag_learned_and_saved(self):
        self.attack_tree('.qxgang', b'QXLI', 0, KDF_DIGEST, empty=True)
        saved = self.p('learned.json')
        code, out = self.run_main('--in', self.p('victim'), '--key', KEY, '--save-formats', saved)
        self.assertEqual(code, 0, out)
        with open(saved, encoding='utf-8') as fh:
            self.assertEqual([e['tag'] for e in json.load(fh)['formats']], ['QXLI'])

    def test_unknown_tag_set_aside_without_crashing(self):
        self.attack_tree('.nopegang', b'NOPE1234', 16, KDF_SHA1, inners=('txt', 'jpg', 'pdf'), empty=True)
        code, out = self.run_main('--in', self.p('victim'), '--key', KEY)
        self.assertIn('NOPE1234', out)
        self.assertNotIn('Traceback', out)


if __name__ == '__main__':
    unittest.main()
