"""Staged key confirmation: first-block signature, then a 1% sample, then the
whole file.

The old gzip check looked only at the three header bytes, so a wrong key
that happened to turn the first block into 1f 8b 08 (and the last block into
valid padding) was reported as a working key. These tests build that forgery
directly and check it is now turned down, and that real files of every
format the scans know still pass, whole and cut short.

Run from the repository root:

    python -m unittest discover -s tests -v

The fixtures are encrypted here with throwaway keys. The encrypt side lives
only in the test files, never in unmicro.py.
"""
import gzip
import io
import os
import random
import sqlite3
import struct
import sys
import tempfile
import unittest
import wave
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import unmicro  # noqa: E402

try:
    from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher, algorithms as _alg, modes as _modes

    def _ecb_seal(kb, pt):
        enc = _Cipher(_alg.AES(kb), _modes.ECB()).encryptor()
        return enc.update(pt) + enc.finalize()
except ImportError:
    try:
        from Crypto.Cipher import AES as _AES

        def _ecb_seal(kb, pt):
            return _AES.new(kb, _AES.MODE_ECB).encrypt(pt)
    except ImportError:
        _ecb_seal = None

KEY = 'fixture-key-77'
RNG = random.Random(20261212)


def noise(n):
    return RNG.randbytes(n)


def pkcs5(pt):
    n = 16 - len(pt) % 16
    return pt + bytes([n]) * n


def text_bytes(n):
    words = b'the quick brown fox jumps over a lazy dog while seven wizards box '
    return (words * (n // len(words) + 1))[:n]


def crc(b):
    return zlib.crc32(b) & 0xFFFFFFFF


def png_file():
    w, h = 64, 64
    raw = b''.join(b'\x00' + noise(w * 3) for _ in range(h))

    def chunk(kind, body):
        return struct.pack('>I', len(body)) + kind + body + struct.pack('>I', crc(kind + body))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b''))


def jpeg_file():
    app0 = b'\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00'
    dqt = b'\xff\xdb\x00\x43\x00' + bytes(range(1, 65))
    sos = b'\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00'
    scan = noise(20000).replace(b'\xff', b'\xff\x00')
    return b'\xff\xd8' + app0 + dqt + sos + scan + b'\xff\xd9'


def gif_file():
    out = b'GIF89a' + struct.pack('<HH', 32, 32) + b'\xf7\x00\x00' + noise(3 * 256)
    out += b'\x21\xf9\x04\x00\x00\x00\x00\x00'
    out += b'\x2c' + struct.pack('<HHHH', 0, 0, 32, 32) + b'\x00' + b'\x08'
    data = noise(900)
    for i in range(0, len(data), 255):
        part = data[i:i + 255]
        out += bytes([len(part)]) + part
    return out + b'\x00\x3b'


def bmp_file():
    w, h = 40, 40
    pixels = noise(w * h * 3)
    head = struct.pack('<IiiHHIIiiII', 40, w, h, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
    return b'BM' + struct.pack('<IHHI', 14 + len(head) + len(pixels), 0, 0, 54) + head + pixels


def pdf_file():
    stream = zlib.compress(text_bytes(20000))
    return (b'%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Length '
            + str(len(stream)).encode() + b' /Filter /FlateDecode >>\nstream\n' + stream + b'\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n')


def zip_file():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('docs/readme.txt', text_bytes(30000))
        z.writestr('img.bin', noise(8000))
    return buf.getvalue()


def gzip_file():
    return gzip.compress(text_bytes(50000) + noise(20000))


def sevenz_file():
    tail = noise(4000)
    hdr_tail = struct.pack('<QQI', len(tail) - 100, 100, crc(tail[-100:]))
    return b"7z\xbc\xaf'\x1c\x00\x04" + struct.pack('<I', crc(hdr_tail)) + hdr_tail + tail


def rar5_file():
    body = b'\x01\x00'  # header type 1 (main archive), flags 0
    vsize = bytes([len(body)])
    head = vsize + body
    return b'Rar!\x1a\x07\x01\x00' + struct.pack('<I', crc(head)) + head + noise(3000)


def rar4_file():
    rest = b'\x73' + struct.pack('<HH', 0, 13) + b'\x00' * 6
    return b'Rar!\x1a\x07\x00' + struct.pack('<H', crc(rest) & 0xFFFF) + rest + noise(3000)


def flac_file():
    info = struct.pack('>HH', 4096, 4096) + noise(30)
    return b'fLaC' + b'\x80' + (34).to_bytes(3, 'big') + info + b'\xff\xf8' + noise(5000)


def ogg_file():
    out = b''
    for seq in range(6):
        payload = noise(1000)
        segs = [255, 255, 255, 235]
        out += b'OggS\x00' + bytes([2 if seq == 0 else 0]) + struct.pack('<QIII', seq, 1, seq, 0) + bytes([len(segs)]) + bytes(segs) + payload
    return out


def mkv_file():
    return b'\x1aE\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81\x01\x42\x82\x88matroska' + noise(5000)


def mp4_file():
    ftyp = struct.pack('>I', 24) + b'ftypisom' + struct.pack('>I', 512) + b'isomiso2'
    mdat = noise(8000)
    return ftyp + struct.pack('>I', 8 + len(mdat)) + b'mdat' + mdat


def wav_file():
    buf = io.BytesIO()
    with wave.open(buf, 'wb') as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(noise(16000))
    return buf.getvalue()


def elf_file():
    return b'\x7fELF\x02\x01\x01' + b'\x00' * 9 + noise(4000)


def sqlite_file():
    d = tempfile.mkdtemp()
    p = os.path.join(d, 'x.db')
    con = sqlite3.connect(p)
    con.execute('create table t (a text)')
    con.executemany('insert into t values (?)', [(text_bytes(200).decode(),)] * 50)
    con.commit()
    con.close()
    with open(p, 'rb') as fh:
        data = fh.read()
    os.remove(p)
    os.rmdir(d)
    return data


def ole_file():
    head = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + b'\x00' * 16 + b'\x3e\x00\x03\x00\xfe\xff\x09\x00\x06\x00'
    return head + b'\x00' * (512 - len(head)) + noise(4096)


def pe_file():
    return b'MZ' + b'\x00' * 58 + struct.pack('<I', 128) + b'\x00' * 64 + b'PE\x00\x00' + noise(4000)


REAL = {
    'PNG': png_file, 'JPEG': jpeg_file, 'GIF': gif_file, 'BMP': bmp_file, 'PDF': pdf_file,
    'ZIP/OOXML/JAR': zip_file, 'GZIP': gzip_file, '7-Zip': sevenz_file, 'RAR': rar5_file,
    'FLAC': flac_file, 'OGG': ogg_file, 'Matroska/WEBM': mkv_file, 'MP4/MOV': mp4_file,
    'RIFF (WEBP/WAV/AVI)': wav_file, 'ELF executable': elf_file, 'SQLite database': sqlite_file,
    'OLE2 (legacy Office)': ole_file, 'PE executable': pe_file,
    'UTF-8 text with BOM': lambda: b'\xef\xbb\xbf' + 'naïve café '.encode() * 900,
    'UTF-16LE text': lambda: b'\xff\xfe' + ('Merhaba dünya, ' * 600).encode('utf-16-le'),
    'XML': lambda: b'<?xml version="1.0"?>\n<root>' + text_bytes(9000) + b'</root>\n',
    'RTF': lambda: b'{\\rtf1\\ansi ' + text_bytes(9000) + b'}',
}


def forge(real, size=12000):
    """What a wrong key looks like: the right first-block signature, then
    random bytes. The magic is taken from the real file's first 16 bytes
    so the forgery is identified as the same format."""
    label = unmicro.identify_ex(real[:16])[0]
    magic = next(m for off, m, lab, _ in unmicro.SIGNATURES if lab == label and real[off:off + len(m)] == m)
    off = next(off for off, m, lab, _ in unmicro.SIGNATURES if lab == label and real[off:off + len(m)] == m)
    return real[:off] + magic + noise(size - off - len(magic))


class ScanTests(unittest.TestCase):

    def test_real_files_pass_whole_and_cut(self):
        for label, make in REAL.items():
            with self.subTest(label=label):
                data = make()
                self.assertEqual(unmicro.identify_ex(data[:16])[0], label)
                self.assertTrue(unmicro.validate_plaintext(data)[0], 'whole %s did not validate' % label)
                for cut in (16, 100, 777, 4096, unmicro.VERIFY_SAMPLE_MIN, len(data) // 100, len(data) // 2, len(data) - 1):
                    if 16 <= cut <= len(data):
                        self.assertTrue(unmicro.structure_ok(label, data[:cut], len(data), False),
                                        '%s cut at %d of %d was turned down' % (label, cut, len(data)))

    def test_rar4_passes(self):
        data = rar4_file()
        self.assertTrue(unmicro.structure_ok('RAR', data, len(data), True))

    def test_gzip_members_and_trailing_zeros(self):
        a, b = gzip.compress(b'first member ' * 500), gzip.compress(b'second ' * 500)
        self.assertTrue(unmicro.validate_plaintext(a + b)[0])
        self.assertTrue(unmicro.validate_plaintext(a + b'\x00' * 512)[0])
        broken = bytearray(a + b)
        broken[len(a) + len(b) - 6] ^= 1  # CRC of the second member
        self.assertFalse(unmicro.validate_plaintext(bytes(broken))[0])

    def test_gzip_members_across_inflate_steps(self):
        # Members bigger than the 1 MiB input step, with the boundary between
        # them in the middle of a step, so the end of the first member has to
        # be found inside a slice and the second picked up from there.
        step = unmicro._INFLATE_STEP
        rnd = random.Random(7)
        a = gzip.compress(bytes(rnd.getrandbits(8) for _ in range(step + 12345)), 1)
        b = gzip.compress(bytes(rnd.getrandbits(8) for _ in range(2 * step + 777)), 1)
        self.assertNotEqual(len(a) % step, 0)
        self.assertTrue(unmicro.validate_plaintext(a + b)[0])
        self.assertTrue(unmicro.validate_plaintext(a + b + b'\x00' * 100)[0])
        broken = bytearray(a + b)
        broken[len(a) + len(b) - 6] ^= 1  # CRC of the second member
        self.assertFalse(unmicro.validate_plaintext(bytes(broken))[0])
        self.assertFalse(unmicro.validate_plaintext(a + b[:len(b) // 2])[0])

    def test_inflate_all_reports_stream_end(self):
        a = gzip.compress(b'x' * 5000)
        tail = b'trailing bytes'
        d = zlib.decompressobj(31)
        self.assertEqual(unmicro._inflate_all(d, a + tail), len(a))
        self.assertTrue(d.eof)
        d = zlib.decompressobj(31)
        self.assertEqual(unmicro._inflate_all(d, a[:len(a) // 2]), len(a) // 2)
        self.assertFalse(d.eof)

    def test_gzip_crc_and_length_checked(self):
        data = bytearray(gzip_file())
        data[-6] ^= 0x40
        self.assertFalse(unmicro.validate_plaintext(bytes(data))[0])
        data = bytearray(gzip_file())
        data[-2] ^= 0x01
        self.assertFalse(unmicro.validate_plaintext(bytes(data))[0])

    def test_gzip_cut_short_fails_whole_check(self):
        data = gzip_file()
        self.assertFalse(unmicro.validate_plaintext(data[:len(data) // 2])[0])

    def test_forgeries_rejected(self):
        sample = unmicro.VERIFY_SAMPLE_MIN
        # Every scan is meant to turn down random bytes behind a correct
        # signature, in the sample (1% of a big file) as well as whole.
        # MKV is the weakest: it looks for its DocType in the first 64 bytes.
        trials = 200
        for label, make in REAL.items():
            real = make()
            with self.subTest(label=label):
                passed_sample = passed_whole = 0
                for _ in range(trials):
                    fake = forge(real, sample + 4096)
                    passed_sample += unmicro.structure_ok(label, fake[:sample], 400000, False)
                    passed_whole += unmicro.validate_plaintext(fake)[0]
                self.assertEqual(passed_whole, 0, '%s: %d/%d forgeries validated whole' % (label, passed_whole, trials))
                self.assertEqual(passed_sample, 0, '%s: %d/%d forgeries passed the sample' % (label, passed_sample, trials))


@unittest.skipIf(_ecb_seal is None, 'no AES library to build fixtures')
class StagedConfirmTests(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.kb = unmicro.key_bytes(KEY)

    def tearDown(self):
        for n in os.listdir(self.dir):
            os.remove(os.path.join(self.dir, n))
        os.rmdir(self.dir)

    def write(self, name, pt):
        p = os.path.join(self.dir, name + '.cryptedmicro')
        with open(p, 'wb') as fh:
            fh.write(_ecb_seal(self.kb, pkcs5(pt)))
        return p

    def test_forged_gzip_header_is_not_a_key(self):
        # The case from the report: the key turns the first block into a
        # gzip header and the padding happens to be valid, everything else
        # is noise. Before the fix decrypt_file called this verified.
        for size in (300, 3000, 300000):
            pt = b'\x1f\x8b\x08\x00' + noise(size)
            p = self.write('forged%d.tar.gz' % size, pt)
            got, verified, err = unmicro.decrypt_file(p, KEY, verify=True)
            self.assertIsNotNone(got)
            self.assertFalse(verified, 'forged gzip of %d bytes verified' % size)
            self.assertFalse(unmicro.confirm_key(KEY, p))

    def test_real_files_confirm(self):
        for label, make in REAL.items():
            with self.subTest(label=label):
                p = self.write('real-%d' % len(label), make())
                self.assertTrue(unmicro.confirm_key(KEY, p), '%s did not confirm' % label)

    def test_big_real_gzip_confirms(self):
        pt = gzip.compress(noise(600000) + text_bytes(600000))
        p = self.write('big.gz', pt)
        self.assertTrue(unmicro.sample_check(KEY, p))
        self.assertTrue(unmicro.confirm_key(KEY, p))

    def test_sample_stops_a_wrong_key_before_the_whole_file(self):
        p = self.write('big-forged.gz', b'\x1f\x8b\x08\x00' + noise(2000000))
        calls = []
        real = unmicro.decrypt_file
        unmicro.decrypt_file = lambda *a, **k: calls.append(a) or real(*a, **k)
        try:
            self.assertFalse(unmicro.confirm_key(KEY, p))
        finally:
            unmicro.decrypt_file = real
        self.assertEqual(calls, [], 'the whole file was decrypted for a key the sample already ruled out')

    def test_sample_is_one_percent(self):
        size = 100000000
        n = max(unmicro.VERIFY_SAMPLE_MIN, int(size * unmicro.VERIFY_SAMPLE_FRACTION))
        self.assertEqual(n, 1000000)

    def test_sample_checks_padding(self):
        # (Large enough that stage 2 runs at all.)
        # Good start, bad last block: ruled out at stage 2.
        pt = gzip_file() * 8
        ct = bytearray(_ecb_seal(self.kb, pkcs5(pt)))
        ct[-16:] = os.urandom(16)
        p = os.path.join(self.dir, 'badpad.cryptedmicro')
        with open(p, 'wb') as fh:
            fh.write(bytes(ct))
        # Random last block: valid padding about 1 time in 256; retry until not.
        while unmicro.strip_pkcs5(unmicro._dec_blocks(self.kb, bytes(ct[-16:]))) is not None:
            ct[-16:] = os.urandom(16)
            with open(p, 'wb') as fh:
                fh.write(bytes(ct))
        self.assertFalse(unmicro.sample_check(KEY, p))

    def test_wrong_key_on_real_file(self):
        p = self.write('real.gz', gzip_file())
        self.assertFalse(unmicro.confirm_key('not-the-key', p))


if __name__ == '__main__':
    unittest.main()
