# Changelog

All notable changes to unmicro, the Dev7 / Micro (`.cryptedmicro`) decryptor.

## 5.3.0

### Added
- **Formats as data.** Every AES-GCM format is an entry in `formats.json`:
  header tag (or none), stored salt length, and key derivation, either
  PBKDF2 (hash, rounds, salt rule `stored`, `xor:HEX`, `fixed:HEX`,
  `append:HEX` or `prepend:HEX`) or a plain digest of the typed key. The
  shipped file is built in; a `formats.json` next to the program and
  `--formats FILE` add formats or replace one with the same tag, so a new
  build of the bot needs a data update rather than a release. The untagged
  format, MICRO_V2 and FLDATAV1 moved into it, and every format goes through
  one code path. A bad file is refused with the entry and field named.
  `--list-formats` prints what a run would use; `--self-test` checks the
  built-in data.
- **The newest Dev7 build**: `.dev7gang`, tag `MCRV3XK9`, 16-byte stored salt,
  PBKDF2-HMAC-SHA512 over the salt followed by a build constant, 1,000,000
  rounds.
- **LarpStealer** (Dev7 spinoff, `!larp` / `!unlarp`): `.yuli`, tag `YULI`, no
  stored salt, key = SHA-256 of the whole typed key, 32 bytes of overhead.
- **The attack's extension is learned from the files**: a suffix on top of
  many different inner extensions, on files with random-looking bytes, no
  file signature and no original beside them. The formats' extensions are a
  fast path. `--no-learn` turns it off. The window's scan learns the same way.
- **Header tags and layouts are read from the files.** The tag is the longest
  prefix every file in a group shares (its length from the data); what
  follows it comes from the overhead, taken from an original left beside an
  encrypted copy or from the smallest file. Ambiguous or impossible data gives
  a plain error rather than a guess.
- **A tag with no entry** is tried under every entry's key settings with the
  supplied and recovered keys on its smallest file (the GCM tag proves a
  hit). A match is learned for the run; `--save-formats FILE` writes it out.
  A group nothing fits is set aside, listed in `unknown-format-files.txt` and
  counted as "Format not known yet", with a request for one file and the bot.
  It is never sent to the ECB search.
- **Fast tier for plain-digest formats**: every key over `--charset` from
  `--min-len` to `--max-len`, one hash and one tag check per guess on the
  smallest file, across every core, or with `--gpu` in an OpenCL kernel
  (SHA-256, AES-256 and the GCM tag on the device, each hit checked again on
  the CPU). Its self-test checks every candidate digest against hashlib and
  NIST AES-256-GCM cases 13 to 16.
- `formats.json` is published with each release.

### Changed
- Worker processes receive the active formats instead of round-count
  constants. Derived keys for digest formats, and for hashes with no GPU
  kernel, are worked out on the CPU even with `--gpu`.
- The tests that patched round-count constants now patch the format.

### Tested
- New `tests/test_formats_durability.py`, written first and run against
  5.2.1, where all 28 of its tests that run without a license failed: a
  made-up extension and 8- and 4-byte tags with known settings found,
  grouped and decrypted with no code change; the same tag with changed rounds
  opened through a formats file; the YULI shape inferred; a short key found by
  the fast tier (CPU, and OpenCL on pocl); an unknown tag set aside; ordinary
  files (the Python standard library, system folders, `.tar.gz`, `.min.js`,
  backups, compressed and precompressed files) never taken for an attack; the
  four lab-capture test vectors for MCRV3XK9 and YULI.

## 5.2.1

### Changed
- **License key.** 5.2.1 is sealed under a new key; the 5.2.0 key does not
  open it. The key list itself is unchanged (115 recovered keys).
- **Candidate keys are confirmed in three stages.** First block signature,
  then a sample (the last block's padding plus the first 1% of the file, at
  least 64 KiB), then the whole file. A wrong key is almost always turned
  down by the sample, so a multi-gigabyte probe is no longer decrypted end to
  end for each chance hit. The sample check only says no when the bytes are
  certainly not the format; anything cut short or unjudgeable goes on to the
  whole-file check.

### Fixed
- **A wrong key can no longer pass as the right one on a gzip file.** The
  gzip check looked only at the three header bytes, so a key that happened
  to turn the first block into `1f 8b 08` (about 1 in 2^24 tries) and left
  valid padding (1 in 256) was reported as found and "verified" while the
  rest of the file was noise. Over a search of billions of candidates that
  happens. The whole gzip stream is now decompressed and its CRC-32 and
  length checked, member by member. Reported by a user by email. The stream
  is fed to zlib a megabyte at a time, so the check takes time in step with
  the file's size: handing zlib the whole file made it copy the unread rest
  at every step, and a 420 MB gzip took 47 seconds to check (0.1 seconds
  now; a multi-gigabyte backup would have taken hours). The ZIP check's
  first entry uses the same code.
- **Other formats checked past their signature as well.** ZIP (first entry
  inflates, central directory where the end record says), PNG (every chunk
  CRC), JPEG (marker chain), GIF (block chain), BMP, PDF, PE, OLE2, 7-Zip
  and RAR (header CRCs), FLAC, OGG, Matroska, MP4, RIFF, ELF, SQLite and the
  text types (printable). Several of these were accepted on the signature
  alone before.
- **Folders encrypted under more than one key.** A wrong key could claim a
  file by chance (its first block showing a two byte signature such as `BM`
  or `MZ`, about 1 in 13,000 per file), and the file then went to that key
  alone: recovery failed it, or saved noise if the padding also happened to
  be valid, and never tried the right key. Each file now goes to one key,
  the one that verifies it when several claim it, and a file its key does
  not verify is tried with the other keys found before it is given up on.
- **MP3s without an ID3 tag now verify.** The `ff fb` signature was checked
  as if it had to start with `ID3`, so it never passed. MPEG-2 and 2.5 Layer
  III (`ff f3`, `ff e3`, what encoders use at low bitrates) and CRC-protected
  frames were not recognised at all. All are now checked by walking the
  first frames.

## 5.2.0

### Changed
- **One more recovered operator key**, seen with the OctopusWarrior build;
  the sealed list grows from 114 to 115.
- **License key.** 5.1.2 was never published, so this build is sealed under
  the same key as the current public release (5.1.1); the 5.1.2 key does not
  open it.

### Tested
- Against the bot's own `.crpyted` output from a lab run: 14 of 14 files
  open and verify under the operator's key (files of 0 bytes to 3.9 MB, and
  each matches the original's SHA-256 where one was recorded), a wrong key is
  refused, and `--in-place` plus `--archive-encrypted` ran end to end.
- `--self-test` and `--list-keys` under the key; the old key refused; the
  test suite with the key.

### Fixed
- **Worker processes on Windows use the same key stretch as the main
  process.** Windows starts each worker as a new process, so the workers
  used the built-in FLDATAV1 salt even when `--fldata-salt` gave another,
  and a key under that salt could not be found with more than one core.
  The pools now pass the round counts, the MICRO_V2 salt mask and the
  FLDATAV1 salt to every worker.
- Two tests that failed only on Windows: the worker test (same cause) and
  the zip member-name test, which now expects the drive letter Windows adds.

### Added
- **`--scavenge` finds the `!micro` key in a dump of the bot first.** In the
  lab the OctopusWarrior bot's memory still held the Discord message
  (`"content":"!micro <key>"`), the command and the bare key after the files
  were encrypted. The argument of every `!micro` / `!unmicro` found in a dump
  (ASCII, UTF-8, Java's Latin-1 compact strings, UTF-16) is now tried before
  any other scavenged string, whole and as its first word; before, the JSON
  copy came out glued to the next field. Short runs with spaces are tried
  whole (`gizli anahtar`), non-ASCII words (Turkish letters, in UTF-8 or
  UTF-16) are picked up, with filters that keep decoded binary out (about
  20 extra candidates per MB of random data). Dumps are read through a
  memory map, so a pagefile or hibernation file no longer has to fit in RAM.
- **Restore in place (`--in-place`, and a toggle in both windows and the text
  menu).** Verified files go back to their old folder and name next to their
  encrypted copies, through a hidden working file in the same folder and a
  move that never replaces an existing file (same contents: counted as
  restored; different: saved as `name (restored).ext`). Free space is checked
  first, falling back to `--out`. A journal records every file. When the run
  ends the person is asked whether the files work; only on yes are the
  encrypted copies moved into a stored zip with a manifest, which is read back
  and hash-checked member by member before any encrypted copy is deleted (and
  only if unchanged since zipping; split into parts when space is short).
  `--archive-encrypted JOURNAL` (no license needed) and `--archive-to DIR`
  do that step later. `--yes` never answers it.
- **`.crpyted` (FLDATAV1) files open.** The OctopusWarrior builds of the bot
  (late November 2026) write `<name>.crpyted` (sic) as
  `"FLDATAV1" | iv | ciphertext | tag`, key = PBKDF2-HMAC-SHA512 at 150,000
  rounds over a 24-byte salt fixed in the build and not stored in the file
  (format taken from the decompiled bot; the lab's encrypted copies are each
  exactly 36 bytes longer than the original, as the layout says). unmicro
  looks for both extensions, sends these files to the GCM search at any
  length, and stretches each guess once for all of them. `--fldata-salt HEX`
  sets the salt for a build that carries another one. The GPU key stretch,
  `--gcm-brute` and the GUI's file search and format labels cover them too.
- **MICRO_V2 files open.** Builds of the bot from November 2026 write
  `"MICRO_V2" | salt | iv | ciphertext | tag` and derive the key with
  PBKDF2-HMAC-SHA512 at 750,000 rounds over the salt XOR a constant mask
  (format taken from the decompiled bot). Until now unmicro read the salt from
  the first byte of these files, so no key could open them: a victim's two
  GIFs that 5.1.1 left locked open in seconds with a recovered key. The
  tag decides the format, so a MICRO_V2 file goes to the GCM search at any
  length and is never tried as ECB. Both GCM formats can sit in one folder.
- **`--gcm-brute`, with `--min-len` / `--max-len` (default 1 to 7).** The
  incremental brute force over `--charset`, now for the GCM files too, after
  every other method. Resumable with `--checkpoint FILE` (position saved to
  `FILE.gcm` every 30 seconds and on Ctrl+C; a saved position never passes a
  key that was found). The speed is measured as it runs and the time for each
  length, and for everything up to `--max-len`, is printed. Each guess is a
  full key stretch, so this is for short keys: on an RTX 3060, 4 characters
  take hours, 5 take weeks, 7 take centuries (see the README).
- **GPU PBKDF2-HMAC-SHA512** for MICRO_V2, about 720 keys a second at the
  full 750,000 rounds on an RTX 3060. The GPU self-test now checks both hashes
  against hashlib, including the full round count of each format.

### Faster
- **GPU key stretch about 1.6x (SHA-512) and 1.8x (SHA-256).** The hash
  loops are fully unrolled so the message schedule stays in registers, with
  native 64/32-bit rotates and bitselect, and four times the batch. The older
  GCM format goes from about 1,350 to 2,400 keys a second on an RTX 3060.
- **The GPU no longer waits for the tag checks.** Each batch is split in four
  and the GPU stretches the next part while the CPU checks the last: 626 to
  691 keys a second end to end on MICRO_V2.
- **No more slow batches at odd sizes.** A batch whose size had no good
  divisor (the last one of a tier, or one cut by `--max-candidates`) let the
  driver pick a tiny work group and ran several times slower; one took
  3 minutes instead of 15 seconds. The key stretch launches are now rounded
  up to a multiple of 256.
- `--self-test` checks a published PBKDF2-HMAC-SHA512 vector.
- The window's scan summary labels MICRO_V2 files.

### Tested
- 162 tests (26 new: MICRO_V2 layout, block-aligned and streamed probes,
  mixed formats, brute order, checkpoint resume and hit safety, CLI end to end,
  GPU SHA-512 against hashlib). The victim's two MICRO_V2 GIFs recovered with
  `--gpu`, tag verified.

## 5.1.2

### Changed
- **11 more recovered operator keys.** The sealed key list grows from 103
  to 114, from keys the Chattering Magpies typed into their own bot while
  Rho-9 was watching. They are tried first in every search, like the rest,
  so files locked with any of them open in seconds.
- **New license key.** As with every release, this build is sealed under a
  new key; the 5.1.1 key does not open it. Victims with a confirmed case get
  the new key from recon@rho-9.com, same as before.

### Tested
- `--self-test` (sealed-blob integrity) and `--list-keys` under the new
  key; the old key is refused. The test suite, including the end-to-end
  engine tests, with the new key.

## 5.1.1

### Fixed
- **`--gpu` works from the downloads.** Until now the GPU needed `pyopencl`
  and `numpy`, which the downloads do not include, so `--gpu` (and the
  window's "Use the graphics card") fell back to the CPU there: only people
  running the Python source could use a GPU, for either format. unmicro now
  calls the OpenCL library that the NVIDIA or AMD graphics driver installs
  (`OpenCL.dll`, `libOpenCL.so.1`) directly through ctypes, with no Python
  package at all, from the downloads and from source.

### Changed
- The older format's GPU filter matches file signatures on the device
  (a new kernel) instead of in numpy on the host, and its self-test now
  checks that match against the CPU too.
- `--gpu-info` uses the same OpenCL layer and says when no driver OpenCL is
  found. `UNMICRO_OPENCL_LIB` points it at a particular OpenCL library.
- The kernels, self-tests and fall-back to the CPU are unchanged otherwise.

### Tested
- On an NVIDIA RTX 3060 and on pocl through the system OpenCL loader, with
  no pyopencl or numpy installed: every GPU self-test, and the test suite.
- New tests: the older format's GPU filter against the CPU, and a machine
  with no OpenCL library at all (both GPU paths fall back to the CPU).

## 5.1.0

### Added
- **`--gpu` now speeds up the GCM files.** The newer `.cryptedmicro` files
  cost a 600,000-round PBKDF2-HMAC-SHA256 per guess, and that key stretch now
  runs on the GPU: an OpenCL kernel derives the keys for a whole batch of
  guesses (or of found keys and files) at once, splitting the rounds over
  short launches so no display watchdog is tripped. Passwords over 64 bytes
  are pre-hashed as HMAC requires. Used in the GCM search and when a found
  key is mapped across the files. Measured on an RTX 3060: about 1,300 key
  derivations a second, against about 9 a second per CPU core. End to end,
  20,000 wordlist guesses on 34 files with 11-20 MB probes took 178 seconds
  with `--gpu` and 997 on the 12 CPU threads alone, the same 33 files
  recovered byte for byte; there the CPU's tag checks on the large probes, not
  the GPU, set the pace.
- **Pause and Stop stay prompt with `--gpu`.** A GPU chunk is a full batch of
  guesses, and its tag checks go out in small waves. A pause or Stop between
  waves ends the chunk there, and every guess of it that has not been fully
  checked is tried again first, so pausing never skips a guess.
- **It cannot give a wrong result.** Before use, the kernel's output is
  compared byte for byte with `hashlib.pbkdf2_hmac`: passwords from 0 to 1,000
  bytes (either side of the 64-byte HMAC block), non-ASCII keys, random
  salts, round counts split unevenly across launches, and the full 600,000
  rounds. Any mismatch turns the GPU off for the GCM files and the CPU does
  them, as with the AES self-test for the older files. The CPU still checks
  every derived key against the file's full GCM tag, across all cores, and a
  GPU error mid-run hands the rest back to the CPU.
- `UNMICRO_OPENCL_DEVICE` picks an OpenCL device by part of its name, of any
  type. `--gpu` otherwise takes only GPUs; this is how an OpenCL CPU runtime
  such as pocl is used for testing.
- `tests/test_gpu_gcm.py`: the kernel against hashlib, the search and
  mapping with the GPU against the CPU result, and stand-ins for a broken and a
  failing GPU. The device tests are skipped without an OpenCL device.

### Changed
- The GPU self-test for the older files and the one for the GCM files are
  separate, so one failing does not turn off the other.

### Fixed
- The 5.0.1 and 5.0 headings were missing from this changelog.

### Tested
- On an NVIDIA RTX 3060 (CUDA OpenCL) and on pocl 6 (CPU): the kernel
  self-test, and the full test suite with `UNMICRO_OPENCL_DEVICE` set to
  each.

## 5.0.2

### Changed
- **Stop no longer uses Ctrl+C.** The window's "Stop and recover what is
  matched", and a safety limit in the endless mode, ask the built-in engine to
  stop through a stop file. It stops at the end of the current batch and
  recovers every file already matched, the same on Windows, Linux and macOS,
  with no pause menu and no console signalling. An engine chosen separately on
  Settings (an older release, or unmicro.py) is still sent Ctrl+C, and `--cli`
  keeps Ctrl+C for people at the keyboard.
- Code notes describe how the engine is run and stopped.

### Tested
- Both downloads were tested end to end on machines with no Python
  installed: Windows 10 (64-bit) and a plain Ubuntu 24.04 with only a
  desktop's libraries.

## 5.0.1

Windows fixes, found testing 5.0 on a real Windows 10 machine.

### Fixed
- **Stop now recovers on Windows.** "Stop and recover what is matched", and a
  safety limit stopping an endless run, ended the engine at once on Windows,
  so nothing was recovered and its worker processes were left running. Ctrl+C
  now reaches the engine's pause menu there too, and every file already
  matched to a key is recovered. The same applied to Ctrl+C in the console
  `--cli` opens.
- **No stray "Press Enter to close"** when the window runs the engine on
  Windows.
- **The engine's output reaches the window as it is printed**, instead of in
  bursts.
- **The progress file follows the output folder.** It used to be saved as a
  fixed path, so it stuck to an earlier output folder.
- **Tests** pass on Windows (one expected the Linux form of the copied
  command).

### Changed
- The README: getting, running and stopping the one program, its settings
  and safety limits, `--cli`, and building and releasing. Linux and
  Windows 10 are both named as tested.

## 5.0

One program per platform: a window with the engine built in.

**Experimental: may contain bugs.** Linux (x86_64) is the platform known to be
stable (tested end to end). The Windows build is smoke-tested by CI but not
yet tested on a real Windows machine.

### Added
- **The window** (`unmicro_app`): Files, Keys, Search, Output and Run tabs,
  plus Settings and Help. It builds the command line from those choices,
  runs the engine, and shows the method in use, keys tried, speed, keys
  found, the machine's load and a colourised log. The length question, the
  pause menu and the final "press Enter" are answered from dialogs and
  buttons. A modern (Qt) and a classic (Tk) window share one core; the
  first start asks which to use.
- **Endless mode** ("run until this machine cannot take it any more"): every
  core, no guess limit, after a warning with the estimated time to failure.
  Safety limits on CPU temperature, memory, free disk and battery stop it
  cleanly once one has held for 30 seconds, and every matched file is still
  recovered.
- **`--cli`**: the engine's full command line inside the same executable
  (its own console window on Windows unless the output is redirected).

### Changed
- **Releases** are now one file per platform,
  `unmicro-<version>-windows-x86_64.exe` and `unmicro-<version>-linux-x86_64`,
  both the window with the engine inside. The separate command-line
  downloads are gone; `unmicro.py` still runs on its own from source.
- Build dependencies pinned by hash now include the window's (PySide6,
  psutil) and the icon generator's (Pillow, build time only).

## 3.9.1

Candidate search update. Same license as 3.9.

### Changed
- **Wider candidate model.** Two more families for keys that mix letters
  and digits. Each starts from the characters the recovered data uses most
  and widens one character at a time, so the likeliest guesses come first.
- **Sealed data refreshed** for this build. The sealed-blob integrity digest
  changed accordingly; `--self-test` checks the new one.
- Release notes now name the exact download files, version number
  included.
- If an earlier version did not open your files, run this one.

## 3.9

Damaged copies from interrupted encryption runs no longer break the file
picker. The malware writes a new `.cryptedmicro` copy and then deletes the
original, so a run that was cut short leaves stubs and half-written files.
On a machine with many of them, the smallest files were chosen as probes,
and a probe that can never open hides the key from the whole sweep.

### Changed: plain-language progress and results
- Output is now five numbered steps (finding files, checking files, looking
  for the key, recovering files, results), so it is always clear which part
  of the job is running.
- A live status line shows the method in use ("method 2 of 3"), how many keys
  have been tried and the time elapsed, and says so when slow is normal.
- The final report puts every file in exactly one row: recovered, damaged
  (not a key issue), still locked (needs a key), or had a problem. It opens
  with a one-line verdict such as `PARTLY RECOVERED` and a plain "Next:" hint.
  This is how to tell a new key from corrupted files at a glance.
- `--verbose` brings back the technical detail; `--quiet` prints the minimum.
  Output is plain ASCII.

### Added: pause, retry and file lists
- Ctrl+C opens a pause menu (keep searching, stop and recover what is matched,
  or quit) instead of killing the run.
- After a run started from the menu, a next-steps menu offers to retry only
  the files still locked, at the same or a harder level.
- `--file-list FILE` works on the paths listed in FILE instead of searching.

### Added
- **Damaged-copy screen.** Before any probe is chosen, files that cannot be a
  whole ciphertext are set aside: zero-byte files, lengths that are neither a
  whole number of AES blocks nor long enough for AES-GCM (under 44 bytes),
  files whose first block is all zeros, and files ending in a run of 32 or
  more zero bytes. These checks are exact or near impossible to trip by
  chance on real ciphertext.
- **Cut-short detection once a key is known.** A file no key opened, whose
  first block decrypts to a recognised file signature (three bytes or more)
  under a key found on the same machine, is a real encryption that was cut
  short. It is excluded and reported rather than counted as "no key found".
- **`corrupted-files.txt`** is written to the output folder, listing every
  excluded file with its size and the reason. Nothing is deleted or changed.
  With `--identify`, nothing is written and the list is only printed.
- **Better probe choice.** Key guesses used to be tested against the smallest
  files, which are the likeliest to be stubs or fragments. Probes now come from
  files of 10 MB or more where there are any (up to 256 MB), spread across the
  size range rather than clustered at one end, and never two from the same
  folder unless 60% or more of all files share one folder. If fewer than two
  probes can be found that way, the folder rule is relaxed so a run is never
  left without a probe. With no file over 10 MB the same spreading applies to
  smaller files. The pure-python back end keeps to tiny probes, since it
  cannot run AES over megabytes per guess.
- **Large GCM probes are streamed.** A probe over 16 MB is read from disk for
  each guess instead of being held in memory.
- **Interactive menu.** Run with no options on a terminal and the tool asks
  where the files are, how hard to try, how many cores to use, output options
  and where to save, then shows a review screen with the equivalent command
  line before it starts. Choices that combine take `+`-joined answers (`1+2+4`);
  commas, spaces and ranges also work. Plain text only. `--no-ui` or
  `UNMICRO_NO_UI=1` skips it and keeps the old no-options full-auto run, and
  scripts and CI are unaffected because the menu only opens on a terminal.

## 3.8.2

Edge-case fixes. A double-click (full-auto) run could report 0 hits on files
the recovered keys open; this release fixes that and the other cases found
alongside it. Same license as 3.8.1.

### Fixed
- **Two bad files no longer hide a working key.** The GCM search checked
  every guess against only the two smallest GCM files. If both were partial
  copies from an interrupted run, or under another key, nothing matched and
  the run reported no key at all. The supplied and recovered keys now move on
  to the next two files, through up to 16, before giving up.
- **`--auto` searched past user folders.** `Dev`, `Run`, `Recovery`,
  `Windows`, `Snap`, `Sys` and `Proc` were skipped at any depth, so a
  victim's `Documents\Dev` was never searched. They are now skipped only at
  the top of a scan root (`C:\Windows`, `/proc`). The extension check is also
  no longer case-sensitive, so `.CRYPTEDMICRO` is found.
- **Block-aligned GCM files waited behind the ECB brute.** One GCM file in
  sixteen is a whole number of AES blocks. With no other GCM file to find the
  key on, these went through the full ECB brute force before a recovered key
  was tried on them as GCM. The quick key sources now run in both formats
  before any open-ended search.
- **Double-click window closed on exit.** Launched from Explorer, the window
  now stays open until Enter is pressed, including after an unexpected error.
- **Full-auto held opened files back for an hour.** Once a key had opened
  files, the files left over got the full 15,000-candidate variant tier
  before anything was written. In full-auto that second sweep now skips the
  variants (`--brute` given explicitly still runs them), and a time estimate
  is printed before the variant tier starts.
- **Ctrl+C lost everything.** Interrupting the key search now writes every
  file already matched to a key, then stops.
- **Misleading no-key advice.** When nothing opens, the output now says how
  many of the GCM files were actually tested, and suggests running `--in` on
  a folder of known-intact files.
- **GCM output held in memory.** GCM files are now decrypted straight to a
  temporary `.part` file that only becomes the recovered file once the tag
  verifies, so very large files no longer have to fit in RAM. ECB output is
  unchanged (its structural check needs the whole plaintext).
- **README:** `--dumb-brute` starts at 1 character, not 3.

### Added
- `tests/test_edge_cases.py`: regression tests for each of the above, run in
  CI. The end-to-end tests run only when `UNMICRO_LICENSE` is set.

## 3.8.1

First published build of the 3.8 changes. The `v3.8` tag was created from an
earlier, partial merge (before the cross-format key fix and the updated
recovered-key table), so the full 3.8 set ships under this version instead.
No code changes from 3.8 as merged; same license.

## 3.8

Recovers the newer AES-GCM `.cryptedmicro` format alongside the original
AES-ECB one.

### Added
- **AES-256-GCM decryption.** Newer `!micro` builds write
  `salt(16) | iv(12) | ciphertext | tag(16)`, keyed by
  PBKDF2-HMAC-SHA256 over the typed key (UTF-8), 600,000 rounds, 256 bits.
  Works on every back end: `cryptography`, `pycryptodome`, and the built in
  pure-Python AES (with its own GHASH), so a bare interpreter still runs it.
  Large files are streamed in 1 MiB chunks, and no plaintext leaves the GCM
  path until the tag has verified.
- **Per-file format detection.** Both formats share the extension. Files whose
  length cannot be ECB go to the GCM search; block-aligned files go through
  the ECB search, and those it cannot open, or that a GCM key from the same
  machine opens, are treated as GCM. One machine with both formats, or
  several keys of each, is handled in one run. A key found on either format
  is also tried on the other, since the same typed key can be reused across
  builds.
- **GCM key search.** Supplied keys, wordlist, recovered operator keys,
  scavenged strings and (with `--brute`) recovered key variants, across all
  worker processes. A hit is a tag match, so there are no false positives.
  Each found key is then mapped across the remaining files in parallel, and
  the derived keys are cached so the write pass does not run PBKDF2 again.
- **Self-test** now checks PBKDF2-HMAC-SHA256 against the RFC 7914 vector and
  AES-256-GCM against NIST test case 15 on both the active back end and the
  pure-Python one, and confirms a corrupted tag is rejected. Still no license
  needed.

- **Sealed recovered-key table updated** with newly recovered operator keys.
  Same license as 3.7; the table is still only readable with it.

### Unchanged
- The original AES-ECB path: decryption, key search, GPU brute, checkpoints
  and verification behave exactly as in 3.7. ECB-only machines see no
  difference except that files which cannot be ECB are no longer swept as ECB.

### Notes
- The fitted model, structural brute and GPU are not run against GCM files.
  At 600,000 PBKDF2 rounds a guess costs roughly 0.2 seconds per core, so an
  open-ended search there is not practical. `--checkpoint` covers the ECB
  search only; the GCM tiers are bounded.
- The built in AES gained a forward block function, used only as GCM's
  counter-mode keystream. The tool still has no code that computes a tag or
  writes ciphertext, so it still cannot produce a `.cryptedmicro` file.

## 3.7

Per-build license key, so the recovered-key list stops riding in the public
binary.

### Added
- **Per-build license key.** The recovered-key list, operator handles, Turkish
  vocabulary, keyboard layouts and actor notes are sealed with AES-256-CBC +
  HMAC-SHA256 under a license key that is distinct for each release. The tool
  reads the key from `--license KEY`, from the `UNMICRO_LICENSE` environment
  variable, or from an interactive prompt. If you do not have a key for your
  build, contact **recon@rho-9.com** and mention "Chattering Magpies"; Rho-9
  sends one back once your case is confirmed.
- **`--self-test`.** Confirms the sealed blobs survived PyInstaller
  (SHA-256 over the ciphertext bytes), confirms the AES back end can decrypt a
  known vector, and cross-checks the back end against the built in pure-Python
  AES on a random block. Does not require a license. This is the CI smoke
  test.
- **`--list-keys`.** Prints the recovered operator keys this build knows
  about. Requires the license, so a copy of the binary alone cannot be grepped
  for them.

### Changed
- Pure-Python AES-256 is now reused for the sealed-blob unseal as well
  (CBC built on the existing ECB primitive), so the tool runs on a bare
  interpreter end to end, with no new dependencies and no encrypt path. The
  "unmicro cannot produce a .cryptedmicro file" invariant is unchanged.
- CI smoke test switched from `--list-keys` (which never shipped) to
  `--self-test`, so building this repo does not need the license secret.

### Why
The Chattering Magpies rotate their key choices once Rho-9 publishes new
recovered ones, which stops this tool from opening the next round of victims'
files. Taking the key list out of the public binary keeps the gang reading
only what Rho-9 chooses to publish on its own channels, not what is sitting
ready to grep inside this tool. The license key is rotated at every release;
victims who already have a key for a previous build get the new one with
their case, same channel.

### Notes
- Key is per build. Rebuilding the tool against a new license is an offline
  step at Rho-9; the shipped tool itself still has no encrypt path.
- A wrong license fails the HMAC verify in constant time and refuses to
  unseal; nothing is partially decrypted and no cleartext is cached.
- The licensing is a social-engineering friction layer, not a cryptographic
  secret-sharing scheme: anyone who gets a key can read the tables that build
  exposes. Rotation is how we handle that.

## 3.6

GPU throughput for the structural brute.

### Added
- **On-device structural brute for `--gpu`.** The bottleneck for GPU
  acceleration was feeding it: one Python thread produces only a few hundred
  thousand candidates a second. Now, for `--dumb-brute`, the GPU generates the
  candidates itself, each work item turns its index into a candidate over the
  alphabet, builds the key, decrypts, and checks the magic table in-kernel,
  writing back only hits. The structural brute runs at device speed instead of
  Python speed. Correct multi-byte (Turkish) handling; a second self-test
  (`mask_selftest`) requires the GPU's hit set to equal the CPU's over the same
  candidates before the device is trusted, on top of the raw-AES self-test.
  The fitted-model tier stays on the CPU.

### Changed
- CPU sweep chunk size raised (65,536) to cut per-dispatch overhead on
  many-core machines.
- The `--dumb-brute` length gate now sizes the "too long" wall against GPU
  throughput when `--gpu` is active.

### Notes
- GPU runs from the Python source (`pip install pyopencl numpy` + your GPU's
  OpenCL runtime). The released binary is CPU-only by design: victims rarely
  have a GPU or an OpenCL runtime, and bundling it would bloat the binary and
  raise antivirus false positives. GPU is the operator's cracking path.
- Developed without a GPU in CI. The kernel AES and the index-to-candidate
  brute are verified against a reference implementation; the OpenCL execution
  is validated by the on-device self-tests at run time.

## 3.5

Recovery, guessing throughput, and file naming.

### Added
- **Extension repair** after decryption. The crew randomises file extensions
  before encrypting (a video named `.jpg`, an archive named `.png`), so unmicro
  now reads each recovered file's true type from its decrypted bytes and, on a
  genuine cross-category mismatch, writes the output under the corrected
  extension and reports the swap. Conservative: container families (docx/zip,
  mov/m4a, wav/webp) and same-category names are left alone. Uses the `filetype`
  library when present, an internal table otherwise. On by default; `--no-fix-ext`
  disables it.
- **`--scavenge FILE`** (repeatable). Pull candidate keys out of an unencrypted
  dump: a memory image, the pagefile or hibernation file, a `strings` listing,
  an implant log. The key is a typed string and often survives there in the
  clear. ASCII and UTF-16LE.
- **`--dumb-brute`**. Classic incremental brute, 3 characters up to the longest
  recovered key, over the alphabet these operators type. `--charset`
  {observed, turkish, full}, default `turkish` (Turkish + English lowercase and
  digits). Pauses and explains before a length that would take too long.
- **`--checkpoint FILE`**. Save sweep progress and resume, skipping finished
  tiers and fast-forwarding the current one. Keyed to the files; matches the
  tier by name so it resumes across flag changes.
- **`--gpu` and `--gpu-info`** (experimental). OpenCL sweep for NVIDIA and AMD.
  Key derivation stays on the CPU; the device runs a startup AES self-test
  against the CPU back end and disables itself on any mismatch; every GPU hit is
  re-validated on the CPU. It can make the search faster or not engage; it
  cannot make it wrong or miss a key. Developed without a GPU in CI, so the
  OpenCL execution is validated by the on-device self-test.
- **Full-auto**: a bare `python3 unmicro.py` searches every drive, tries every
  route, and writes to `./unmicro-recovered`.

### Changed
- **`--workers` defaults to every CPU core** (was 1). Set `--workers 1` for a
  single process.
- **Bounded-memory sweep.** The candidate de-duplication is capped
  (`--seen-cap`, default 1,000,000) and cleared at the cap rather than growing
  without bound, which fixes an out-of-memory kill deep into a `--brute` run.
  De-duplication stays exact, so no candidate is skipped.

### Notes
- No change to the cryptography: AES-256 is not attacked. Recovery still rests on
  the tiny keyspace (no KDF) and known-plaintext verification.
- This tool only decrypts. It cannot produce a `.cryptedmicro` file. Your
  encrypted files are never modified, renamed or deleted.

## 3.2

- Baseline released build: autodiscovery, recovered operator keys, the fitted
  key model (`--brute`/`--deep`), structural verification of every recovery, and
  multi-key handling for interrupted encryption runs.
