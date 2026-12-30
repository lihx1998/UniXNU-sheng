#!/usr/bin/env python3
"""Rename the local administrator and change its password in an existing packed macOS Data seed.

  seed-data-account.py BASE.dbr OUTPUT.dbr --user NAME --password-stdin [--real-name NAME]

BASE is a DBRDISK1 packed APFS container (drivers/DarwinBoot/Test/packed_ramdisk.py format), such as the
published seed-data-210 asset. The seed is expanded to a sparse raw image, attached with ownership checks
disabled (`hdiutil attach -owners off`) so the directory records and the home directory can be edited in
place as a regular user on a runner without sudo, and packed again. Untouched files and the volume UUID
stay unchanged. BASE is not modified; nothing is written to Git.
"""
import argparse
import hashlib
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KCPASSWORD_KEY = bytes.fromhex('7d895223d2bcddeaa3b91f')


def load_packed_ramdisk():
    candidates = []
    if os.environ.get('UNIXNU_ROOT'):
        candidates.append(Path(os.environ['UNIXNU_ROOT']))
    candidates += [ROOT.parent / 'UniXNU', ROOT / 'UniXNU', ROOT / 'drivers/DarwinBoot/Test']
    for candidate in candidates:
        test_dir = candidate / 'drivers/DarwinBoot/Test'
        if (test_dir / 'packed_ramdisk.py').is_file():
            sys.path.insert(0, str(test_dir))
            import packed_ramdisk
            return packed_ramdisk
    raise SystemExit('packed_ramdisk.py not found; set UNIXNU_ROOT to the UniXNU checkout')


def kcpassword(password):
    data = password.encode() + b'\0'
    data += bytes(-len(data) % 12)
    return bytes(b ^ KCPASSWORD_KEY[i % len(KCPASSWORD_KEY)] for i, b in enumerate(data))


def overwrite(path, data):
    """Rewrite an existing file in place, preserving its inode, owner and mode."""
    with open(path, 'r+b') as handle:
        handle.truncate(0)
        handle.seek(0)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def create_or_overwrite(path, data, mode):
    if path.exists():
        overwrite(path, data)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    for owner in (0, 0):
        try:
            os.chown(path, 0, 0)
        except PermissionError:
            pass
        break


def shadow_hash(password):
    salt, iterations = os.urandom(32), 50000
    entropy = hashlib.pbkdf2_hmac('sha512', password.encode(), salt, iterations, 128)
    return plistlib.dumps({'SALTED-SHA512-PBKDF2': {'entropy': entropy, 'iterations': iterations, 'salt': salt}},
                          fmt=plistlib.FMT_BINARY)


def update(mount, name, password, real_name):
    dslocal = mount / 'private/var/db/dslocal/nodes/Default'
    users_dir = dslocal / 'users'
    if not users_dir.is_dir():
        raise SystemExit('The Data seed has no local directory (/private/var/db/dslocal); wrong base image?')
    matches = []
    for path in sorted(users_dir.glob('*.plist')):
        try:
            record = plistlib.loads(path.read_bytes())
        except Exception:
            continue
        homes = record.get('home') or ['']
        if record.get('uid') == ['501'] and str(homes[0]).startswith('/Users/'):
            matches.append((path, record))
    if len(matches) != 1:
        names = [str(path.name) for path, _ in matches]
        raise SystemExit(f'Expected exactly one uid 501 local administrator, found {names}')
    path, record = matches[0]
    old = record['name'][0]
    if old == name:
        print(f'local administrator already named {name}')
    else:
        print(f'renaming local administrator {old} -> {name}')
    guid = (record.get('generatedguid') or [''])[0] or str(uuid.uuid4()).upper()
    uid = int(record.get('uid', ['501'])[0])
    gid = int(record.get('gid', ['20'])[0])

    home = mount / 'Users' / old
    new_home = mount / 'Users' / name
    if old != name:
        if not home.is_dir():
            raise SystemExit(f'Existing home directory not found: {home}')
        if new_home.exists():
            raise SystemExit(f'Target home directory already exists: {new_home}')
        os.rename(home, new_home)

    new_record = dict(record)
    new_record.update({
        'name': [name], 'realname': [real_name or name], 'uid': [str(uid)], 'gid': [str(gid)],
        'home': ['/Users/' + name], 'shell': ['/bin/zsh'], 'generatedguid': [guid], 'passwd': ['********'],
        'authentication_authority': [';ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>', ';DisabledTags;SecureToken'],
        'ShadowHashData': [shadow_hash(password)],
        '_writers_passwd': [name], '_writers_realname': [name], '_writers_hint': [name],
    })
    target = users_dir / (name + '.plist')
    if path != target:
        os.rename(path, target)
    overwrite(target, plistlib.dumps(new_record, fmt=plistlib.FMT_BINARY))

    for group in ('admin', 'staff'):
        group_path = dslocal / 'groups' / (group + '.plist')
        if not group_path.is_file():
            continue
        entry = plistlib.loads(group_path.read_bytes())
        members = [item for item in entry.get('users', []) if item != old]
        if name not in members:
            members.append(name)
        entry['users'] = members
        guids = [item for item in entry.get('groupmembers', []) if item != guid]
        guids.append(guid)
        entry['groupmembers'] = guids
        overwrite(group_path, plistlib.dumps(entry, fmt=plistlib.FMT_BINARY))

    prefs_path = mount / 'Library/Preferences/com.apple.loginwindow.plist'
    prefs = plistlib.loads(prefs_path.read_bytes()) if prefs_path.is_file() else {}
    prefs['autoLoginUser'] = name
    create_or_overwrite(prefs_path, plistlib.dumps(prefs, fmt=plistlib.FMT_BINARY), 0o644)
    create_or_overwrite(mount / 'private/etc/kcpassword', kcpassword(password), 0o600)

    skipbuddy = new_home / '.skipbuddy'
    if not skipbuddy.exists():
        skipbuddy.touch()
    print(json.dumps({'user': name, 'uid': uid, 'gid': gid, 'home': '/Users/' + name, 'autoLogin': name}))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('base', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--user', required=True)
    parser.add_argument('--password-stdin', action='store_true', required=True)
    parser.add_argument('--real-name')
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit('Refuse to overwrite ' + str(args.output))
    if not (args.user[:1].isalpha() or args.user[:1] == '_') or ':' in args.user:
        raise SystemExit('invalid short account name')
    password = sys.stdin.read().rstrip('\r\n')
    if not password or '\0' in password:
        raise SystemExit('empty password on standard input')
    packed_ramdisk = load_packed_ramdisk()
    blob = args.base.read_bytes()
    logical, extents = packed_ramdisk.regions(blob)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='data-seed-account-', dir=args.output.parent) as td:
        raw = Path(td) / 'seed.raw'
        with raw.open('wb') as handle:
            handle.truncate(logical)
            for offset, data in extents:
                handle.seek(offset)
                handle.write(data)
        mount = Path(td) / 'mount'
        mount.mkdir()
        attached = plistlib.loads(subprocess.check_output([
            'hdiutil', 'attach', '-imagekey', 'diskimage-class=CRawDiskImage', '-nobrowse', '-owners', 'off',
            '-mountpoint', str(mount), '-plist', str(raw)]))
        device = attached['system-entities'][0]['dev-entry']
        try:
            if not (mount / 'Users').is_dir() or not (mount / 'Library').is_dir():
                raise SystemExit('The Data seed has no /Users or /Library; wrong base image?')
            update(mount, args.user, password, args.real_name)
        finally:
            subprocess.run(['hdiutil', 'detach', device], check=True)
        metadata = packed_ramdisk.pack(raw, args.output)
    print(json.dumps({'base': str(args.base), 'output': str(args.output), 'metadata': metadata}, default=str))


if __name__ == '__main__':
    main()
