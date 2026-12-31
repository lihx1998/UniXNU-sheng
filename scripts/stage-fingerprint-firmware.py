#!/usr/bin/env python3
"""Check and stage owner-supplied stock signed fingerprint/Keymaster TAs; no download."""
import argparse
import hashlib
import json
import os
from pathlib import Path

root = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('output', type=Path)
p.add_argument('--source', type=Path, default=root / '.cache/firmware/qcom/sm8550/sheng')
a = p.parse_args()
manifest = json.loads((root / 'firmware/fingerprint/manifest.json').read_text())
out = a.output / manifest['prefix']
out.mkdir(parents=True, exist_ok=True)
verified = {}
missing = []
for name, expected in manifest['files'].items():
    source = a.source / name
    if not source.is_file():
        missing.append(str(source))
        continue
    data = source.read_bytes()
    allowed = [expected['sha256']] + list(expected.get('alt_sha256', []))
    if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() not in allowed:
        raise SystemExit(f'Fingerprint TA identity mismatch: {name}')
    verified[name] = data
if missing:
    profile = os.environ.get('UNIXNU_OS_PROFILE', '')
    require = os.environ.get('UNIXNU_REQUIRE_FINGERPRINT_TA') == '1'
    # macOS builds ship the Touch ID daemon inside the runtime addon, so a
    # silent skip produces an image that cannot enroll fingerprints. Fail
    # unless the caller explicitly opted out.
    if '/macos-' in profile or profile.rstrip('/').endswith('/macos'):
        require = os.environ.get('UNIXNU_ALLOW_MISSING_FINGERPRINT_TA') != '1'
    if require:
        raise SystemExit(
            f'Missing {missing[0]}: run the firmware preflight (scripts/download-sheng-firmware.py && '
            f'scripts/extract-sheng-firmware.py --delete-archive) before the runtime step so the stock '
            f'signed TA is extracted from the pinned sheng firmware archive, or supply it from your '
            f'firmware dump (see drivers/NativeTouchID/README.md)')
    (a.output / 'report.json').write_text(json.dumps(dict(
        staged=False, skipped_reason='proprietary fingerprint TAs not provided',
        directory=manifest['prefix'], firmware_prefix=manifest['prefix'],
        files=manifest['files']), indent=2) + '\n')
    print(f'Skipped optional fingerprint TAs (missing {len(missing)} file(s)); supply fpcsheng.mbn and keymint.mbn from your dump to enable fingerprint auth (see drivers/NativeTouchID/README.md)')
    raise SystemExit(0)
for name, data in verified.items():
    (out / name).write_bytes(data)
(a.output / 'report.json').write_text(json.dumps(dict(
    staged=True, directory=manifest['prefix'], firmware_prefix=manifest['prefix'],
    files=manifest['files']), indent=2) + '\n')
print('Staged verified stock fingerprint TAs (no templates or credentials)')
