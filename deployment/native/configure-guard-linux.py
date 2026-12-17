#!/usr/bin/python3 -I
"""Independent local Guard provisioning; never fetches server policy or code."""
import argparse
import base64
import binascii
import fcntl
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import tempfile
import uuid
from pathlib import Path

CONFIG = Path('/etc/patchplan-agent')
STATE = Path('/var/lib/patchplan-agent')
BASE = Path('/etc/patchplan-guard')
GUARD = Path('/usr/local/libexec/patchplan-guard')
RUNTIME = Path('/usr/local/lib/patchplan-agent-go/patchplan-agent')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def protected(path, directory=False, private=False):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'Absolute protected path required')
    for i, item in enumerate((path, *path.parents)):
        info = item.lstat()
        require(info.st_uid == 0 and not info.st_mode & 0o022 and
                (stat.S_ISDIR(info.st_mode) if i or directory else stat.S_ISREG(info.st_mode)),
                'Unsafe ownership, permissions or file type: ' + str(item))
        if i == 0 and private:
            require(not info.st_mode & 0o077, 'Private permissions required: ' + str(item))


def read(path, limit=8192):
    protected(path, private=True)
    with path.open('rb') as f:
        data = f.read(limit + 1)
    require(0 < len(data) <= limit, 'Invalid protected file size')
    return data


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, path)
            fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def verify_manifest(raw, approval, installed_hash, arch):
    manifest = json.loads(raw)
    require(arch in ('amd64', 'arm64'), 'Unsupported architecture')
    target = 'linux-' + arch
    require(hashlib.sha256(raw).hexdigest() == approval.get('ManifestSHA256') and
            manifest.get('schema') == 'patchplan-release-v1' and
            manifest.get('target') == target and manifest.get('version') == approval.get('Version'),
            'Independent manifest approval mismatch')
    require(manifest.get('files', {}).get('patchplan-agent-' + target) == installed_hash,
            'Installed agent differs from the approved release')
    return approval['ManifestSHA256']


def local_policy(config, pin, start, end, key='', old=None):
    profile = config.get('profile')
    require(profile in ('managed', 'restricted'), 'Inventory does not need Guard; enroll with a maintenance profile locally')
    flags = {k: config.get(k, False) for k in ('allowPatch', 'allowPatchAll', 'allowReboot')}
    require(all(type(v) is bool for v in flags.values()) and (not flags['allowPatchAll'] or flags['allowPatch']), 'Invalid local permissions')
    if old is not None:
        # A release refresh is never an opportunity to increase local permissions.
        require(old.get('channel') == 'linux' and old.get('profile') == profile and
                all(type(old.get(k)) is bool and (not old[k] or flags[k]) for k in flags),
                'Existing Guard policy differs from local agent policy; independent administrator review required')
        start, end, key = old.get('startUTC'), old.get('endUTC'), old.get('approvalKey', '')
        device = str(uuid.UUID(old['device']))
        flags = {k: old[k] for k in flags}
    else:
        device = str(uuid.uuid4())
    require(type(start) is int and type(end) is int and 0 <= start < end <= 1440, 'Specify an explicit UTC maintenance window (0..1440, no wrap)')
    require((profile == 'managed' and not key) or (profile == 'restricted' and isinstance(key, str) and
            len(base64.b64decode(key, validate=True)) == 32), 'Restricted requires an independent raw Ed25519 public key (base64)')
    result = dict(profile=profile, device=device, channel='linux', startUTC=start, endUTC=end,
                  manifestSHA256=pin, **flags)
    if key:
        result['approvalKey'] = key
    return result


def main():
    require(os.geteuid() == 0, 'Root required')
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument('--manifest', type=Path, required=True, help='Exact verified-manifest.json from independent TUF staging')
    ap.add_argument('--refresh', action='store_true', help='Repin only; preserve existing policy, key, device and replay state')
    ap.add_argument('--start-utc', type=int)
    ap.add_argument('--end-utc', type=int)
    ap.add_argument('--approval-key', default='', help='Raw public key, never a private signing key')
    args = ap.parse_args()
    require(not args.refresh or (args.start_utc is None and args.end_utc is None and not args.approval_key), 'Refresh accepts no new permissions')
    for path in (CONFIG, STATE):
        protected(path, directory=True, private=True)
    protected(GUARD)
    protected(RUNTIME)
    with os.fdopen(os.open(STATE/'lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'r+b') as lock:
        protected(STATE/'lock', private=True)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not any((STATE/name).exists() for name in ('pending.json','go-migration.pending')), 'Resolve pending maintenance first')
        config = json.loads(read(CONFIG/'runner.json', 65536))
        approval = json.loads(read(CONFIG/'approval.json'))
        raw = read(args.manifest)
        arch = {'x86_64':'amd64', 'aarch64':'arm64'}.get(platform.machine())
        pin = verify_manifest(raw, approval, hashlib.sha256(RUNTIME.read_bytes()).hexdigest(), arch)
        BASE.mkdir(mode=0o700, exist_ok=True)
        protected(BASE, directory=True, private=True)
        policy_path = BASE/'linux.json'
        manifest_path = BASE/'linux.manifest.json'
        replay = BASE/'linux'
        exists = os.path.lexists(policy_path)
        require(args.refresh == exists, 'Use --refresh for an existing policy; initial setup must not replace it')
        if args.refresh:
            old = json.loads(read(policy_path))
            protected(replay, directory=True, private=True)
        else:
            old = None
            require(not os.path.lexists(manifest_path) and not os.path.lexists(replay), 'Existing trust state needs independent administrator review; do not reset replay markers')
        policy = local_policy(config, pin, args.start_utc, args.end_utc, args.approval_key, old)
        if not args.refresh:
            replay.mkdir(mode=0o700)
        # An interrupted pair of writes fails closed (manifest does not match pin).
        atomic(manifest_path, raw)
        atomic(policy_path, json.dumps(policy, separators=(',', ':')).encode())
        subprocess.run([str(GUARD), 'linux', 'integrity'], check=True,
                       env={'LC_ALL':'C'}, cwd='/', timeout=10)
        print('Local Guard integrity passed; configured profile:', policy['profile'])


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, binascii.Error, subprocess.SubprocessError) as e:
        raise SystemExit('Guard configuration failed: ' + str(e))
