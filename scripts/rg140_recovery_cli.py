"""Entry point for the installed credential-conversion recovery archive."""

import argparse
import os
import sys

from scripts import rg140_credential_recovery as recovery


def main():
    parser = argparse.ArgumentParser(
        prog='routegate-credential-recovery',
        description='Complete a pinned conversion for a stopped Manager. Read the independent PostgreSQL administrative URL from stdin.',
        epilog='Keep older Manager binaries and concurrent database administrative changes excluded until completion.',
    )
    parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(1, 'Credential recovery requires root.\n')
    if sys.stdin.isatty():
        parser.exit(1, 'Supply the administrative PostgreSQL URL through redirected stdin.\n')

    # Accept one bounded line. Secrets never appear in command arguments or
    # diagnostics. Pass the connection only to the read-only migrator.
    raw = sys.stdin.buffer.read(4097)
    value = raw.removesuffix(b'\n')
    if (not value or len(raw) > 4096 or b'\n' in value or b'\r' in value or b'\0' in value):
        parser.exit(1, 'Expected one administrative PostgreSQL URL on stdin.\n')
    try:
        admin_url = value.decode('utf-8')
    except UnicodeError:
        parser.exit(1, 'Invalid administrative PostgreSQL URL encoding.\n')

    try:
        root = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
        try:
            lock = os.open(recovery._LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                           0o600, dir_fd=root)
            try:
                recovery.complete_pending_conversion(root, lock, admin_url)
            finally:
                os.close(lock)
        finally:
            os.close(root)
    except BlockingIOError:
        parser.exit(1, 'Another RouteGate host operation holds the update lock.\n')
    except (OSError, ValueError) as error:
        parser.exit(1, f'Credential recovery stopped: {error}.\n')

    print('Credential recovery complete. Start routegate-manager.service and check readiness.')


if __name__ == '__main__':
    main()
