#!/usr/bin/env python3
"""Store an iCloud password in the macOS Keychain for pyicloud / iFetch.

The password is verified against iCloud (handling 2FA) *before* it is stored,
so an incorrect password is never silently saved. It is written to the same
keyring location pyicloud reads from when no password is supplied
(system "pyicloud://icloud-password", account = your Apple ID), so afterwards
iFetch authenticates with no password prompt.

Usage:
    venv/bin/python scripts/iFetch/store_icloud_password.py [APPLE_ID]

To remove it later:
    venv/bin/python scripts/iFetch/store_icloud_password.py --delete [APPLE_ID]
"""
import sys
import getpass

from pyicloud import PyiCloudService
from pyicloud.utils import (
    store_password_in_keyring,
    delete_password_in_keyring,
    password_exists_in_keyring,
)


def _resolve_apple_id(args):
    positional = [a for a in args if not a.startswith("-")]
    if positional:
        return positional[0]
    return input("Apple ID: ").strip()


def main(argv):
    args = argv[1:]

    if "--delete" in args:
        apple_id = _resolve_apple_id(args)
        if not password_exists_in_keyring(apple_id):
            print(f"No stored password for {apple_id}.")
            return 0
        delete_password_in_keyring(apple_id)
        print(f"Deleted Keychain password for {apple_id}.")
        return 0

    apple_id = _resolve_apple_id(args)

    if password_exists_in_keyring(apple_id):
        print(f"A password for {apple_id} is already stored.")
        if input("Overwrite? [y/N] ").strip().lower() != "y":
            print("Aborted.")
            return 0

    password = getpass.getpass(f"iCloud password for {apple_id}: ")
    if not password:
        print("No password entered. Aborted.", file=sys.stderr)
        return 1

    print("Verifying with iCloud...")
    try:
        api = PyiCloudService(apple_id, password)
    except Exception as e:
        print(f"Login failed - password NOT stored: {e}", file=sys.stderr)
        return 1

    if api.requires_2fa:
        code = input("Two-factor code (check your Apple devices): ").strip()
        if not api.validate_2fa_code(code):
            print("2FA verification failed - password NOT stored.", file=sys.stderr)
            return 1
        if not api.is_trusted_session:
            if not api.trust_session():
                print("Warning: could not establish a trusted session "
                      "(you may be asked for 2FA again next time).")
    elif api.requires_2sa:
        devices = api.trusted_devices
        if not devices:
            print("No trusted devices found - password NOT stored.", file=sys.stderr)
            return 1
        for i, device in enumerate(devices):
            name = device.get("deviceName") or "SMS to " + device.get("phoneNumber", "unknown")
            print(f"{i}: {name}")
        device = devices[int(input("Choose a device: "))]
        if not api.send_verification_code(device):
            print("Failed to send verification code - password NOT stored.", file=sys.stderr)
            return 1
        code = input("Enter the verification code: ").strip()
        if not api.validate_verification_code(device, code):
            print("Verification failed - password NOT stored.", file=sys.stderr)
            return 1

    store_password_in_keyring(apple_id, password)
    print(f"\nStored. iFetch will now authenticate {apple_id} without prompting.")
    print("Remove anytime with:  venv/bin/python scripts/iFetch/store_icloud_password.py --delete")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
