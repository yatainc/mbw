#!/usr/bin/env python3
"""Validate the mbw launchd plist for structural correctness.

Can run on any platform (uses Python plistlib — no macOS required).
Checks: XML validity, required keys, value types, path sanity.
"""
import plistlib
import sys
import os

PLIST_PATH = os.path.join(os.path.dirname(__file__), "..", "cmd", "mbw-se-helper", "assets", "com.mbw.agent.plist")

def validate():
    errors = []
    warnings = []

    # 1. Parse XML
    try:
        with open(PLIST_PATH, "rb") as f:
            plist = plistlib.load(f)
    except Exception as e:
        print(f"FAIL: cannot parse plist: {e}")
        sys.exit(1)

    # 2. Required keys
    required = ["Label", "ProgramArguments", "Sockets", "RunAtLoad", "KeepAlive"]
    for key in required:
        if key not in plist:
            errors.append(f"missing required key: {key}")

    # 3. Label format
    label = plist.get("Label", "")
    if not label.startswith("com.mbw."):
        errors.append(f"Label should start with com.mbw., got: {label}")

    # 4. ProgramArguments is array of strings
    pa = plist.get("ProgramArguments", [])
    if not isinstance(pa, list) or not all(isinstance(x, str) for x in pa):
        errors.append("ProgramArguments should be an array of strings")
    elif len(pa) == 0:
        errors.append("ProgramArguments is empty")
    else:
        # Check binary path exists (only if we can check)
        bin_path = pa[0]
        if "~" in bin_path:
            warnings.append(f"ProgramArguments uses ~ which launchd does NOT expand: {bin_path}")
        elif not os.path.exists(bin_path):
            warnings.append(f"binary not found at {bin_path} (OK for CI, check on Mac)")

    # 5. Sockets
    sockets = plist.get("Sockets", {})
    if not isinstance(sockets, dict):
        errors.append("Sockets should be a dict")
    else:
        for sock_name, sock_config in sockets.items():
            if "SockPathName" not in sock_config:
                errors.append(f"Socket {sock_name}: missing SockPathName")
            if "SockPathMode" not in sock_config:
                warnings.append(f"Socket {sock_name}: no SockPathMode (default is 0644 — should be 0600=384)")
            else:
                mode = sock_config["SockPathMode"]
                if mode != 384:  # 0600 in decimal
                    warnings.append(f"Socket {sock_name}: SockPathMode={mode} (octal {oct(mode)}) — should be 0600 (384)")

    # 6. RunAtLoad and KeepAlive
    for key in ["RunAtLoad", "KeepAlive"]:
        val = plist.get(key)
        if val is not None and not isinstance(val, bool):
            errors.append(f"{key} should be boolean, got: {type(val)}")

    # Report
    if errors:
        for e in errors:
            print(f"ERROR: {e}")
    for w in warnings:
        print(f"WARNING: {w}")

    if errors:
        print("FAIL")
        sys.exit(1)

    print("OK: plist is structurally valid")
    sys.exit(0)

if __name__ == "__main__":
    validate()
