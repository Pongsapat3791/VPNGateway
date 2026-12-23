#!/usr/bin/env python3
"""Convenience launcher: python ctf_ovpn.py <command> ..."""

from ctf_ovpn.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
