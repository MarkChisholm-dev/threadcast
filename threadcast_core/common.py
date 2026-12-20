"""Shared validation and logging."""

import ipaddress
import logging
import re

VERSION = "2.0.0-rc.1"


LOG = logging.getLogger("threadcast")


HEX = re.compile("[0-9a-f]{64}")


ERRORS = (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def address(text):
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        return None


def valid_dns(name):
    return isinstance(name, str) and len(name) <= 253 and all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in name.split(".")) and not address(name)
