"""ThreadCast CLI and compatibility imports. See threadcast_core for implementation."""
from pathlib import Path
from threadcast_core.cli import main as _main
from threadcast_core.common import VERSION, LOG, HEX, ERRORS, require, address, valid_dns
from threadcast_core.config import config, security_config
from threadcast_core.protocol import LIMIT, encode, decode, exact, send, receive, mac, nonce
from threadcast_core.discovery import Discovery
from threadcast_core.storage import safe_parts, checked, directory, signature, setup_storage, stored_digest, digest
from threadcast_core.security import tls_context, identities, authorize, local_certificate
from threadcast_core.provision import write_new, provision
from threadcast_core.receiver import Receiver
from threadcast_core.sender import Sender
from threadcast_core.service import serve


def main(argv=None):
    return _main(argv, default_config=Path(__file__).resolve().with_name("threadcast.ini"))


if __name__ == "__main__":
    raise SystemExit(main())
