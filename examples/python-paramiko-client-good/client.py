"""Minimal paramiko SSH client: connect, verify the host key, log in, run one command.

pqlitmus passes the connection details in PQLITMUS_* environment variables.
The exit status is 0 only when the login and the command succeeded, so a
failed key exchange is never reported as success.

paramiko 5.1 and later offer mlkem768x25519-sha256 first and keep curve25519
and ECDH as classical fallbacks, so no key exchange settings are needed here.
paramiko takes ML-KEM from the `cryptography` package and only offers the
hybrid when that package has it (cryptography 48 or later); with an older
cryptography it silently falls back to classical key exchanges.
"""

import os
import sys

import paramiko


def main() -> int:
    client = paramiko.SSHClient()
    client.load_host_keys(os.environ["PQLITMUS_KNOWN_HOSTS"])
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.connect(
            os.environ["PQLITMUS_HOST"],
            port=int(os.environ["PQLITMUS_PORT"]),
            username=os.environ["PQLITMUS_SSH_USER"],
            key_filename=os.environ["PQLITMUS_SSH_KEY"],
            allow_agent=False,
            look_for_keys=False,
            timeout=10,
        )
        print(f"paramiko {paramiko.__version__}: logged in")
        _, stdout, _ = client.exec_command("true", timeout=10)
        return stdout.channel.recv_exit_status()
    except Exception as exc:  # report any failure as a non-zero exit
        print(f"connection failed: {exc!r}", file=sys.stderr)
        return 1
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())
