"""Receive authenticated EdgeOne log batches into a durable local spool."""

import argparse
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
import zlib

from shared.config import load_config


FEED = re.compile(r"[a-z0-9-]{1,40}")
SIGNATURE = re.compile(r"([0-9]{10})-([A-Za-z0-9._~]+)-([0-9a-f]{32})")
MEDIA_TYPES = {
    "application/json", "application/jsonl", "application/x-jsonlines",
    "application/ndjson", "application/x-ndjson", "application/octet-stream",
    "text/plain",
}


class Rejection(Exception):
    def __init__(self, status):
        self.status = status


def load_credentials(path):
    def unique_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate credential ID")
        return result

    credentials = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)
    if not isinstance(credentials, dict) or not credentials:
        raise ValueError("expected credential mapping")
    for feed, secret in credentials.items():
        if not FEED.fullmatch(feed) or not isinstance(secret, str) or len(secret) != 32:
            raise ValueError("invalid credential")
        secret.encode("utf-8")
    return credentials


def authenticate(target, credentials, endpoint, clock_skew):
    path, separator, query = target.partition("?")
    if path != endpoint:
        raise Rejection(404)
    try:
        fields = parse_qs(query, keep_blank_values=True, strict_parsing=True,
                          errors="strict", max_num_fields=2)
        (feed,) = fields["access_key"]
        (signature,) = fields["auth_key"]
    except (KeyError, ValueError):
        raise Rejection(403) from None
    match = SIGNATURE.fullmatch(signature)
    if not separator or not FEED.fullmatch(feed) or not match:
        raise Rejection(403)
    timestamp, nonce, digest = match.groups()
    secret = credentials.get(feed)
    signed = f"{path}-{timestamp}-{nonce}-{secret if secret is not None else '0' * 32}"
    expected = hashlib.md5(signed.encode("utf-8"), usedforsecurity=False).hexdigest()
    valid = hmac.compare_digest(expected, digest)
    if not valid or secret is None or abs(int(time.time()) - int(timestamp)) > clock_skew:
        raise Rejection(403)
    return feed


def reject_constant(_value):
    raise ValueError("invalid JSON constant")


def validate_payload(payload):
    # Connectivity probes are JSON records too; archive them byte-for-byte.
    try:
        text = payload.decode("utf-8")
        try:
            document = json.loads(text, parse_constant=reject_constant)
        except ValueError:
            with io.StringIO(text, newline="\n") as lines:
                found = False
                for line in lines:
                    if not line.strip(" \t\r\n"):
                        continue
                    if not isinstance(json.loads(line, parse_constant=reject_constant), dict):
                        raise Rejection(400)
                    found = True
                if not found:
                    raise Rejection(400)
        else:
            if not (isinstance(document, dict) or isinstance(document, list)
                    and all(isinstance(record, dict) for record in document)):
                raise Rejection(400)
    except (ValueError, RecursionError):
        raise Rejection(400) from None


def spool_size(spool):
    size = 0
    with os.scandir(spool) as entries:
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue  # Collector acknowledged a spool entry during the scan.
            if stat.S_ISREG(info.st_mode):
                size += info.st_size
    return size


def sync_directory(spool):
    fd = os.open(spool, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def already_published(destination):
    try:
        info = destination.stat(follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode):
        raise Rejection(503)
    return True


def archive(spool, feed, payload, compressed, limits):
    digest = hashlib.sha256(payload).hexdigest()
    destination = spool / f"{feed}--{digest}.gz"
    if already_published(destination):
        sync_directory(spool)
        return

    data = compressed if compressed is not None else gzip.compress(payload, mtime=0)
    if (spool_size(spool) + len(data) > limits["spool_bytes"]
            or shutil.disk_usage(spool).free - len(data) < limits["free_floor_bytes"]):
        raise Rejection(507)

    with tempfile.NamedTemporaryFile(dir=spool, prefix=".receive-", delete=False) as staged:
        temporary = Path(staged.name)
        try:
            staged.write(data)
            staged.flush()
            os.fchmod(staged.fileno(), 0o640)
            os.fsync(staged.fileno())
            if shutil.disk_usage(spool).free < limits["free_floor_bytes"]:
                raise Rejection(507)
            try:
                os.link(temporary, destination)
            except FileExistsError:
                # Another publisher won; an ACK may already have removed its entry.
                already_published(destination)
        finally:
            temporary.unlink()
    sync_directory(spool)


class ReceiverServer(HTTPServer):
    def __init__(self, address, credentials, spool, endpoint, limits):
        if ipaddress.ip_address(address[0]).version == 6:
            self.address_family = socket.AF_INET6
        self.credentials = credentials
        self.spool = spool
        self.endpoint = endpoint
        self.limits = limits
        super().__init__(address, Receiver)

    def handle_error(self, request, client_address):
        print("receiver: connection failed", file=sys.stderr)


class Receiver(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(self.server.limits["request_timeout_seconds"])
        super().setup()

    def log_message(self, format, *args):
        # Default request logging includes the signed query string.
        pass

    def send_error(self, code, message=None, explain=None):
        self.respond(code)

    def respond(self, status):
        self.close_connection = True
        if status == 200:
            body = json.dumps({"respCode": 0, "respMsg": "ok", "result_code": "1",
                               "result_desc": "Success", "timestamp": int(time.time())}).encode()
        else:
            body = b'{"respCode":-1,"respMsg":"Request rejected"}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def read_payload(self):
        if self.headers.get_all("Transfer-Encoding"):
            raise Rejection(400)
        lengths = self.headers.get_all("Content-Length", [])
        if not lengths:
            raise Rejection(411)
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0]):
            raise Rejection(400)
        length = lengths[0].lstrip("0")
        if not length:
            raise Rejection(400)

        encodings = self.headers.get_all("Content-Encoding", [])
        encoding = encodings[0].strip().lower() if encodings else "identity"
        if len(encodings) > 1 or encoding not in {"gzip", "identity"}:
            raise Rejection(415)
        media = self.headers.get_all("Content-Type", [])
        if len(media) > 1 or (media and media[0].partition(";")[0].strip().lower() not in MEDIA_TYPES):
            raise Rejection(415)
        max_uncompressed = self.server.limits["max_uncompressed_bytes"]
        limit = self.server.limits["max_compressed_bytes"] if encoding == "gzip" else max_uncompressed
        if len(length) > len(str(limit)) or int(length) > limit:
            raise Rejection(413)
        count = int(length)
        body = self.rfile.read(count)
        if len(body) != count:
            raise Rejection(400)
        if encoding == "identity":
            return body, None
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
                payload = stream.read(max_uncompressed + 1)
        except (EOFError, OSError, zlib.error):
            raise Rejection(400) from None
        if len(payload) > max_uncompressed:
            raise Rejection(413)
        return payload, body

    def do_POST(self):
        try:
            feed = authenticate(self.path, self.server.credentials, self.server.endpoint,
                                self.server.limits["clock_skew_seconds"])
            payload, compressed = self.read_payload()
            validate_payload(payload)
            archive(self.server.spool, feed, payload, compressed, self.server.limits)
        except Rejection as error:
            status = error.status
        except TimeoutError:
            status = 408
        except ConnectionError:
            return
        except OSError:
            print("receiver: spool operation failed", file=sys.stderr)
            status = 503
        else:
            status = 200
        try:
            self.respond(status)
        except (ConnectionError, TimeoutError):
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--profile")
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--credentials", type=Path)
    parser.add_argument("--spool", type=Path)
    args = parser.parse_args()
    config = load_config(args.config)
    receiver = config["receiver"]
    name = args.profile or receiver["profile"]
    if name == 'limits' or not isinstance(profile := receiver.get(name), dict):
        parser.error(f'Unknown receiver profile {name!r}.')
    host = args.host or profile["host"]
    port = profile["port"] if args.port is None else args.port
    spool = args.spool or Path(config["paths"][profile["spool_key"]])
    try:
        if not ipaddress.ip_address(host).is_loopback:
            raise ValueError
    except ValueError:
        parser.error("receiver host must be a loopback address")
    try:
        credentials = load_credentials(args.credentials or Path(profile["credentials"]))
    except (OSError, ValueError):
        parser.error("cannot load receiver credentials")
    try:
        if not spool.is_dir():
            parser.error("receiver spool directory must already exist")
        with ReceiverServer((host, port), credentials, spool, profile["path"], receiver["limits"]) as server:
            server.serve_forever()
    except OSError:
        parser.exit(1, "receiver: server failed\n")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
