
import os
import re
import time
import argparse
import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from recovery_config import ROOT
BOUNDARY = "9B89A7DEB24B8B0B"

def event(name, **fields):
    print("[EVENT] " + json.dumps({
        "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "event": name, **fields,
    }, separators=(",", ":")), flush=True)


def uncovered_ranges(size, ranges):
    """Complement of requested bytes; this is not proof of client verification."""
    cursor = 0
    omitted = []
    for start, end in sorted(ranges):
        if start > cursor:
            omitted.append((cursor, start - 1))
        cursor = max(cursor, end + 1)
    if cursor < size:
        omitted.append((cursor, size - 1))
    return omitted


class RecoveryServer(ThreadingHTTPServer):
    def __init__(self, address, speed=36):
        self.speed = speed
        self.rate = speed * 1_000_000 / 8
        self.previous_ranges = {}
        self.history_lock = threading.Lock()
        super().__init__(address, RecoveryHandler)


class RecoveryHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "RecoveryCache/1.0"
    sys_version = ""

    def do_GET(self):
        self.serve_file(False)

    def do_HEAD(self):
        self.serve_file(True)

    def serve_file(self, head_only):
        self.close_connection = True
        request_id = uuid.uuid4().hex[:12]
        peer = f"{self.client_address[0]}:{self.client_address[1]}"

        path = urlsplit(self.path).path
        file = (ROOT / path.lstrip("/")).resolve()

        if (
            not file.is_relative_to(ROOT)
            or not file.is_file()
            or file.name not in (
                "BaseSystem.dmg",
                "BaseSystem.chunklist"
            )
        ):
            self.send_error(404)
            return

        size = file.stat().st_size
        ranges = []
        range_header = self.headers.get("Range")
        print(f"[RAW RANGE] {range_header}", flush=True)

        print(f"[FILE] {file.name}")
        print(f"[SIZE] {size:,} bytes")

        if range_header:
            try:
                if not range_header.startswith("bytes="):
                    raise ValueError()

                for item in range_header[6:].split(","):
                    match = re.fullmatch(
                        r"(\d+)-(\d+)", item.strip()
                    )

                    if not match:
                        raise ValueError()

                    start, end = map(int, match.groups())

                    if not 0 <= start <= end < size:
                        raise ValueError()

                    ranges.append((start, end))

                if len(ranges) > 256:
                    raise ValueError()

            except ValueError:
                self.send_response(416)
                self.send_header(
                    "Content-Range", f"bytes */{size}"
                )
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return

        multipart = len(ranges) > 1

        self.send_response(206 if ranges else 200)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Connection", "close")
        self.send_header(
            "X-Apple-MS-Content-Length", str(size)
        )
        self.send_header(
            "X-iCloud-Content-Length", str(size)
        )
        self.send_header("Cache-Control", "max-age=0, no-cache")

        if multipart:
            self.send_header(
                "Content-Type",
                f"multipart/byteranges; boundary={BOUNDARY}"
            )

        elif ranges:
            start, end = ranges[0]
            self.send_header(
                "Content-Type", "application/octet-stream"
            )
            self.send_header(
                "Content-Range",
                f"bytes {start}-{end}/{size}"
            )
            self.send_header(
                "Content-Length", str(end - start + 1)
            )

        else:
            self.send_header(
                "Content-Type",
                "text/plain" if file.suffix == ".chunklist"
                else "application/octet-stream"
            )
            self.send_header("Content-Length", str(size))
            ranges = [(0, size - 1)]

        self.end_headers()

        if head_only:
            return

        total = sum(end - start + 1 for start, end in ranges)
        omitted = uncovered_ranges(size, ranges)
        key = (self.client_address[0], str(file))
        with self.server.history_lock:
            previous = self.server.previous_ranges.get(key)
            self.server.previous_ranges[key] = tuple(ranges)
        event("request", request_id=request_id, peer=peer, file=file.name,
              requested_ranges=ranges, requested_bytes=total,
              not_requested_ranges=omitted,
              not_requested_bytes=sum(b-a+1 for a,b in omitted),
              removed_since_previous=sorted(set(previous)-set(ranges)) if previous is not None else None,
              added_since_previous=sorted(set(ranges)-set(previous)) if previous is not None else None)
        sent = 0
        completed_parts = 0
        started = time.monotonic()
        last_report = started

        print(f"[RANGES] {len(ranges)}")
        print(f"[LIMIT] {self.server.speed} Mbps", flush=True)

        try:
            with file.open("rb") as f:
                for index, (start, end) in enumerate(ranges):

                    if multipart:
                        header = (
                            f"\r\n--{BOUNDARY}\r\n"
                            "Content-Type: application/octet-stream\r\n"
                            f"Content-Range: bytes {start}-{end}/{size}\r\n"
                            "\r\n"
                        )
                        self.wfile.write(header.encode("ascii"))

                    f.seek(start)
                    remaining = end - start + 1

                    while remaining:
                        data = f.read(min(65536, remaining))

                        if not data:
                            raise IOError("Unexpected end of file")

                        self.wfile.write(data)

                        sent += len(data)
                        remaining -= len(data)

                        elapsed = time.monotonic() - started

                        if self.server.rate > 0:
                            delay = sent / self.server.rate - elapsed
                            if delay > 0:
                                time.sleep(delay)

                        now = time.monotonic()

                        if now - last_report >= 1:
                            speed = sent * 8 / max(
                                now - started, 0.001
                            ) / 1_000_000

                            print(
                                f"[TRANSFER] "
                                f"{sent / 1e6:.2f}/{total / 1e6:.2f} MB | "
                                f"{sent / total * 100:.2f}% | "
                                f"{speed:.2f} Mbps | "
                                f"Block {index + 1}/{len(ranges)}",
                                flush=True
                            )
                            event("progress", request_id=request_id, peer=peer,
                                  socket_written_payload=sent, requested_bytes=total,
                                  part=index+1, current_file_offset=end-remaining+1,
                                  elapsed_seconds=round(now-started, 3))
                            last_report = now

                    completed_parts += 1
                    event("part_written", request_id=request_id, peer=peer,
                          start=start, end=end, socket_written_payload=sent)

                if multipart:
                    self.wfile.write(
                        f"\r\n--{BOUNDARY}--\r\n".encode("ascii")
                    )

                self.wfile.flush()

            print(f"\n[COMPLETE] {sent:,} bytes")
            event("complete_written", request_id=request_id, peer=peer,
                  socket_written_payload=sent, requested_bytes=total,
                  completed_parts=completed_parts)

        except (BrokenPipeError, ConnectionResetError, OSError) as e:
            print(f"\n[DISCONNECTED] {e}")
            print(f"[SENT] {sent:,}/{total:,} bytes")
            event("disconnected", request_id=request_id, peer=peer,
                  error=type(e).__name__, errno=e.errno, message=str(e),
                  socket_written_payload=sent, requested_bytes=total,
                  completed_parts=completed_parts)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--speed", type=float, default=36)
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--bind", default="10.42.0.1")
    args = parser.parse_args()
    server = RecoveryServer((args.bind, args.port), args.speed)
    print("=== LOCAL APPLE RECOVERY SERVER ===", flush=True)
    event("server_start", address=args.bind, port=server.server_port,
          root=str(ROOT), speed_mbps=args.speed)
    print("Waiting for MacBook...\n", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        event("manual_stop")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
