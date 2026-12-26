"""Bounded, reversible synthetic receipt transport via the public job log.

No artifact upload, external request, secret or source modification.
Recover only from a complete raw job log from the identified run.
"""
import base64
import hashlib
import re
import sys
from pathlib import Path

CAP = 16 * 1024 * 1024
LOG_CAP = 64 * 1024 * 1024
CHUNK = 3072
HEADER = b"FSL_SW1_BEGIN"
ROW = b"FSL_SW1_CHUNK"
FOOTER = b"FSL_SW1_END"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest().encode("ascii")


def emit(path):
    require(path.is_file() and not path.is_symlink(), "receipt not a regular file")
    require(0 < path.stat().st_size <= CAP, "receipt exceeds log transport budget")
    data = path.read_bytes()
    require(0 < len(data) <= CAP, "receipt size")
    digest = sha(data)
    count = (len(data) + CHUNK - 1) // CHUNK
    out = sys.stdout.buffer
    out.write(b"%s %d %d %s\n" % (HEADER, len(data), count, digest))
    for i in range(count):
        chunk = data[i * CHUNK:(i + 1) * CHUNK]
        out.write(b"%s %d %s\n" % (ROW, i, base64.b64encode(chunk)))
    out.write(b"%s %s\n" % (FOOTER, digest))
    out.flush()


def recover(log, target):
    require(log.is_file() and not log.is_symlink() and log.stat().st_size <= LOG_CAP, "raw log budget")
    data = bytearray()
    digest = None
    size = count = index = None
    done = False
    with log.open("rb") as stream:
        read_bytes = 0
        while True:
            line = stream.readline(LOG_CAP + 1)
            if not line:
                break
            read_bytes += len(line)
            require(read_bytes <= LOG_CAP, "raw log grew")
            line = line.rstrip(b"\r\n")
            # GitHub may prefix each line with a UTC timestamp.
            line = re.sub(rb"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z ", b"", line)
            if not line.startswith(b"FSL_SW1_"):
                continue
            fields = line.split(b" ")
            require(not done, "duplicate or extra transport records")
            if fields[0] == HEADER:
                require(digest is None and len(fields) == 4, "header count")
                require(re.fullmatch(rb"[1-9][0-9]{0,7}", fields[1]) and re.fullmatch(rb"[1-9][0-9]{0,6}", fields[2]), "header numbers")
                size, count = int(fields[1]), int(fields[2])
                digest = fields[3]
                require(0 < size <= CAP and count == (size + CHUNK - 1) // CHUNK and re.fullmatch(rb"[0-9a-f]{64}", digest), "header budget")
                index = 0
            elif fields[0] == ROW:
                require(digest is not None and len(fields) == 3 and index < count, "chunk without header or extra")
                require(fields[1] == str(index).encode() and len(fields[2]) <= 4 * ((CHUNK + 2) // 3), "chunk identity or budget")
                chunk = base64.b64decode(fields[2], validate=True)
                require(base64.b64encode(chunk) == fields[2], "noncanonical Base64")
                require(len(chunk) == min(CHUNK, size - len(data)), "chunk length")
                data.extend(chunk)
                index += 1
            elif fields[0] == FOOTER:
                require(digest is not None and len(fields) == 2 and fields[1] == digest, "footer mismatch")
                require(index == count and len(data) == size and sha(data) == digest, "incomplete or altered receipt")
                done = True
            else:
                raise ValueError("unknown transport record")
    require(done, "missing footer")
    with target.open("xb") as stream:
        stream.write(data)
    print("Recovered synthetic receipt SHA-256", digest.decode())


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "emit":
        emit(Path(sys.argv[2]))
    elif len(sys.argv) == 4 and sys.argv[1] == "recover":
        recover(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        raise SystemExit("Usage: receipt_log.py emit RECEIPT | recover RAW_JOB_LOG NEW_RECEIPT")


if __name__ == "__main__":
    main()
