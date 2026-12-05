import hashlib
from pathlib import Path

BLOCK_SIZE = 65536


def sha256_file(path: Path, block_size: int = BLOCK_SIZE) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            block = handle.read(block_size)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()
