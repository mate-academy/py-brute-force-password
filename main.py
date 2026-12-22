from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from hashlib import sha256
import os

PASSWORDS_TO_BRUTE_FORCE = [
    "b4061a4bcfe1a2cbf78286f3fab2fb578266d1bd16c414c650c5ac04dfc696e1",
    "cf0b0cfc90d8b4be14e00114827494ed5522e9aa1c7e6960515b58626cad0b44",
    "e34efeb4b9538a949655b788dcb517f4a82e997e9e95271ecd392ac073fe216d",
    "c15f56a2a392c950524f499093b78266427d21291b7d7f9d94a09b4e41d65628",
    "4cd1a028a60f85a1b94f918adb7fb528d7429111c52bb2aa2874ed054a5584dd",
    "40900aa1d900bee58178ae4a738c6952cb7b3467ce9fde0c3efa30a3bde1b5e2",
    "5e6bc66ee1d2af7eb3aad546e9c0f79ab4b4ffb04a1bc425a80e6a4b0f055c2e",
    "1273682fa19625ccedbe2de2817ba54dbb7894b7cefb08578826efad492f51c9",
    "7e8f0ada0a03cbee48a0883d549967647b3fca6efeb0a149242f19e4b68d53d6",
    "e5f3ff26aa8075ce7513552a9af1882b4fbc2a47a3525000f6eb887ab9622207",
]

TOTAL_COMBINATIONS = 100_000_000
CHUNK_SIZE = 500_000


def sha256_hash_str(to_hash: str) -> str:
    return sha256(to_hash.encode("utf-8")).hexdigest()


def crack_chunk(
    args: tuple[int, int, frozenset[str]],
) -> list[tuple[str, str]]:
    start, end, targets = args
    found: list[tuple[str, str]] = []

    for number in range(start, end):
        candidate = f"{number:08d}"
        digest = sha256_hash_str(candidate)
        if digest in targets:
            found.append((digest, candidate))

    return found


def find_passwords(
    hashes: list[str],
    workers: int | None = None,
) -> dict[str, str]:
    remaining = frozenset(hashes)
    target_count = len(remaining)
    results: dict[str, str] = {}

    ranges = iter(
        (start, min(start + CHUNK_SIZE, TOTAL_COMBINATIONS))
        for start in range(0, TOTAL_COMBINATIONS, CHUNK_SIZE)
    )

    max_workers = workers or os.cpu_count() or 4
    max_in_flight = max_workers
    pending = set()

    executor = ProcessPoolExecutor(max_workers=max_workers)
    try:
        for start, end in ranges:
            if len(pending) >= max_in_flight:
                break
            pending.add(executor.submit(crack_chunk, (start, end, remaining)))

        while pending:
            done, pending = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                for digest, password in future.result():
                    results[digest] = password

            remaining = frozenset(
                digest for digest in remaining if digest not in results
            )
            if not remaining or len(results) == target_count:
                break

            while len(pending) < max_in_flight:
                next_range = next(ranges, None)
                if next_range is None:
                    break
                start, end = next_range
                pending.add(
                    executor.submit(crack_chunk, (start, end, remaining))
                )
    finally:
        executor.shutdown(wait=True, cancel_futures=True)

    return results


def main() -> None:
    cracked = find_passwords(PASSWORDS_TO_BRUTE_FORCE)

    for digest in PASSWORDS_TO_BRUTE_FORCE:
        password = cracked.get(digest, "NOT FOUND")
        print(f"{digest}: {password}")

    print(f"Found {len(cracked)} / {len(PASSWORDS_TO_BRUTE_FORCE)}")


if __name__ == "__main__":
    main()
