from concurrent.futures import ProcessPoolExecutor, as_completed
from hashlib import sha256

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
CHUNK_SIZE = 2_000_000


def sha256_hash_str(to_hash: str) -> str:
    return sha256(to_hash.encode("utf-8")).hexdigest()


def crack_chunk(
    args: tuple[int, int, frozenset[str]],
) -> list[tuple[str, str]]:
    start, end, targets = args
    found: list[tuple[str, str]] = []
    hash_fn = sha256

    for number in range(start, end):
        candidate = f"{number:08d}"
        digest = hash_fn(candidate.encode("ascii")).hexdigest()
        if digest in targets:
            found.append((digest, candidate))

    return found


def find_passwords(
    hashes: list[str],
    workers: int | None = None,
) -> dict[str, str]:
    target_set = frozenset(hashes)
    target_count = len(target_set)
    results: dict[str, str] = {}

    chunks = [
        (start, min(start + CHUNK_SIZE, TOTAL_COMBINATIONS), target_set)
        for start in range(0, TOTAL_COMBINATIONS, CHUNK_SIZE)
    ]

    executor = ProcessPoolExecutor(max_workers=workers)
    futures = [executor.submit(crack_chunk, chunk) for chunk in chunks]

    try:
        for future in as_completed(futures):
            for digest, password in future.result():
                results[digest] = password

            if len(results) == target_count:
                break
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    return results


def main() -> None:
    cracked = find_passwords(PASSWORDS_TO_BRUTE_FORCE)

    for digest in PASSWORDS_TO_BRUTE_FORCE:
        password = cracked.get(digest, "NOT FOUND")
        print(f"{digest}: {password}")

    print(f"Found {len(cracked)} / {len(PASSWORDS_TO_BRUTE_FORCE)}")


if __name__ == "__main__":
    main()
