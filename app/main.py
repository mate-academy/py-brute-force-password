import time
from hashlib import sha256
from multiprocessing import Pool, cpu_count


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

# Kod ma zawsze 8 cyfr, więc kandydatów jest 10 ** 8 = 100 milionów
PASSWORD_LENGTH = 8
TOTAL_VARIANTS = 10 ** PASSWORD_LENGTH

# Zbiór daje sprawdzenie "czy trafiony" w czasie stałym, a nie liniowym
TARGET_HASHES = set(PASSWORDS_TO_BRUTE_FORCE)


def sha256_hash_str(to_hash: str) -> str:
    return sha256(to_hash.encode("utf-8")).hexdigest()


def check_range(bounds: tuple[int, int]) -> dict[str, str]:
    start, end = bounds
    found: dict[str, str] = {}
    for number in range(start, end):
        password = f"{number:0{PASSWORD_LENGTH}d}"
        hashed = sha256_hash_str(password)
        if hashed in TARGET_HASHES:
            found[hashed] = password
    return found


def split_into_ranges(parts: int) -> list[tuple[int, int]]:
    chunk = TOTAL_VARIANTS // parts
    ranges = []
    for index in range(parts):
        start = index * chunk
        end = TOTAL_VARIANTS if index == parts - 1 else start + chunk
        ranges.append((start, end))
    return ranges


def brute_force_password() -> None:
    workers = cpu_count()
    passwords_by_hash: dict[str, str] = {}
    with Pool(workers) as pool:
        for found in pool.imap_unordered(
            check_range, split_into_ranges(workers)
        ):
            passwords_by_hash.update(found)

    for target_hash in PASSWORDS_TO_BRUTE_FORCE:
        print(passwords_by_hash[target_hash])


if __name__ == "__main__":
    start_time = time.perf_counter()
    brute_force_password()
    end_time = time.perf_counter()

    print("Elapsed:", end_time - start_time)
