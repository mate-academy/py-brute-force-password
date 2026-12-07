import time
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from itertools import product, islice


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
hashes = set(PASSWORDS_TO_BRUTE_FORCE)


def sha256_hash_str(to_hash: str) -> str:
    return sha256(to_hash.encode("utf-8")).hexdigest()


def process_chunk(
    chunk: list[tuple[str, ...]],
    test_hashes: set[str],
) -> list[str]:
    answer = []

    for combination in chunk:
        password = "".join(combination)
        result = sha256_hash_str(password)

        if result in test_hashes:
            answer.append(password)

    return answer



def brute_force_password() -> list[str]:
    element = "0123456789"
    answer = []
    combinations = product(element, repeat=8)
    chunk_size = 10000
    workers = 7
    with ProcessPoolExecutor(max_workers=workers) as executor:
        while True:
            futures = []
            for _ in range(workers):
                chunk = list(islice(combinations, chunk_size))

                if not chunk:
                    break

                future = executor.submit(process_chunk, chunk, hashes)
                futures.append(future)
            if not futures:
                break
            for future in futures:
                result = future.result()
                answer.extend(result)

    return answer


if __name__ == "__main__":
    start_time = time.perf_counter()

    results = brute_force_password()

    print(results)
    print("Found:", len(results))
    print("Elapsed:", time.perf_counter() - start_time)

    assert len(results) == 10
