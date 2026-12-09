import time
from hashlib import sha256
import multiprocessing as mp
from multiprocessing.sharedctypes import Synchronized
from multiprocessing.synchronize import Lock, Event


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


def sha256_hash_str(to_hash: str) -> str:
    return sha256(to_hash.encode("utf-8")).hexdigest()


def brute_force_password(
        start_number: int,
        end_number: int,
        counter: Synchronized,
        lock: Lock,
        stop_event: Event
) -> None:
    for number in range(start_number, end_number):
        if number % 1000 == 0:
            if stop_event.is_set():
                break
        number = str(number).zfill(8)
        if sha256_hash_str(str(number)) in PASSWORDS_TO_BRUTE_FORCE:
            print(number)
            with lock:
                counter.value += 1
                if counter.value == 10:
                    stop_event.set()


if __name__ == "__main__":
    start_time = time.perf_counter()
    stop_event = mp.Event()
    counter = mp.Value("i", 0)
    lock = mp.Lock()
    start = 0
    end = 100_000_000
    num_processes = mp.cpu_count()
    chunk_size = (end - start + num_processes - 1) // num_processes
    processes = []
    for i in range(num_processes):
        chunk_start = start + i * chunk_size
        chunk_end = min(chunk_start + chunk_size, end)
        if chunk_start >= end:
            break
        process = mp.Process(
            target=brute_force_password,
            args=(chunk_start, chunk_end, counter, lock, stop_event)
        )
        processes.append(process)
        process.start()

    for process in processes:
        process.join()
    end_time = time.perf_counter()

    print("Elapsed:", end_time - start_time)
