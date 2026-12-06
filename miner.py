import socket
import json
import time
import multiprocessing
import sys
import ctypes
import os

# IP-адрес удаленной ноды (можно передать аргументом: python3 miner.py 145.243.0.4)
NODE_HOST = sys.argv[1] if len(sys.argv) > 1 else "145.243.0.4"
PORT = 65535
MY_WALLET = "DRK8n7uwbVHs93yDpakqqPfHF9Sd3nEL9"
WORKER_NAME = "Drake_MultiCore"
NUM_CORES = 6

lib_name = "miner.dll" if os.name == "nt" else "libminer.so"
lib_path = os.path.abspath(f"./{lib_name}")
miner_lib = ctypes.CDLL(lib_path)

miner_lib.run_hash_worker.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_longlong,
    ctypes.c_longlong
]
miner_lib.run_hash_worker.restype = ctypes.c_longlong


def hash_worker(static_string, target_hex, start_nonce, step, shared_result):
    found_nonce = miner_lib.run_hash_worker(
        static_string.encode('utf-8'),
        target_hex.encode('utf-8'),
        start_nonce,
        step
    )
    shared_result.value = found_nonce


def start_mining():
    while True:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(10.0)
        try:
            print(f"[*] Подключение к пулу {NODE_HOST}:{PORT}...")
            s.connect((NODE_HOST, PORT))
            s.sendall(f"{MY_WALLET}.{WORKER_NAME}\n".encode('utf-8'))
            s.setblocking(False)
            print(f"[*] Воркер [{WORKER_NAME}] подключен к {NODE_HOST}:{PORT} ({NUM_CORES} ядер).")
        except Exception as e:
            print(f"[!] Нода {NODE_HOST}:{PORT} недоступна ({e}). Повтор через 3 сек...")
            time.sleep(3)
            continue

        buffer = ""
        current_height = None
        current_last_hash = None
        current_static_string = None
        processes = []
        shared_result = multiprocessing.Value('q', -1)
        last_keepalive = time.time()

        while True:
            try:
                # 1. Читаем задания и пуш-уведомления о новых блоках от пула (65535)
                try:
                    chunk = s.recv(4096).decode('utf-8')
                    if not chunk:
                        print("[!] Пул закрыл соединение.")
                        break
                    buffer += chunk
                    last_keepalive = time.time()
                except BlockingIOError:
                    pass

                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line_str = line.strip()
                    if not line_str:
                        continue

                    if line_str.startswith(("SUCCESS", "INVALID", "STALE")):
                        print(f"[ПУЛ] Ответ на решение: {line_str}")
                        if line_str.startswith(("STALE", "INVALID")):
                            s.sendall((json.dumps({"type": "GET_FRESH_JOB"}) + "\n").encode('utf-8'))
                        continue

                    job = json.loads(line_str)
                    height = job['block_height']
                    last_hash = job.get('last_hash', '')
                    target_hex = job['target']
                    diff_val = job.get('difficulty', 1.0)
                    static_string = job['raw_string']

                    if height != current_height or last_hash != current_last_hash or static_string != current_static_string:
                        if processes:
                            for p in processes:
                                p.terminate()
                            processes = []

                        shared_result.value = -1
                        current_height = height
                        current_last_hash = last_hash
                        current_static_string = static_string
                        print(f"\n[*] Сборка БЛОКА #{height} от {NODE_HOST} (Сложность: {diff_val:.2f}). Запуск {NUM_CORES} потоков...")

                        for core_id in range(NUM_CORES):
                            p = multiprocessing.Process(
                                target=hash_worker,
                                args=(static_string, target_hex, core_id, NUM_CORES, shared_result)
                            )
                            p.daemon = True
                            processes.append(p)
                            p.start()

                # 2. Проверяем найденное C++ ядром решение
                if processes and shared_result.value != -1:
                    found_nonce = shared_result.value
                    shared_result.value = -1

                    for p in processes:
                        p.terminate()
                    processes = []

                    print(f"[+] Solution found! Отправка Nonce: {found_nonce} на {NODE_HOST}")
                    sys.stdout.flush()

                    solution = {'nonce': found_nonce, 'block_height': current_height}
                    s.sendall((json.dumps(solution) + "\n").encode('utf-8'))

                # 3. Проверка разрыва связи (если 45 сек тишина — запрашиваем свежее задание)
                if time.time() - last_keepalive > 45.0:
                    s.sendall((json.dumps({"type": "GET_FRESH_JOB"}) + "\n").encode('utf-8'))
                    last_keepalive = time.time()

                time.sleep(0.01)

            except Exception as main_e:
                print(f"[!] Ошибка связи с пулом: {main_e}")
                break

        for p in processes:
            p.terminate()
        s.close()
        time.sleep(2)


if __name__ == "__main__":
    multiprocessing.freeze_support()
    try:
        start_mining()
    except KeyboardInterrupt:
        print("\n[!] Майнинг остановлен.")
        sys.exit(0)
