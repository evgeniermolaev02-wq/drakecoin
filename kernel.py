from srv_p2p import p2p_init
from srv_network import network_init
from srv_bots import bots_init_direct
import drake_crypto as dc
import sqlite3
import socket
import json
import hashlib
import threading
import time
import random
import sys
import signal

PORT = 50001
DB_PATH = "drake.db"

UNITS_PER_DRK = 10000
BLOCK_REWARD_UNITS = 45 * UNITS_PER_DRK
ZERO_BLIND_HEX = "00" * 32

TARGET_BLOCK_TIME = 10.0
RETARGET_INTERVAL = 10
MIN_DIFFICULTY = 0.25
MAX_DIFFICULTY = 100000.0
BASE_TARGET = 0x000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF


def diff_to_target_int(difficulty):
    diff = max(0.01, float(difficulty))
    return min(BASE_TARGET * 16, int(BASE_TARGET / diff))


def verify_block_pow(index, timestamp, merkle_root, previous_hash, miner, nonce, difficulty):
    static_str = json.dumps({
        'index': index,
        'timestamp': timestamp,
        'merkle_root': merkle_root,
        'previous_hash': previous_hash,
        'miner': miner
    }, sort_keys=True, separators=(',', ':'))
    block_string = f"{static_str}{nonce}".encode('utf-8')
    hash_int = int.from_bytes(hashlib.sha256(block_string).digest(), 'big')
    return hash_int <= diff_to_target_int(difficulty)


def recv_full_json(conn):
    conn.settimeout(3.0)
    chunks = []
    total_bytes = 0
    while True:
        chunk = conn.recv(16384)
        if not chunk:
            break
        chunks.append(chunk)
        total_bytes += len(chunk)
        if total_bytes > 2 * 1024 * 1024:
            return None
        if len(chunk) < 16384:
            try:
                return json.loads(b"".join(chunks).decode("utf-8"))
            except json.JSONDecodeError:
                continue
    return json.loads(b"".join(chunks).decode("utf-8")) if chunks else None


class MonolithicKernel:
    def __init__(self):
        self.db = sqlite3.connect(DB_PATH, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL;")
        self.db.execute("PRAGMA synchronous=NORMAL;")
        self._init_tables()

        self.chain = []
        self.mempool = []
        self.tx_hash_cache = {}
        self.utxo_pool = {}
        self.spent_key_images = set()
        self.pending_key_images = set()

        self.difficulty = 3.6
        self.lock = threading.Lock()
        self.load_chain()
        self.load_mempool()

    def _init_tables(self):
        with self.db:
            self.db.execute("""
                CREATE TABLE IF NOT EXISTS blocks (
                    idx INTEGER PRIMARY KEY,
                    timestamp REAL,
                    merkle_root TEXT,
                    transactions TEXT,
                    miner TEXT,
                    nonce INTEGER,
                    previous_hash TEXT,
                    genesis_decoys TEXT
                )
            """)
            self.db.execute("""
                CREATE TABLE IF NOT EXISTS mempool (
                    tx_id TEXT PRIMARY KEY,
                    tx_json TEXT
                )
            """)

    def save_block_to_db(self, block):
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO blocks (idx, timestamp, merkle_root, transactions, miner, nonce, previous_hash, genesis_decoys) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    block['index'],
                    block['timestamp'],
                    block.get('merkle_root', '0' * 64),
                    json.dumps(block.get('transactions', []), separators=(',', ':'), ensure_ascii=False),
                    block.get('miner', 'unknown'),
                    block['nonce'],
                    block['previous_hash'],
                    json.dumps(block.get('genesis_decoys'), separators=(',', ':')) if 'genesis_decoys' in block else None
                )
            )

    def load_chain(self):
        cur = self.db.execute("SELECT idx, timestamp, merkle_root, transactions, miner, nonce, previous_hash, genesis_decoys FROM blocks ORDER BY idx ASC")
        rows = cur.fetchall()
        if rows:
            for r in rows:
                blk = {
                    'index': r[0], 'timestamp': r[1], 'merkle_root': r[2],
                    'transactions': json.loads(r[3]), 'miner': r[4],
                    'nonce': r[5], 'previous_hash': r[6]
                }
                if r[7]:
                    blk['genesis_decoys'] = json.loads(r[7])
                self.chain.append(blk)

            for block in self.chain[1:]:
                self.apply_txs(block.get('transactions', []), silent=True)
            self.recalculate_difficulty(silent=True)
            print(f"[SQLITE] База загружена из {DB_PATH}. Блоков: {len(self.chain)} | Приватных UTXO: {len(self.utxo_pool)} | Сложность: {self.difficulty}")
        else:
            self.create_genesis()

    def create_genesis(self):
        genesis_outputs = []
        for i in range(12):
            seed_pk = hashlib.sha256(f"DRAKE_GENESIS_PK_{i}".encode()).hexdigest()
            seed_tx = hashlib.sha256(f"DRAKE_GENESIS_TX_{i}".encode()).hexdigest()
            seed_cm = hashlib.sha256(f"DRAKE_GENESIS_CM_{i}".encode()).hexdigest()
            st_pk = dc.create_commitment(0, seed_pk)
            tx_pub = dc.create_commitment(0, seed_tx)
            commit = dc.create_commitment(1000000, seed_cm)
            genesis_outputs.append({'stealth_pk': st_pk, 'tx_pub': tx_pub, 'commitment': commit})
            self.utxo_pool[st_pk] = {'commitment': commit, 'tx_pub': tx_pub}

        gen_block = {
            'index': 1,
            'timestamp': 1794083561.0,
            'merkle_root': "0" * 64,
            'transactions': [],
            'miner': "GENESIS",
            'genesis_decoys': genesis_outputs,
            'nonce': 100,
            'previous_hash': "0" * 64
        }
        self.chain.append(gen_block)
        self.save_block_to_db(gen_block)
        print("[SQLITE] Детерминированный приватный генезис-блок записан в drake.db.")

    def load_mempool(self):
        cur = self.db.execute("SELECT tx_json FROM mempool")
        for (tx_str,) in cur.fetchall():
            tx = json.loads(tx_str)
            self.mempool.append(tx)
            self._cache_tx_hash(tx)
            if 'key_image' in tx:
                self.pending_key_images.add(tx['key_image'])
        if self.mempool:
            print(f"[SQLITE MEMPOOL] Восстановлено транзакций: {len(self.mempool)}")

    def _cache_tx_hash(self, tx):
        tx_id = tx.get('tx_id')
        if tx_id and tx_id not in self.tx_hash_cache:
            tx_bytes = json.dumps(tx, sort_keys=True, separators=(',', ':')).encode('utf-8')
            self.tx_hash_cache[tx_id] = hashlib.sha256(tx_bytes).digest()
        elif not tx_id:
            tx_bytes = json.dumps(tx, sort_keys=True, separators=(',', ':')).encode('utf-8')
            return hashlib.sha256(tx_bytes).digest()
        return self.tx_hash_cache[tx_id]

    def get_merkle_root(self, txs):
        if not txs:
            return "0" * 64
        hashes = [self._cache_tx_hash(tx) for tx in txs]
        while len(hashes) > 1:
            if len(hashes) % 2 != 0:
                hashes.append(hashes[-1])
            next_level = []
            for i in range(0, len(hashes), 2):
                next_level.append(hashlib.sha256(hashes[i] + hashes[i + 1]).digest())
            hashes = next_level
        return hashes[0].hex()

    def recalculate_difficulty(self, silent=False):
        chain_len = len(self.chain)
        if chain_len <= RETARGET_INTERVAL:
            return
        if (chain_len - 1) % RETARGET_INTERVAL == 0 or silent:
            start_idx = max(1, chain_len - RETARGET_INTERVAL)
            time_taken = self.chain[-1]['timestamp'] - self.chain[start_idx]['timestamp']
            blocks_count = chain_len - 1 - start_idx
            if blocks_count <= 0 or time_taken <= 0:
                return
            expected_time = blocks_count * TARGET_BLOCK_TIME
            ratio = max(0.5, min(2.0, expected_time / time_taken))
            old_diff = self.difficulty
            self.difficulty = round(max(MIN_DIFFICULTY, min(MAX_DIFFICULTY, self.difficulty * ratio)), 4)
            if not silent and abs(self.difficulty - old_diff) >= 0.01:
                avg_time = time_taken / blocks_count
                print(f"\n[RETARGET] Среднее время блока: {avg_time:.2f}с (цель {TARGET_BLOCK_TIME}с). Сложность: {old_diff:.2f} -> {self.difficulty:.2f}\n")

    def get_decoys(self, count=4, exclude_pk=None):
        with self.lock:
            candidates = [pk for pk in self.utxo_pool.keys() if pk != exclude_pk]
            if len(candidates) <= count:
                return candidates
            return random.sample(candidates, count)

    def verify_coinbase_tx(self, cb_tx, expected_total_units):
        """Проверяет наградную транзакцию: майнер получает 45 DRK, пул получает комиссии"""
        try:
            if cb_tx.get('type') != 'COINBASE_TX':
                return False, "Первая транзакция в блоке должна быть COINBASE_TX"
            outputs = cb_tx.get('outputs', [])
            if not outputs or len(outputs) > 2:
                return False, "Некорректное количество выходов в COINBASE_TX"

            sum_units = 0
            for out in outputs:
                units = int(out.get('amount_units', 0))
                if units <= 0:
                    return False, "Нулевая или отрицательная награда в COINBASE_TX"
                # Проверяем, что commitment соответствует заявленной сумме с нулевым blinding
                expected_cm = dc.create_commitment(units, ZERO_BLIND_HEX)
                if out.get('commitment') != expected_cm:
                    return False, "Commitment в COINBASE_TX не совпадает с суммой награды"
                sum_units += units

            if sum_units != expected_total_units:
                return False, f"Эмиссия {sum_units} != допустимой {expected_total_units}"
            return True, "OK"
        except Exception as e:
            return False, str(e)

    def verify_tx_crypto(self, tx, extra_utxos=None):
        try:
            ki = tx['key_image']
            ring = tx['ring']
            pseudo_out = tx['pseudo_out']
            c0 = tx['c0']
            s_p = tx['s_p']
            s_z = tx['s_z']
            outputs = tx['outputs']
            fee_units = int(tx.get('fee_units', 0))

            if fee_units < 0:
                return False, "Отрицательная комиссия"
            if ki in self.spent_key_images:
                return False, "Двойная трата (Key Image уже в блокчейне)"
            if len(set(ring)) != len(ring) or len(ring) < 2:
                return False, "Некорректный размер или дубликаты в кольце"

            ring_commits = []
            for pk in ring:
                if pk in self.utxo_pool:
                    ring_commits.append(self.utxo_pool[pk]['commitment'])
                elif extra_utxos and pk in extra_utxos:
                    ring_commits.append(extra_utxos[pk]['commitment'])
                else:
                    return False, f"Выход {pk[:12]}... не найден в UTXO"

            out_commits = [o['commitment'] for o in outputs]
            if not dc.verify_commitment_balance([pseudo_out], out_commits, fee_units):
                return False, "Нарушен баланс Pedersen Commitments (RingCT)"

            msg_hex = hashlib.sha256(json.dumps(outputs, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            if not dc.verify_ring_ct(msg_hex, ring, ring_commits, pseudo_out, ki, c0, s_p, s_z):
                return False, "Связная кольцевая подпись невалидна"

            return True, "OK"
        except Exception as e:
            return False, str(e)

    def apply_txs(self, txs, silent=False):
        if len(self.chain) >= 1 and not self.utxo_pool and 'genesis_decoys' in self.chain[0]:
            for out in self.chain[0]['genesis_decoys']:
                self.utxo_pool[out['stealth_pk']] = {'commitment': out['commitment'], 'tx_pub': out['tx_pub']}

        for tx in txs:
            tx_type = tx.get('type')
            if tx_type == 'COINBASE_TX':
                for out in tx.get('outputs', []):
                    self.utxo_pool[out['stealth_pk']] = {
                        'commitment': out['commitment'],
                        'tx_pub': out['tx_pub']
                    }
            elif tx_type == 'RINGCT_TX':
                ki = tx['key_image']
                self.spent_key_images.add(ki)
                self.pending_key_images.discard(ki)
                for out in tx.get('outputs', []):
                    self.utxo_pool[out['stealth_pk']] = {
                        'commitment': out['commitment'],
                        'tx_pub': out['tx_pub']
                    }

    def push_anon_tx(self, tx_payload):
        try:
            ki = tx_payload['key_image']
            with self.lock:
                if ki in self.spent_key_images or ki in self.pending_key_images:
                    print(f"[MEMPOOL] Отклонено: двойная трата! Key Image {ki[:12]}... уже использован.")
                    return False

                ok, reason = self.verify_tx_crypto(tx_payload)
                if not ok:
                    print(f"[MEMPOOL] Отклонено: {reason}")
                    return False

                tx_core = {
                    'key_image': ki,
                    'ring': tx_payload['ring'],
                    'pseudo_out': tx_payload['pseudo_out'],
                    'c0': tx_payload['c0'],
                    's_p': tx_payload['s_p'],
                    's_z': tx_payload['s_z'],
                    'outputs': tx_payload['outputs'],
                    'fee_units': int(tx_payload.get('fee_units', 0))
                }
                tx_id = hashlib.sha256(json.dumps(tx_core, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

                tx_record = {'type': 'RINGCT_TX', 'tx_id': tx_id, **tx_core}
                self._cache_tx_hash(tx_record)
                self.mempool.append(tx_record)
                self.pending_key_images.add(ki)
                with self.db:
                    self.db.execute(
                        "INSERT OR REPLACE INTO mempool (tx_id, tx_json) VALUES (?, ?)",
                        (tx_id, json.dumps(tx_record, separators=(',', ':'), ensure_ascii=False))
                    )
                pool_len = len(self.mempool)
                ring_len = len(tx_payload['ring'])
                out_pk = tx_payload['outputs'][0]['stealth_pk'][:14]
                out_cm = tx_payload['outputs'][0]['commitment'][:12]

            print(f"\n[RINGCT MEMPOOL] Отправитель: [СКРЫТ: кольцо {ring_len}] | Получатель: {out_pk}... | Сумма: [СКРЫТА: {out_cm}...] | Очередь: [{pool_len}]")
            return True
        except Exception as e:
            print(f"[ОШИБКА МЕМПУЛА]: {e}")
            return False


def legacy_mempool_loop(k):
    mp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    mp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    mp_socket.bind(('127.0.0.1', 50002))
    mp_socket.listen(100)
    while True:
        try:
            conn, _ = mp_socket.accept()
            req = recv_full_json(conn)
            if not req:
                conn.close()
                continue
            cmd = req.get("type")
            if cmd == "GET_TXS":
                with k.lock:
                    txs_copy = list(k.mempool)
                conn.sendall(json.dumps({"transactions": txs_copy}).encode())
            elif cmd == "CLEAR_TXS":
                cleared_ids = {tx.get('tx_id') for tx in req.get('txs', []) if tx.get('tx_id')}
                with k.lock:
                    k.mempool = [tx for tx in k.mempool if tx.get('tx_id') not in cleared_ids]
                    for tid in cleared_ids:
                        k.tx_hash_cache.pop(tid, None)
                    with k.db:
                        k.db.executemany("DELETE FROM mempool WHERE tx_id = ?", [(tid,) for tid in cleared_ids])
                conn.sendall(json.dumps({"status": "OK"}).encode())
            elif cmd == "PUSH_ANON_TX":
                success = k.push_anon_tx(req['tx'])
                conn.sendall(json.dumps({"status": "SUCCESS" if success else "ERROR"}).encode())
            conn.close()
        except Exception:
            pass


global_kernel = None


def graceful_shutdown(signum, frame):
    print("\n[SIGNAL] Выключение Drake-OS...")
    if global_kernel:
        with global_kernel.lock:
            global_kernel.db.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            global_kernel.db.close()
    print("[Drake-OS] База данных безопасно закрыта.")
    sys.exit(0)


def start_kernel():
    global global_kernel
    print("\n[INIT] Загрузка SQLite-монолита (100% Private Monero RingCT Mode)...")
    k = MonolithicKernel()
    global_kernel = k

    signal.signal(signal.SIGINT, graceful_shutdown)
    threading.Thread(target=legacy_mempool_loop, args=(k,), daemon=True).start()
    threading.Thread(target=network_init, daemon=True).start()

    time.sleep(0.5)
    threading.Thread(target=bots_init_direct, args=(k,), daemon=True).start()
    p2p_init()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('127.0.0.1', PORT))
    server.listen(100)
    print("[ONLINE] Монолитная Drake-OS (Zero-Transparent RingCT) готова!\n")

    while True:
        try:
            conn, _ = server.accept()
            req = recv_full_json(conn)
            if not req:
                conn.close()
                continue
            cmd = req.get("type")
            if cmd == "GET_HEIGHT":
                with k.lock:
                    last_block = k.chain[-1]
                    last_hash = hashlib.sha256(json.dumps(last_block, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                    resp = {"height": len(k.chain), "last_hash": last_hash, "difficulty": k.difficulty}
                conn.sendall(json.dumps(resp).encode())
            elif cmd == "GET_BLOCK":
                idx = req.get("index")
                with k.lock:
                    if 1 <= idx <= len(k.chain):
                        conn.sendall(json.dumps({"status": "OK", "block": k.chain[idx - 1]}).encode())
                    else:
                        conn.sendall(json.dumps({"status": "ERROR"}).encode())
            elif cmd == "COMMIT_BLOCK":
                nonce = req['nonce']
                p_hash = req['previous_hash']
                txs = req['transactions']
                ts = float(req['timestamp'])
                miner = req['miner']

                with k.lock:
                    expected_prev = hashlib.sha256(json.dumps(k.chain[-1], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                    if p_hash != expected_prev:
                        conn.sendall(json.dumps({"status": "INVALID_PREV_HASH"}).encode())
                        conn.close()
                        continue

                    if ts <= k.chain[-1]['timestamp'] or ts > time.time() + 120:
                        conn.sendall(json.dumps({"status": "INVALID_TIMESTAMP"}).encode())
                        conn.close()
                        continue

                    if not txs:
                        conn.sendall(json.dumps({"status": "MISSING_COINBASE"}).encode())
                        conn.close()
                        continue

                    cb_tx = txs[0]
                    regular_txs = txs[1:]

                    seen_block_ki = set()
                    temp_utxos = {}
                    txs_valid = True
                    total_fees = 0

                    for tx in regular_txs:
                        ki = tx.get('key_image')
                        if ki in seen_block_ki:
                            txs_valid = False
                            break
                        seen_block_ki.add(ki)
                        ok, reason = k.verify_tx_crypto(tx, extra_utxos=temp_utxos)
                        if not ok:
                            print(f"[KERNEL] Блок отклонён из-за TX: {reason}")
                            txs_valid = False
                            break
                        total_fees += int(tx.get('fee_units', 0))
                        for out in tx.get('outputs', []):
                            temp_utxos[out['stealth_pk']] = {'commitment': out['commitment']}

                    if not txs_valid:
                        conn.sendall(json.dumps({"status": "INVALID_TX_IN_BLOCK"}).encode())
                        conn.close()
                        continue

                    cb_ok, cb_reason = k.verify_coinbase_tx(cb_tx, BLOCK_REWARD_UNITS + total_fees)
                    if not cb_ok:
                        print(f"[KERNEL] Блок отклонён из-за Coinbase: {cb_reason}")
                        conn.sendall(json.dumps({"status": "INVALID_COINBASE"}).encode())
                        conn.close()
                        continue

                    m_root = k.get_merkle_root(txs)
                    next_idx = len(k.chain) + 1

                    if not verify_block_pow(next_idx, ts, m_root, p_hash, miner, nonce, k.difficulty):
                        conn.sendall(json.dumps({"status": "INVALID_POW"}).encode())
                        conn.close()
                        continue

                    new_block = {
                        'index': next_idx,
                        'timestamp': ts,
                        'merkle_root': m_root,
                        'transactions': txs,
                        'miner': miner,
                        'nonce': nonce,
                        'previous_hash': p_hash
                    }
                    k.chain.append(new_block)
                    k.save_block_to_db(new_block)
                    k.apply_txs(txs)
                    k.recalculate_difficulty()
                    block_num = len(k.chain)

                print(f"[SQLITE] БЛОК #{block_num} ЗАПИСАН | Coinbase: 45 DRK + {total_fees/UNITS_PER_DRK:.4f} fee | RingCT Tx: {len(regular_txs)} | Merkle: {m_root[:12]}...")
                conn.sendall(json.dumps({"status": "SUCCESS"}).encode())
            conn.close()
        except Exception:
            pass


if __name__ == "__main__":
    start_kernel()
