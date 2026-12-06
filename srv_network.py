import socket
import hashlib
import json
import time
import os
import threading
import drake_crypto as dc
from srv_p2p import broadcast_to_network

PORT = 65535
POOL_WALLET_FILE = "pool_wallet.json"
BLOCK_REWARD_UNITS = 450000
ZERO_BLIND_HEX = "00" * 32

active_miners = {}
miners_lock = threading.Lock()
worker_jobs = {}

BASE_TARGET = 0x000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF


def load_or_create_pool_wallet():
    if os.path.exists(POOL_WALLET_FILE):
        with open(POOL_WALLET_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    spend_sk, view_sk, spend_pk, view_pk = dc.generate_wallet()
    w = {
        "address": f"DRK:{spend_pk}:{view_pk}",
        "spend_sk": spend_sk,
        "view_sk": view_sk,
        "spend_pk": spend_pk,
        "view_pk": view_pk
    }
    with open(POOL_WALLET_FILE, "w", encoding="utf-8") as f:
        json.dump(w, f, indent=2)
    print(f"[POOL WALLET] Создан приватный кошелек пула для приема комиссий: {w['address'][:24]}...")
    return w


POOL_WALLET = load_or_create_pool_wallet()


def parse_drk_address(addr_str):
    """Разбирает адрес формата DRK:<spend_pk>:<view_pk>"""
    parts = addr_str.strip().split(":")
    if len(parts) == 3 and parts[0] == "DRK" and len(parts[1]) == 64 and len(parts[2]) == 64:
        return parts[1], parts[2]
    return None, None


def diff_to_target_hex(difficulty):
    diff = max(0.01, float(difficulty))
    target_int = min(BASE_TARGET * 16, int(BASE_TARGET / diff))
    return f"{target_int:064x}"


def call_service(port, req):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect(('127.0.0.1', port))
        s.sendall(json.dumps(req).encode('utf-8'))
        s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = s.recv(16384)
            if not chunk:
                break
            chunks.append(chunk)
        s.close()
        return json.loads(b"".join(chunks).decode('utf-8')) if chunks else None
    except Exception:
        return None


def get_merkle_root(txs):
    if not txs:
        return "0" * 64
    hashes = [
        hashlib.sha256(json.dumps(tx, sort_keys=True, separators=(',', ':')).encode('utf-8')).digest()
        for tx in txs
    ]
    while len(hashes) > 1:
        if len(hashes) % 2 != 0:
            hashes.append(hashes[-1])
        hashes = [hashlib.sha256(hashes[i] + hashes[i + 1]).digest() for i in range(0, len(hashes), 2)]
    return hashes[0].hex()


def build_coinbase_tx(miner_wallet_addr, total_fees):
    m_spend_pk, m_view_pk = parse_drk_address(miner_wallet_addr)
    if not m_spend_pk:
        # Фоллбэк на кошелек пула, если майнер подключился со старым форматом адреса
        m_spend_pk, m_view_pk = POOL_WALLET["spend_pk"], POOL_WALLET["view_pk"]

    m_st_pk, m_tx_pub = dc.create_stealth_address(m_spend_pk, m_view_pk)
    m_commit = dc.create_commitment(BLOCK_REWARD_UNITS, ZERO_BLIND_HEX)

    outputs = [{
        'stealth_pk': m_st_pk,
        'tx_pub': m_tx_pub,
        'commitment': m_commit,
        'amount_units': BLOCK_REWARD_UNITS,
        'blinding_hex': ZERO_BLIND_HEX,
        'role': 'MINER_REWARD'
    }]

    # Комиссия за все транзакции в блоке отправляется ЭТОМУ пулу!
    if total_fees > 0:
        p_st_pk, p_tx_pub = dc.create_stealth_address(POOL_WALLET["spend_pk"], POOL_WALLET["view_pk"])
        p_commit = dc.create_commitment(total_fees, ZERO_BLIND_HEX)
        outputs.append({
            'stealth_pk': p_st_pk,
            'tx_pub': p_tx_pub,
            'commitment': p_commit,
            'amount_units': total_fees,
            'blinding_hex': ZERO_BLIND_HEX,
            'role': 'POOL_FEE'
        })

    cb_core = {'type': 'COINBASE_TX', 'outputs': outputs}
    cb_id = hashlib.sha256(json.dumps(cb_core, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'tx_id': cb_id, **cb_core}


def build_job_payload(k_res, mempool_txs, miner_wallet):
    next_height = k_res["height"] + 1
    last_hash = k_res["last_hash"]
    difficulty = float(k_res.get("difficulty", 1.0))
    target_hex = diff_to_target_hex(difficulty)

    total_fees = sum(int(tx.get('fee_units', 0)) for tx in mempool_txs)
    cb_tx = build_coinbase_tx(miner_wallet, total_fees)
    all_txs = [cb_tx] + list(mempool_txs)

    merkle_root = get_merkle_root(all_txs)
    ts = time.time()

    static_str = json.dumps({
        'index': next_height,
        'timestamp': ts,
        'merkle_root': merkle_root,
        'previous_hash': last_hash,
        'miner': miner_wallet
    }, sort_keys=True, separators=(',', ':'))

    job_msg = (json.dumps({
        'type': 'NEW_JOB',
        'block_height': next_height,
        'last_hash': last_hash,
        'difficulty': difficulty,
        'target': target_hex,
        'raw_string': static_str
    }) + "\n").encode('utf-8')

    return next_height, last_hash, difficulty, target_hex, ts, static_str, job_msg, all_txs


def broadcast_jobs():
    with miners_lock:
        if not active_miners:
            return
        k_res = call_service(50001, {"type": "GET_HEIGHT"})
        mp_res = call_service(50002, {"type": "GET_TXS"})
        if not k_res or not mp_res:
            return

        mp_txs = mp_res["transactions"]
        for sock, wallet in list(active_miners.items()):
            try:
                nh, lh, df, th, ts, s_str, job_msg, all_txs = build_job_payload(k_res, mp_txs, wallet)
                worker_jobs[sock] = (all_txs, mp_txs, ts, s_str, lh, th, nh)
                sock.sendall(job_msg)
            except Exception:
                active_miners.pop(sock, None)
                worker_jobs.pop(sock, None)


def handle_miner(sock, addr):
    global worker_jobs
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(10.0)
        req_str = sock.recv(4096).decode('utf-8').strip()
        if not req_str:
            sock.close()
            return

        if req_str.startswith("{"):
            req = json.loads(req_str)
            if req["type"] == "REFRESH_JOBS":
                threading.Thread(target=broadcast_jobs, daemon=True).start()
                sock.sendall(json.dumps({"status": "OK"}).encode('utf-8'))
            elif req["type"] == "GET_HEIGHT":
                res = call_service(50001, {"type": "GET_HEIGHT"})
                sock.sendall(json.dumps(res or {"status": "ERROR"}).encode('utf-8'))
            elif req["type"] == "GET_BLOCK":
                res = call_service(50001, {"type": "GET_BLOCK", "index": req.get("index")})
                sock.sendall(json.dumps(res or {"status": "ERROR"}).encode('utf-8'))
            elif req["type"] == "PUSH_ANON_TX":
                res = call_service(50002, {"type": "PUSH_ANON_TX", "tx": req.get("tx")})
                if res and res.get("status") == "SUCCESS":
                    broadcast_to_network({"type": "P2P_BROADCAST_TX", "tx": req.get("tx")})
                    threading.Thread(target=broadcast_jobs, daemon=True).start()
                sock.sendall(json.dumps(res or {"status": "ERROR"}).encode('utf-8'))
            sock.close()
            return

        wallet, worker = req_str.split(".", 1) if "." in req_str else (req_str, "default")
        print(f"[POOL] Подключился воркер {worker} ({addr[0]}) -> Кошелек: {wallet[:24]}...")

        k_res = call_service(50001, {"type": "GET_HEIGHT"})
        mp_res = call_service(50002, {"type": "GET_TXS"})
        if not k_res or not mp_res:
            sock.close()
            return

        mp_txs = mp_res["transactions"]
        nh, lh, df, th, ts, s_str, job_msg, all_txs = build_job_payload(k_res, mp_txs, wallet)

        with miners_lock:
            active_miners[sock] = wallet
            worker_jobs[sock] = (all_txs, mp_txs, ts, s_str, lh, th, nh)

        sock.settimeout(None)
        sock.sendall(job_msg)

        miner_buffer = ""
        while True:
            data = sock.recv(4096).decode('utf-8')
            if not data:
                break
            miner_buffer += data

            while "\n" in miner_buffer:
                line, miner_buffer = miner_buffer.split("\n", 1)
                if not line.strip():
                    continue

                sol = json.loads(line.strip())
                if sol.get("type") == "GET_FRESH_JOB":
                    k_now = call_service(50001, {"type": "GET_HEIGHT"})
                    mp_now = call_service(50002, {"type": "GET_TXS"})
                    if k_now and mp_now:
                        nh, lh, df, th, n_ts, n_str, n_msg, n_all = build_job_payload(k_now, mp_now["transactions"], wallet)
                        with miners_lock:
                            worker_jobs[sock] = (n_all, mp_now["transactions"], n_ts, n_str, lh, th, nh)
                        sock.sendall(n_msg)
                    continue

                if sock not in worker_jobs:
                    continue

                all_txs, mp_txs, job_ts, s_str, l_hash, job_target_hex, job_height = worker_jobs[sock]
                block_string = f"{s_str}{sol['nonce']}".encode('utf-8')

                hash_int = int.from_bytes(hashlib.sha256(block_string).digest(), 'big')
                target_int = int(job_target_hex, 16)

                if hash_int <= target_int:
                    commit = call_service(50001, {
                        "type": "COMMIT_BLOCK",
                        "nonce": sol['nonce'],
                        "previous_hash": l_hash,
                        "transactions": all_txs,
                        "timestamp": job_ts,
                        "miner": wallet
                    })
                    if commit and commit["status"] == "SUCCESS":
                        if mp_txs:
                            call_service(50002, {"type": "CLEAR_TXS", "txs": mp_txs})
                        sock.sendall(b"SUCCESS\n")

                        new_blk = {
                            "index": job_height,
                            "timestamp": job_ts,
                            "transactions": all_txs,
                            "miner": wallet,
                            "nonce": sol['nonce'],
                            "previous_hash": l_hash
                        }
                        broadcast_to_network({"type": "P2P_BROADCAST_BLOCK", "block": new_blk})
                        threading.Thread(target=broadcast_jobs, daemon=True).start()
                    else:
                        reason = commit.get("status") if commit else "NO_RESPONSE"
                        print(f"[POOL WARN] Блок отклонён ядром: {reason}")
                        sock.sendall(f"STALE_OR_INVALID:{reason}\n".encode('utf-8'))
                        threading.Thread(target=broadcast_jobs, daemon=True).start()
                else:
                    sock.sendall(b"INVALID\n")

    except Exception:
        pass
    finally:
        with miners_lock:
            active_miners.pop(sock, None)
        worker_jobs.pop(sock, None)
        try:
            sock.close()
        except Exception:
            pass


def network_init():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('0.0.0.0', PORT))
    server.listen(100)
    print(f"[NETWORK] Приватный пул запущен на 0.0.0.0:{PORT}.")
    while True:
        c, addr = server.accept()
        threading.Thread(target=handle_miner, args=(c, addr), daemon=True).start()
