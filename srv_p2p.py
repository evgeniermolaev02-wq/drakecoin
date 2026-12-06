import socket
import json
import threading
import time
import os
import hashlib
import drake_crypto as dc

P2P_PORT = 50003
KERNEL_PORT = 50001
MEMPOOL_PORT = 50002
PEERS_FILE = "peers.txt"
IDENTITY_FILE = "node_identity.json"


def load_or_create_identity():
    if os.path.exists(IDENTITY_FILE):
        with open(IDENTITY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    sk, _, pk, _ = dc.generate_wallet()
    ident = {"node_sk": sk, "node_pk": pk}
    with open(IDENTITY_FILE, "w", encoding="utf-8") as f:
        json.dump(ident, f, indent=2)
    print(f"[P2P IDENTITY] Сгенерирован уникальный Node ID: {pk[:16]}...")
    return ident


NODE_ID = load_or_create_identity()
known_nodes = {}
self_ips = {"127.0.0.1", "0.0.0.0"}


def load_peers():
    try:
        with open(PEERS_FILE, "r", encoding="utf-8-sig") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        return []


PEERS = load_peers()
peers_lock = threading.Lock()


def register_peer(ip, node_pk):
    """Запоминает IP и публичный ключ пира (TOFU)"""
    if not ip or ip == "127.0.0.1":
        return
    with peers_lock:
        known_nodes[ip] = node_pk
        if ip not in PEERS:
            PEERS.append(ip)
            try:
                with open(PEERS_FILE, "a", encoding="utf-8") as f:
                    f.write(f"\n{ip}")
                print(f"[P2P DISCOVERY] Новый узел {ip} (ID: {node_pk[:10]}...) добавлен в {PEERS_FILE}!")
            except Exception:
                pass


def solve_handshake_pow(msg_hex):
    """Микро-PoW (3 нуля) для защиты P2P-порта от DDoS и спам-ботов"""
    nonce = 0
    while True:
        if hashlib.sha256(f"{msg_hex}:{nonce}".encode('utf-8')).hexdigest().startswith("000"):
            return nonce
        nonce += 1


def sign_p2p_packet(req):
    packet = dict(req)
    packet["_ts"] = time.time()
    payload_str = json.dumps(packet, sort_keys=True, separators=(',', ':'))
    msg_hex = hashlib.sha256(payload_str.encode('utf-8')).hexdigest()
    pow_nonce = solve_handshake_pow(msg_hex)

    packet["_auth"] = {
        "node_pk": NODE_ID["node_pk"],
        "pow_nonce": pow_nonce,
        "pkg_sig": dc.sign_node_msg(NODE_ID["node_sk"], msg_hex)
    }
    return packet


def verify_p2p_packet(req, peer_ip):
    auth = req.get("_auth")
    if not auth:
        return False, None

    node_pk = auth.get("node_pk", "")
    if node_pk == NODE_ID["node_pk"]:
        return False, "SELF"
    pkg_sig = auth.get("pkg_sig", "")
    pow_nonce = auth.get("pow_nonce", 0)

    ts = req.get("_ts", 0)
    if abs(time.time() - ts) > 60:
        return False, None

    with peers_lock:
        saved_pk = known_nodes.get(peer_ip)
    if saved_pk and saved_pk != node_pk:
        print(f"[P2P SECURITY] Сменился ключ узла на IP {peer_ip}! Возможна попытка подмены.")
        return False, None

    clean_packet = {k: v for k, v in req.items() if k != "_auth"}
    payload_str = json.dumps(clean_packet, sort_keys=True, separators=(',', ':'))
    msg_hex = hashlib.sha256(payload_str.encode('utf-8')).hexdigest()

    if not hashlib.sha256(f"{msg_hex}:{pow_nonce}".encode('utf-8')).hexdigest().startswith("000"):
        return False, None

    if not dc.verify_node_msg(node_pk, msg_hex, pkg_sig):
        return False, None

    return True, node_pk


def call_local_service(port, req):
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
    except Exception as e:
        return None

def send_to_peer(ip, port, req):
    try:
        signed_req = sign_p2p_packet(req)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(4.0)
        s.connect((ip, port))
        s.sendall(json.dumps(signed_req).encode('utf-8'))
        s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = s.recv(16384)
            if not chunk:
                break
            chunks.append(chunk)
        s.close()
        return json.loads(b"".join(chunks).decode('utf-8')) if chunks else None
    except Exception as e:
        return None


def broadcast_to_network(req):
    with peers_lock:
        current_peers = list(PEERS)
    for peer in current_peers:
        if peer == "127.0.0.1":
            continue
        threading.Thread(target=send_to_peer, args=(peer, P2P_PORT, req), daemon=True).start()


def handle_peer_connection(conn, addr):
    peer_ip = addr[0]
    try:
        chunks = []
        while True:
            chunk = conn.recv(16384)
            if not chunk:
                break
            chunks.append(chunk)
        if not chunks:
            return

        req = json.loads(b"".join(chunks).decode('utf-8'))

        is_valid, node_pk = verify_p2p_packet(req, peer_ip)
        if not is_valid:
            status = "SELF_CONNECTION" if node_pk == "SELF" else "INVALID_SIGNATURE_OR_POW"
            conn.sendall(json.dumps({"status": status}).encode('utf-8'))
            return

        register_peer(peer_ip, node_pk)
        cmd = req.get("type")

        if cmd == "P2P_GET_HEIGHT":
            k_res = call_local_service(KERNEL_PORT, {"type": "GET_HEIGHT"})
            if k_res:
                conn.sendall(json.dumps({"status": "OK", "height": k_res["height"], "last_hash": k_res["last_hash"]}).encode('utf-8'))

        elif cmd == "P2P_GET_PEERS":
            with peers_lock:
                plist = [p for p in PEERS if p != "127.0.0.1" and p != peer_ip]
            conn.sendall(json.dumps({"status": "OK", "peers": plist}).encode('utf-8'))

        elif cmd == "P2P_GET_BLOCK":
            block_index = req.get("index")
            blk_res = call_local_service(KERNEL_PORT, {"type": "GET_BLOCK", "index": block_index})
            if blk_res and blk_res.get("status") == "OK":
                conn.sendall(json.dumps({"status": "OK", "block": blk_res["block"]}).encode('utf-8'))
            else:
                conn.sendall(json.dumps({"status": "ERROR", "msg": "Блок не найден"}).encode('utf-8'))

        elif cmd == "P2P_BROADCAST_BLOCK":
            block = req.get("block")
            k_res = call_local_service(KERNEL_PORT, {"type": "GET_HEIGHT"})
            if k_res and block["index"] == k_res["height"] + 1:
                commit_req = {
                    "type": "COMMIT_BLOCK",
                    "nonce": block["nonce"],
                    "previous_hash": block["previous_hash"],
                    "transactions": block["transactions"],
                    "timestamp": block["timestamp"],
                    "miner": block.get("miner", "Network_Discovered"),
                    "is_p2p": True
                }
                commit_res = call_local_service(KERNEL_PORT, commit_req)
                if commit_res and commit_res.get("status") == "SUCCESS":
                    print(f"[P2P] Валидный блок #{block['index']} принят из публичной сети ({peer_ip})!")
                    broadcast_to_network(req)

        elif cmd == "P2P_BROADCAST_TX":
            tx = req.get("tx")
            mp_res = call_local_service(MEMPOOL_PORT, {"type": "PUSH_ANON_TX", "tx": tx})
            if mp_res and mp_res.get("status") == "SUCCESS":
                print(f"[P2P] Принята анонимная транзакция от {peer_ip}")
                broadcast_to_network(req)

    except Exception as e:
    finally:
        conn.close()


def p2p_server_loop():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(('0.0.0.0', P2P_PORT))
        server.listen(50)
        print(f"[P2P SERVER] Запущен на порту {P2P_PORT} [ПУБЛИЧНЫЙ ZERO-TRUST РЕЖИМ].")
    except Exception as e:
        print(f"[P2P ERROR] Не удалось занять порт {P2P_PORT}: {e}")
        return

    while True:
        try:
            conn, addr = server.accept()
            threading.Thread(target=handle_peer_connection, args=(conn, addr), daemon=True).start()
        except Exception:
            pass


def p2p_sync_loop():
    print("[P2P SYNC] Фоновый поток синхронизации и поиска пиров запущен.")
    while True:
        time.sleep(4)
        k_res = call_local_service(KERNEL_PORT, {"type": "GET_HEIGHT"})
        if not k_res:
            continue

        my_height = k_res["height"]
        with peers_lock:
            current_peers = list(PEERS)

        if current_peers:
        for peer in current_peers:
            if peer == "127.0.0.1":
                continue

            peers_res = send_to_peer(peer, P2P_PORT, {"type": "P2P_GET_PEERS"})
            if peers_res and peers_res.get("status") == "SELF_CONNECTION":
                with peers_lock:
                    self_ips.add(peer)
                    if peer in PEERS:
                        PEERS.remove(peer)
                continue
            if peers_res and peers_res.get("status") == "OK":
                for new_ip in peers_res.get("peers", []):
                    with peers_lock:
                        if new_ip not in PEERS and new_ip not in self_ips:
                            PEERS.append(new_ip)
                            with open(PEERS_FILE, "a", encoding="utf-8") as f:
                                f.write(f"\n{new_ip}")
                            print(f"[P2P GOSSIP] Узнали о новом узле {new_ip} через пира {peer}!")

            peer_status = send_to_peer(peer, P2P_PORT, {"type": "P2P_GET_HEIGHT"})
            if peer_status and peer_status.get("status") == "OK":
                peer_height = peer_status["height"]

                if peer_height > my_height:
                    print(f"[P2P] Отставание от {peer}: наш #{my_height}, сеть #{peer_height}. Загрузка...")

                    for idx in range(my_height + 1, peer_height + 1):
                        block_res = send_to_peer(peer, P2P_PORT, {"type": "P2P_GET_BLOCK", "index": idx})
                        if block_res and block_res.get("status") == "OK":
                            b = block_res["block"]
                            commit_req = {
                                "type": "COMMIT_BLOCK",
                                "nonce": b["nonce"],
                                "previous_hash": b["previous_hash"],
                                "transactions": b["transactions"],
                                "timestamp": b["timestamp"],
                                "miner": b.get("miner", "P2P_Sync"),
                                "is_p2p": True
                            }
                            res = call_local_service(KERNEL_PORT, commit_req)
                            if not res or res.get("status") != "SUCCESS":
                                print(f"[P2P REJECT] Пир {peer} прислал невалидный блок #{idx} (Причина: {res})! Синхронизация прервана.")
                                break

                    k_res = call_local_service(KERNEL_PORT, {"type": "GET_HEIGHT"})
                    if k_res:
                        my_height = k_res["height"]


def p2p_init():
    threading.Thread(target=p2p_server_loop, daemon=True).start()
    threading.Thread(target=p2p_sync_loop, daemon=True).start()


if __name__ == "__main__":
    p2p_init()
    while True:
        time.sleep(1)
