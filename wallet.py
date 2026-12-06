import socket
import json
import os
import sys
import hashlib
import random
import drake_crypto as dc

ED25519_L = 7237005577332262213973186563042994240857116359379907606001950938285454250989
UNITS_PER_DRK = 10000
ZERO_BLIND_HEX = "00" * 32


def scalar_to_hex(val):
    return (val % ED25519_L).to_bytes(32, 'little').hex()


def random_blinding_hex():
    val = int.from_bytes(os.urandom(32), 'big') % ED25519_L
    return scalar_to_hex(val), val


def encrypt_amount_and_blind(amount_units, blind_int, tx_pub_hex, recipient_view_pk_hex):
    """Шифрует сумму и blinding-фактор для получателя (ECDH-маска от tx_pub и view_pk)"""
    mask_seed = hashlib.sha256(f"AMOUNT_MASK:{tx_pub_hex}:{recipient_view_pk_hex}".encode()).digest()
    amount_mask = int.from_bytes(mask_seed[:8], 'little')
    enc_amount = amount_units ^ amount_mask

    blind_mask = int.from_bytes(hashlib.sha256(b"BLIND_MASK:" + mask_seed).digest(), 'little') % ED25519_L
    enc_blind = (blind_int + blind_mask) % ED25519_L
    return f"{enc_amount:016x}:{scalar_to_hex(enc_blind)}"


def decrypt_amount_and_blind(enc_str, tx_pub_hex, my_view_pk_hex):
    try:
        amt_hex, blind_enc_hex = enc_str.split(":")
        mask_seed = hashlib.sha256(f"AMOUNT_MASK:{tx_pub_hex}:{my_view_pk_hex}".encode()).digest()
        amount_mask = int.from_bytes(mask_seed[:8], 'little')
        amount_units = int(amt_hex, 16) ^ amount_mask

        blind_mask = int.from_bytes(hashlib.sha256(b"BLIND_MASK:" + mask_seed).digest(), 'little') % ED25519_L
        blind_enc_int = int.from_bytes(bytes.fromhex(blind_enc_hex), 'little')
        blind_int = (blind_enc_int - blind_mask) % ED25519_L
        return amount_units, blind_int
    except Exception:
        return None, None


def rpc_call(host, port, req):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect((host, port))
    s.sendall((json.dumps(req) + "\n").encode('utf-8'))
    s.shutdown(socket.SHUT_WR)
    chunks = []
    while True:
        chunk = s.recv(16384)
        if not chunk:
            break
        chunks.append(chunk)
    s.close()
    return json.loads(b"".join(chunks).decode('utf-8'))


def load_or_create_wallet(filename):
    if os.path.exists(filename):
        with open(filename, "r", encoding="utf-8") as f:
            return json.load(f)
    spend_sk, view_sk, spend_pk, view_pk = dc.generate_wallet()
    w = {
        "address": f"DRK:{spend_pk}:{view_pk}",
        "spend_sk": spend_sk,
        "view_sk": view_sk,
        "spend_pk": spend_pk,
        "view_pk": view_pk
    }
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(w, f, indent=2)
    print(f"[+] Создан новый приватный кошелек ({filename})!")
    return w


def scan_blockchain(host, port, wallet):
    h_res = rpc_call(host, port, {"type": "GET_HEIGHT"})
    height = h_res["height"]
    my_utxos = []
    spent_kis = set()
    all_public_utxos = []

    for idx in range(1, height + 1):
        b_res = rpc_call(host, port, {"type": "GET_BLOCK", "index": idx})
        blk = b_res["block"]

        if idx == 1 and "genesis_decoys" in blk:
            for out in blk["genesis_decoys"]:
                all_public_utxos.append(out["stealth_pk"])

        for tx in blk.get("transactions", []):
            if tx.get("type") == "RINGCT_TX":
                spent_kis.add(tx["key_image"])

            for out in tx.get("outputs", []):
                st_pk = out["stealth_pk"]
                tx_pub = out["tx_pub"]
                all_public_utxos.append(st_pk)

                priv_sk = dc.recover_stealth_privkey(st_pk, tx_pub, wallet["view_sk"], wallet["spend_sk"])
                if priv_sk:
                    if tx.get("type") == "COINBASE_TX":
                        units = int(out["amount_units"])
                        blind_int = 0
                    else:
                        units, blind_int = decrypt_amount_and_blind(out.get("enc_data", ""), tx_pub, wallet["view_pk"])

                    if units is not None:
                        my_utxos.append({
                            "stealth_pk": st_pk,
                            "priv_sk": priv_sk,
                            "units": units,
                            "blind_int": blind_int,
                            "commitment": out["commitment"],
                            "block": idx
                        })

    unspent = []
    for u in my_utxos:
        # Вычисляем Key Image, чтобы проверить, не потрачен ли уже этот выход
        ki, _, _, _ = dc.sign_ring_ct(
            "00" * 32, [u["stealth_pk"]], [u["commitment"]], 0,
            u["priv_sk"], scalar_to_hex(u["blind_int"]), scalar_to_hex(u["blind_int"])
        )
        if ki not in spent_kis:
            unspent.append(u)

    return unspent, all_public_utxos, height


def send_tx(host, port, wallet, recipient_addr, amount_drk):
    parts = recipient_addr.strip().split(":")
    if len(parts) != 3 or parts[0] != "DRK":
        print("[!] Ошибка: адрес получателя должен быть в формате DRK:<spend_pk>:<view_pk>")
        return

    rec_spend_pk, rec_view_pk = parts[1], parts[2]
    send_units = int(round(amount_drk * UNITS_PER_DRK))
    fee_units = max(100, int(round(send_units * 0.01)))  # 1% комиссия пулу (минимум 0.01 DRK)

    unspent, all_pks, _ = scan_blockchain(host, port, wallet)
    utxo = next((u for u in unspent if u["units"] >= send_units + fee_units), None)
    if not utxo:
        print(f"[!] Недостаточно средств в одном UTXO для перевода {amount_drk} DRK + комиссия {fee_units/UNITS_PER_DRK} DRK.")
        return

    change_units = utxo["units"] - send_units - fee_units

    rec_st_pk, rec_tx_pub = dc.create_stealth_address(rec_spend_pk, rec_view_pk)
    chg_st_pk, chg_tx_pub = dc.create_stealth_address(wallet["spend_pk"], wallet["view_pk"])

    blind_rec_hex, blind_rec_int = random_blinding_hex()
    blind_chg_hex, blind_chg_int = random_blinding_hex()

    pseudo_blind_int = (blind_rec_int + blind_chg_int) % ED25519_L
    pseudo_blind_hex = scalar_to_hex(pseudo_blind_int)
    pseudo_out = dc.create_commitment(utxo["units"], pseudo_blind_hex)

    rec_commit = dc.create_commitment(send_units, blind_rec_hex)
    chg_commit = dc.create_commitment(change_units, blind_chg_hex)

    enc_rec = encrypt_amount_and_blind(send_units, blind_rec_int, rec_tx_pub, rec_view_pk)
    enc_chg = encrypt_amount_and_blind(change_units, blind_chg_int, chg_tx_pub, wallet["view_pk"])

    outputs = [
        {'stealth_pk': rec_st_pk, 'tx_pub': rec_tx_pub, 'commitment': rec_commit, 'enc_data': enc_rec},
        {'stealth_pk': chg_st_pk, 'tx_pub': chg_tx_pub, 'commitment': chg_commit, 'enc_data': enc_chg}
    ]

    decoys_pool = [pk for pk in all_pks if pk != utxo["stealth_pk"]]
    decoys = random.sample(decoys_pool, min(4, len(decoys_pool)))
    ring = decoys + [utxo["stealth_pk"]]
    random.shuffle(ring)
    secret_index = ring.index(utxo["stealth_pk"])

    # Запрашиваем актуальные commitments для кольца из блоков
    # (для простоты в кошельке берем из просканированных блоков)
    h_res = rpc_call(host, port, {"type": "GET_HEIGHT"})
    pk_to_cm = {}
    for idx in range(1, h_res["height"] + 1):
        b = rpc_call(host, port, {"type": "GET_BLOCK", "index": idx})["block"]
        for o in b.get("genesis_decoys", []):
            pk_to_cm[o["stealth_pk"]] = o["commitment"]
        for t in b.get("transactions", []):
            for o in t.get("outputs", []):
                pk_to_cm[o["stealth_pk"]] = o["commitment"]

    ring_commits = [pk_to_cm[pk] for pk in ring]
    msg_hex = hashlib.sha256(json.dumps(outputs, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

    ki, c0, s_p, s_z = dc.sign_ring_ct(
        msg_hex, ring, ring_commits, secret_index,
        utxo["priv_sk"], scalar_to_hex(utxo["blind_int"]), pseudo_blind_hex
    )

    tx_payload = {
        'key_image': ki,
        'ring': ring,
        'pseudo_out': pseudo_out,
        'c0': c0,
        's_p': s_p,
        's_z': s_z,
        'outputs': outputs,
        'fee_units': fee_units
    }

    res = rpc_call(host, port, {"type": "PUSH_ANON_TX", "tx": tx_payload})
    if res.get("status") == "SUCCESS":
        print(f"[OK] Приватный RingCT-перевод на {amount_drk} DRK отправлен в сеть! (Комиссия пулу: {fee_units/UNITS_PER_DRK:.4f} DRK)")
    else:
        print(f"[ERR] Нода отклонила транзакцию: {res}")


if __name__ == "__main__":
    wallet_file = sys.argv[1] if len(sys.argv) > 1 else "user_wallet.json"
    node_host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    node_port = 65535

    w = load_or_create_wallet(wallet_file)
    print(f"\n=== ПРИВАТНЫЙ КОШЕЛЕК ({wallet_file}) ===")
    print(f"Ваш публичный адрес (для майнинга и получения монет):\n{w['address']}\n")

    while True:
        cmd = input("Команда [1 - Баланс (скан по View Key) | 2 - Перевод | 0 - Выход]: ").strip()
        if cmd == "1":
            unspent, _, h = scan_blockchain(node_host, node_port, w)
            total = sum(u["units"] for u in unspent) / UNITS_PER_DRK
            print(f"\n[СКАНЕР БЛОКЧЕЙНА до блока #{h}]")
            print(f"Подтвержденных выходов (UTXO): {len(unspent)}")
            print(f"Доступный приватный баланс: {total:.4f} DRK\n")
        elif cmd == "2":
            to_addr = input("Адрес получателя (DRK:...): ").strip()
            amt = float(input("Сумма в DRK: ").strip())
            send_tx(node_host, node_port, w, to_addr, amt)
        elif cmd == "0":
            break
