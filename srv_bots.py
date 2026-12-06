import time
import random
import hashlib
import json
import os
import drake_crypto as dc

ED25519_L = 7237005577332262213973186563042994240857116359379907606001950938285454250989


def random_blinding_hex():
    val = int.from_bytes(os.urandom(32), 'big') % ED25519_L
    return val.to_bytes(32, 'little').hex(), val


def scalar_to_hex(val):
    return (val % ED25519_L).to_bytes(32, 'little').hex()


def bots_init_direct(kernel_instance):
    bot_names = ["DRK_Bot_Siberia", "DRK_Bot_VibeCoder", "DRK_Bot_OldAdmin"]
    bot_wallets = {}

    for idx, name in enumerate(bot_names):
        spend_sk, view_sk, spend_pk, view_pk = dc.generate_wallet()
        seed_pk = hashlib.sha256(f"BOT_INIT_PK_{idx}".encode()).hexdigest()
        seed_tx = hashlib.sha256(f"BOT_INIT_TX_{idx}".encode()).hexdigest()
        seed_bl = hashlib.sha256(f"BOT_INIT_BL_{idx}".encode()).hexdigest()

        st_pk = dc.create_commitment(0, seed_pk)
        tx_pub = dc.create_commitment(0, seed_tx)
        priv_sk = seed_pk
        start_units = 500000000
        blind_int = int.from_bytes(bytes.fromhex(seed_bl), "little") % ED25519_L
        blind_hex = scalar_to_hex(blind_int)
        commit_hex = dc.create_commitment(start_units, blind_hex)

        with kernel_instance.lock:
            kernel_instance.utxo_pool[st_pk] = {'commitment': commit_hex, 'tx_pub': tx_pub}

        bot_wallets[name] = {
            'spend_sk': spend_sk,
            'view_sk': view_sk,
            'spend_pk': spend_pk,
            'view_pk': view_pk,
            'utxos': [{
                'stealth_pk': st_pk,
                'priv_sk': priv_sk,
                'units': start_units,
                'blind_int': blind_int,
                'commitment': commit_hex
            }]
        }

    time.sleep(1.5)
    print("[BOTS] Полная приватность Monero RingCT (CLSAG + Stealth + Ring) активирована!")

    while True:
        time.sleep(random.uniform(1.5, 3.5))
        sender_name = random.choice(bot_names)
        recipient_name = random.choice([b for b in bot_names if b != sender_name])

        sender = bot_wallets[sender_name]
        recipient = bot_wallets[recipient_name]

        with kernel_instance.lock:
            confirmed_idx = next((i for i, u in enumerate(sender['utxos']) if u['stealth_pk'] in kernel_instance.utxo_pool), None)
        if confirmed_idx is None:
            continue

        utxo = sender['utxos'].pop(confirmed_idx)
        amount_drk = round(random.uniform(5.0, 25.0), 4)
        send_units = int(round(amount_drk * 10000))
        fee_units = int(round(send_units * 0.02))
        change_units = utxo['units'] - send_units - fee_units

        if change_units < 0:
            sender['utxos'].append(utxo)
            continue

        try:
            rec_st_pk, rec_tx_pub = dc.create_stealth_address(recipient['spend_pk'], recipient['view_pk'])
            chg_st_pk, chg_tx_pub = dc.create_stealth_address(sender['spend_pk'], sender['view_pk'])
            chg_priv_sk = dc.recover_stealth_privkey(chg_st_pk, chg_tx_pub, sender['view_sk'], sender['spend_sk'])

            blind_rec_hex, blind_rec_int = random_blinding_hex()
            blind_chg_hex, blind_chg_int = random_blinding_hex()

            # pseudo_out скрывает сумму входа, но его blinding factor равен сумме blinding выходов
            pseudo_blind_int = (blind_rec_int + blind_chg_int) % ED25519_L
            pseudo_blind_hex = scalar_to_hex(pseudo_blind_int)
            pseudo_out = dc.create_commitment(utxo['units'], pseudo_blind_hex)

            rec_commit = dc.create_commitment(send_units, blind_rec_hex)
            chg_commit = dc.create_commitment(change_units, blind_chg_hex)

            enc_rec = hashlib.sha256(f"{rec_tx_pub}:{recipient['view_pk']}".encode()).hexdigest()[:16]
            enc_chg = hashlib.sha256(f"{chg_tx_pub}:{sender['view_pk']}".encode()).hexdigest()[:16]

            outputs = [
                {'stealth_pk': rec_st_pk, 'tx_pub': rec_tx_pub, 'commitment': rec_commit, 'enc_data': enc_rec},
                {'stealth_pk': chg_st_pk, 'tx_pub': chg_tx_pub, 'commitment': chg_commit, 'enc_data': enc_chg}
            ]

            decoys = kernel_instance.get_decoys(count=4, exclude_pk=utxo['stealth_pk'])
            ring = decoys + [utxo['stealth_pk']]
            random.shuffle(ring)
            secret_index = ring.index(utxo['stealth_pk'])

            # Достаем реальные commitments из UTXO пула для каждого участника кольца
            with kernel_instance.lock:
                ring_commits = [kernel_instance.utxo_pool[pk]['commitment'] for pk in ring]

            msg_hex = hashlib.sha256(json.dumps(outputs, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            ki, c0, s_p_list, s_z_list = dc.sign_ring_ct(
                msg_hex,
                ring,
                ring_commits,
                secret_index,
                utxo['priv_sk'],
                scalar_to_hex(utxo['blind_int']),
                pseudo_blind_hex
            )

            tx_payload = {
                'key_image': ki,
                'ring': ring,
                'pseudo_out': pseudo_out,
                'c0': c0,
                's_p': s_p_list,
                's_z': s_z_list,
                'outputs': outputs,
                'fee_units': fee_units
            }

            success = kernel_instance.push_anon_tx(tx_payload)
            if success:
                sender['utxos'].append({
                    'stealth_pk': chg_st_pk, 'priv_sk': chg_priv_sk,
                    'units': change_units, 'blind_int': blind_chg_int, 'commitment': chg_commit
                })
                rec_priv = dc.recover_stealth_privkey(rec_st_pk, rec_tx_pub, recipient['view_sk'], recipient['spend_sk'])
                if rec_priv:
                    recipient['utxos'].append({
                        'stealth_pk': rec_st_pk, 'priv_sk': rec_priv,
                        'units': send_units, 'blind_int': blind_rec_int, 'commitment': rec_commit
                    })
                print(f"[BOT -> RINGCT] Перевод [СУММА СКРЫТА] отправлен в мемпул!")
            else:
                sender['utxos'].append(utxo)
        except Exception as e:
            sender['utxos'].append(utxo)
            print(f"[BOT ERROR]: {e}")
