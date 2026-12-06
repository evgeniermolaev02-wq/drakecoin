**[English](README.md) | [Русский](README_RU.md)**

# DrakeCoin (DRK)

An experimental privacy-focused cryptocurrency implementing RingCT transactions, built as a hands-on engineering project using **Python + Rust + C++**.

## Project Structure

* `drake_crypto/` — Rust crypto core (`curve25519-dalek` + `PyO3`). Handles stealth addresses, Pedersen Commitments, and linkable ring signatures (CLSAG/MLSAG-style) to hide sender, receiver, and amounts.
* `core_miner.cpp` — multi-threaded C++ SHA-256 miner with midstate caching and fast 64-bit target pre-filtering.
* `kernel.py` — node core, block/transaction validator, and SQLite chain storage.
* `srv_network.py` — mining pool server. Block rewards go to the miner while transaction fees go to the pool that assembled the block, both issued as private Coinbase UTXOs.
* `srv_p2p.py` — P2P networking layer featuring gossip peer discovery, signed packets, and micro-PoW anti-spam protection.
* `wallet.py` — CLI wallet for key generation, view-key blockchain scanning, and sending private transfers.

## Build Instructions

Requirements: Python 3.10+, Rust (`cargo`), `maturin` (`pip install maturin`), and a C++ compiler (`g++` or MinGW).

**Linux / macOS / Termux (Android):**
```bash
g++ -O3 -shared -fPIC core_miner.cpp -o libminer.so

cd drake_crypto
maturin build --release
pip install --force-reinstall target/wheels/*abi3*.whl
cd ..
```

**Windows (via MinGW / WSL):**
```bash
x86_64-w64-mingw32-g++ -O3 -shared -static -static-libgcc -static-libstdc++ core_miner.cpp -o miner.dll

cd drake_crypto
cargo build --release --target x86_64-pc-windows-gnu
cp target/x86_64-pc-windows-gnu/release/drake_crypto.dll ../drake_crypto.pyd
cd ..
```

## Running the Node & Miner

1. **Generate a wallet:**
   ```bash
   python wallet.py my_wallet.json
   ```
   Copy your `DRK:<spend_pk>:<view_pk>` address and paste it into `MY_WALLET` inside `miner.py`.

2. **Start the node:**
   If you have a peer IP to bootstrap from, add it to `peers.txt` and run the kernel:
   ```bash
   echo "SEED_NODE_IP" > peers.txt
   python kernel.py
   ```
   * `50003` (TCP) — P2P port for node synchronization.
   * `65535` (TCP) — Pool & RPC port for miners and wallets.

3. **Start mining:**
   ```bash
   python miner.py 127.0.0.1
   ```
   *(Replace `127.0.0.1` with any remote node IP that has port `65535` open).*

## Testnet & Contributions

The project is actively evolving, and any help with stress-testing or code review is welcome. If you manage to break consensus, pull off a double-spend, stall the P2P layer, or want to contribute improvements (like proper Bulletproofs in Rust), feel free to open an Issue or submit a PR.
