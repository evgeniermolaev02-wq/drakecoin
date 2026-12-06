**[English](README.md) | [Русский](README_RU.md)**

# DrakeCoin (DRK)

Экспериментальная приватная криптовалюта с анонимными транзакциями (RingCT). Сделана ради практики и тестов на связке **Python + Rust + C++**.

## Что внутри

* `drake_crypto/` — крипто-ядро на Rust (`curve25519-dalek` + `PyO3`). Стелс-адреса, Pedersen Commitments и кольцевые подписи (CLSAG/MLSAG) для скрытия отправителя, получателя и сумм.
* `core_miner.cpp` — многопоточный SHA-256 майнер на C++ (считает midstate и быстро отсеивает хэши по старшим 64 битам).
* `kernel.py` — ядро ноды, валидатор блоков/транзакций и хранение цепи в SQLite.
* `srv_network.py` — пул для майнеров. Награда за блок уходит майнеру, а комиссия за транзакции — пулу, который собрал блок (всё через приватные Coinbase UTXO).
* `srv_p2p.py` — P2P-обмен между нодами (Gossip, подпись пакетов и защита от спама через микро-PoW).
* `wallet.py` — консольный кошелек: умеет генерить адреса, сканировать блоки по ключу просмотра и отправлять анонимные переводы.

## Как собрать

Нужны: Python 3.10+, Rust (`cargo`), `maturin` (`pip install maturin`) и C++ компилятор (`g++` или MinGW).

**Linux / macOS / Termux (Android):**
```bash
g++ -O3 -shared -fPIC core_miner.cpp -o libminer.so

cd drake_crypto
maturin build --release
pip install --force-reinstall target/wheels/*abi3*.whl
cd ..
```

**Windows (через MinGW / WSL):**
```bash
x86_64-w64-mingw32-g++ -O3 -shared -static -static-libgcc -static-libstdc++ core_miner.cpp -o miner.dll

cd drake_crypto
cargo build --release --target x86_64-pc-windows-gnu
cp target/x86_64-pc-windows-gnu/release/drake_crypto.dll ../drake_crypto.pyd
cd ..
```

## Запуск

1. **Создаем кошелек:**
   ```bash
   python wallet.py my_wallet.json
   ```
   Скрипт выдаст адрес вида `DRK:<spend_pk>:<view_pk>`. Его нужно вписать в `MY_WALLET` в `miner.py`.

2. **Запускаем ноду:**
   Если есть знакомая нода в сети, закинь её IP в `peers.txt` и стартуй ядро:
   ```bash
   echo "IP_СЕРВЕРА" > peers.txt
   python kernel.py
   ```
   * `50003` (TCP) — P2P-порт для связи между нодами.
   * `65535` (TCP) — порт пула (сюда цепляются майнеры и кошельки).

3. **Запускаем майнер:**
   ```bash
   python miner.py 127.0.0.1
   ```
   *(Вместо `127.0.0.1` можно указать IP любой удаленной ноды с открытым портом `65535`).*

## Тестнет и баги

Проект живой и развивается, так что любая помощь с тестами приветствуется. Если получилось сломать консенсус, сделать двойную трату, положить P2P или есть идеи по оптимизации криптографии (например, прикрутить нормальные Bulletproofs) — смело открывайте Issue или кидайте PR.
