# Lesson 1: a Lamport signature and a vault

[![Lesson 1 on YouTube](https://img.youtube.com/vi/cl04PMqsh3o/hqdefault.jpg)](https://youtu.be/cl04PMqsh3o)

▶ Watch the video: https://youtu.be/cl04PMqsh3o

A Lamport signature (1979) uses nothing but a hash function. In this lesson we
build one and use it to lock ether in a smart contract: the vault pays out only
to whoever shows a valid signature from the owner.

> **WARNING: educational code, not audited. Never put real money in this vault
> and never deploy it to a public network.**

## Files

| File | What it is |
|---|---|
| `SimplestQuantumSafeVault.sol` | **Open this first.** The vault contract: `publicKey0`, `publicKey1`, `keyUsed`, `messageHash`, `withdraw`. |
| `vault_owner.py` | The owner's side: `generate_keys` makes `secret_key_0/1` and `public_key_0/1`, `sign` reveals one secret per bit of the message hash. Standard library only. |
| `vault_test.py` | End to end on a local chain: compile, deploy with 1 ether, try bad withdrawals, withdraw with a signature, try a second withdrawal. |

## What you need

| To run | You need |
|---|---|
| `vault_owner.py` | Python 3.10 or newer, nothing else (tested on 3.12) |
| `vault_test.py` | Python packages `web3` (tested 7.16) and `py-solc-x` (tested 2.0), the Solidity compiler 0.8.24 installed through py-solc-x, and `anvil` from [Foundry](https://getfoundry.sh) on your `PATH` (tested 1.6) |

Set up the extras yourself, this repository installs nothing:

```
pip install web3 py-solc-x
python -c "import solcx; solcx.install_solc('0.8.24')"
# install Foundry (it provides anvil): https://getfoundry.sh
```

## Run

From inside this folder (`cd lesson-1-lamport`):

```
python vault_test.py    # the vault on a local anvil chain
```

`vault_test.py` starts its own `anvil` on `127.0.0.1:8599`, uses anvil's
pre-funded local accounts and a random throw-away recipient address, and stops
anvil when it ends. It never connects to a public network and contains no
private keys. A successful run ends with `OK`.
