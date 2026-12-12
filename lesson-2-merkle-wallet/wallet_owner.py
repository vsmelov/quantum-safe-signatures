"""Owner's side of SimplestQuantumSafeWallet: one 32-byte seed -> 2^14 one-time Lamport keys under one Merkle root.
Everything here runs off-chain, on the owner's machine. Needs only `eth_abi` (it comes with web3).

    one-time key i:  512 secrets derived from the seed; public key = sha256 of every secret
    leaf i         = sha256(0x00 || publicKey0 || publicKey1)
    node           = sha256(0x01 || left || right)               -> exactly what the contract checks

2^14 leaves cost ~17 million sha256 calls: the leaves are made on all CPU cores, and the finished tree (public data:
hashes of one-time public keys, no secrets) is cached in $QSW_CACHE_DIR, else ~/.cache/quantum-safe-wallet.
On Windows and macOS, a script that creates an Owner must start with `if __name__ == '__main__':` (multiprocessing).

The owner's rule: one leaf = one message, forever. A signature is public as soon as it leaves this machine
(mempool, RPC node, or a block with a reverted transaction), but the leaf is spent only when a transaction succeeds.
If it did not, send the SAME signature again with more gas (anyone can); never sign another message with that leaf.
So the state file keeps, for every signed leaf, the message hash and the signature, and sign() refuses a different
message for a leaf until the wallet's nextLeaf has moved past it.

One seed = one wallet on one chain. The same root on two wallets or two chains would make two signatures with one leaf."""
import hashlib
import json
import multiprocessing
import os
import pathlib

from eth_abi import encode

TREE_HEIGHT = 14  # 2**14 = 16,384 one-time keys
KEY_SIZE = 256  # one secret per bit of a sha256 hash
CACHE_DIR = pathlib.Path(os.environ.get('QSW_CACHE_DIR') or pathlib.Path.home() / '.cache' / 'quantum-safe-wallet')
ETHER = '0x' + '00' * 20  # token = address(0) means ether


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def message(wallet: str, chain_id: int, leaf: int, token: str, to: str, amount: int) -> bytes:
    """The bytes the wallet hashes: abi.encode(address(this), block.chainid, leaf, token, to, amount)."""
    return encode(['address', 'uint256', 'uint256', 'address', 'address', 'uint256'],
                  [wallet, chain_id, leaf, token, to, amount])


# ------------------------------------------------------------------ one-time Lamport keys

def prf(seed: bytes, tag: bytes, number: int) -> bytes:
    """32 bytes that look random while the seed is secret: many secrets from one seed."""
    return sha256(b'PRF|' + tag + b'|' + seed + number.to_bytes(8, 'big'))


def lamport_secret_key(seed: bytes, leaf: int) -> tuple[list[bytes], list[bytes]]:
    """Secrets of one-time key number `leaf`: 256 for "bit is 0" and 256 for "bit is 1"."""
    leaf_seed = prf(seed, b'merkle/leaf', leaf)
    return ([prf(leaf_seed, b'lamport/sk0', i) for i in range(KEY_SIZE)],
            [prf(leaf_seed, b'lamport/sk1', i) for i in range(KEY_SIZE)])


def lamport_public_key(secret_key: tuple[list[bytes], list[bytes]]) -> list[list[bytes]]:
    """[publicKey0, publicKey1]: the sha256 of every secret (2 x 256 x 32 = 16,384 bytes)."""
    return [[sha256(secret) for secret in row] for row in secret_key]


def bits(digest: bytes) -> list[int]:
    """256 bits of a hash, from the left (the contract's `(hashBits >> (255 - i)) & 1`)."""
    return [(digest[i // 8] >> (7 - i % 8)) & 1 for i in range(8 * len(digest))]


def lamport_sign(secret_key: tuple[list[bytes], list[bytes]], signed: bytes) -> list[bytes]:
    """Reveal one secret per bit of sha256(signed): the signature (256 x 32 = 8,192 bytes)."""
    return [secret_key[bit][i] for i, bit in enumerate(bits(sha256(signed)))]


def lamport_verify(public_key: list[list[bytes]], signed: bytes, signature: list[bytes]) -> bool:
    return all(sha256(signature[i]) == public_key[bit][i] for i, bit in enumerate(bits(sha256(signed))))


def leaf_hash(public_key: list[list[bytes]]) -> bytes:
    return sha256(b'\x00' + b''.join(public_key[0]) + b''.join(public_key[1]))


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b'\x01' + left + right)


# ------------------------------------------------------------------ the tree: built in parallel, cached on disk

def _leaves(task: tuple[bytes, int, int]) -> bytes:
    """Worker process: leaves start..stop-1, 32 bytes each."""
    seed, start, stop = task
    return b''.join(leaf_hash(lamport_public_key(lamport_secret_key(seed, i))) for i in range(start, stop))


def build_levels(seed: bytes, height: int) -> list[bytes]:
    """All levels of the tree, leaves first; level k is one bytes object of 2^(height-k) hashes x 32 bytes."""
    count = 1 << height
    chunk = max(1, min(4096, count // 64))
    tasks = [(seed, start, min(start + chunk, count)) for start in range(0, count, chunk)]
    with multiprocessing.Pool() as pool:
        levels = [b''.join(pool.map(_leaves, tasks))]
    while len(levels[-1]) > 32:
        below = levels[-1]
        levels.append(b''.join(node_hash(below[j:j + 32], below[j + 32:j + 64]) for j in range(0, len(below), 64)))
    return levels


def load_levels(seed: bytes, height: int, cache_dir: pathlib.Path | None) -> list[bytes]:
    """From the cache if it is there, else build and save. The file name is a hash of the seed, not the seed."""
    if cache_dir is None:
        return build_levels(seed, height)
    path = cache_dir / f'{hashlib.sha256(b"wallet-tree|" + seed).hexdigest()[:24]}-h{height}.bin'
    sizes = [32 << (height - k) for k in range(height + 1)]
    if path.exists() and path.stat().st_size == sum(sizes):
        data = path.read_bytes()
        offsets = [sum(sizes[:k]) for k in range(height + 2)]
        return [data[offsets[k]:offsets[k + 1]] for k in range(height + 1)]
    levels = build_levels(seed, height)
    cache_dir.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix('.tmp')
    temporary.write_bytes(b''.join(levels))
    temporary.replace(path)
    return levels


# ------------------------------------------------------------------ the owner

class LeafNotSpent(RuntimeError):
    """The next leaf already signed another message, and that transaction has not succeeded yet."""


class Owner:
    def __init__(self, seed: bytes, state_file: str | pathlib.Path | None = None,
                 height: int = TREE_HEIGHT, cache_dir: pathlib.Path | None = CACHE_DIR):
        """seed: 32 secret bytes. state_file: the signed leaves, kept between runs (without it: memory only)."""
        self.seed, self.height = seed, height
        self.levels = load_levels(seed, height, cache_dir)
        self.root = self.levels[height]
        self.state_file = pathlib.Path(state_file) if state_file else None
        self.state = {'wallet': None, 'chain_id': None, 'leaves': {}}
        if self.state_file and self.state_file.exists():
            self.state = json.loads(self.state_file.read_text())

    def auth_path(self, leaf: int) -> list[bytes]:
        """The neighbour on every level, from the leaf up (height x 32 bytes)."""
        path = []
        for level in self.levels[:-1]:
            neighbour = leaf ^ 1
            path.append(level[32 * neighbour:32 * neighbour + 32])
            leaf //= 2
        return path

    def _check_wallet(self, wallet) -> int:
        """One seed = one wallet on one chain; returns the wallet's nextLeaf as the chain sees it now."""
        where = {'wallet': wallet.address, 'chain_id': wallet.w3.eth.chain_id}
        if self.state['wallet'] is None:
            self.state.update(where)
        elif where != {'wallet': self.state['wallet'], 'chain_id': self.state['chain_id']}:
            raise ValueError(f'this seed belongs to {self.state["wallet"]} on chain {self.state["chain_id"]}')
        return wallet.functions.nextLeaf().call()

    def _arguments(self, leaf: int, record: dict) -> list:
        """transferTokens() arguments from a saved record: its signature, and the leaf's public key and path."""
        return [record['token'], record['to'], int(record['amount']), leaf,
                [bytes.fromhex(secret) for secret in record['signature']],
                lamport_public_key(lamport_secret_key(self.seed, leaf)), self.auth_path(leaf)]

    def sign(self, wallet, token: str, to: str, amount: int) -> list:
        """Sign "send `amount` of `token` to `to`" with the wallet's next leaf; returns the arguments of transferTokens().
        wallet: the web3 contract (its nextLeaf is read from the chain).
        Same leaf, same message: the saved signature again. Same leaf, other message: LeafNotSpent.
        The record is saved before the signature leaves this function."""
        leaf = self._check_wallet(wallet)
        for number, old in self.state['leaves'].items():
            if int(number) < leaf:
                old.pop('signature', None)  # spent in the chain: keep only the message hash
        signed = message(wallet.address, self.state['chain_id'], leaf, token, to, amount)
        message_hash = sha256(signed).hex()
        record = self.state['leaves'].get(str(leaf))
        if record is not None:
            if record['message_hash'] != message_hash:
                raise LeafNotSpent(f'leaf {leaf} already signed another transfer; send that one again (pending())')
            return self._arguments(leaf, record)
        record = {'message_hash': message_hash, 'token': token, 'to': to, 'amount': str(amount),
                  'signature': [secret.hex() for secret in lamport_sign(lamport_secret_key(self.seed, leaf), signed)]}
        self.state['leaves'][str(leaf)] = record
        self._save()
        return self._arguments(leaf, record)

    def pending(self, wallet) -> list | None:
        """The saved signature for the wallet's nextLeaf, if that leaf is signed but not spent: send it again."""
        leaf = self._check_wallet(wallet)
        record = self.state['leaves'].get(str(leaf))
        return None if record is None else self._arguments(leaf, record)

    def _save(self) -> None:
        if self.state_file:
            temporary = self.state_file.with_suffix('.tmp')
            temporary.write_text(json.dumps(self.state))
            temporary.replace(self.state_file)

    def sign_at_leaf_for_tests(self, leaf: int, wallet: str, chain_id: int, token: str, to: str, amount: int) -> list:
        """Signs any leaf for any wallet and saves nothing. Two signatures with one leaf reveal its secrets:
        only for tests that show what the contract rejects."""
        signature = lamport_sign(lamport_secret_key(self.seed, leaf), message(wallet, chain_id, leaf, token, to, amount))
        return self._arguments(leaf, {'token': token, 'to': to, 'amount': amount,
                                      'signature': [secret.hex() for secret in signature]})
