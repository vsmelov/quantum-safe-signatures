# Lesson 2: the simplest reusable quantum-safe wallet

▶ Video 2: coming soon

> **Educational code, not audited. Do not put real money in it.**

[Lesson 1](../lesson-1-lamport/) locked ether behind **one** Lamport key: it could sign exactly one withdrawal.
This lesson turns that into a wallet you can use many times:

- **16,384 transfers** (ether or ERC-20), one per one-time key;
- **one 32-byte secret seed** on the owner's machine generates all 16,384 keys;
- **one 32-byte `root`** in the contract stands for all of them (a Merkle tree of height 14);
- **only `sha256`**: no elliptic curves, so Shor's algorithm has nothing to break.

Anyone can send the transaction (a relayer). Only the owner can make the signature.

## Files

| File | What it is |
|---|---|
| `contracts/SimplestQuantumSafeWallet.sol` | **Open this first.** The wallet: `root`, `nextLeaf`, `transferTokens(token, to, amount, leaf, signature, publicKey, path)`. |
| `wallet_owner.py` | The owner's side: seed → one-time Lamport keys → Merkle tree → signatures, plus the state file of signed leaves. |
| `wallet_test.py` | End to end on local `anvil` chains: every scenario in the sections below. |
| `lib/openzeppelin-contracts` | OpenZeppelin Contracts v5.7.0 as a git submodule (`SafeERC20`, `LowLevelCall`). Only its Solidity sources are used. |

## What you need

| To run | You need |
|---|---|
| `wallet_owner.py` | Python 3.10 or newer and the package `eth_abi` (it comes with `web3`) |
| `wallet_test.py` | Python packages `web3` (tested 7.16) and `py-solc-x` (tested 2.0), the Solidity compiler 0.8.24 installed through py-solc-x, `anvil` from [Foundry](https://getfoundry.sh) on your `PATH` (tested 1.6), and the OpenZeppelin submodule |

Set up the extras yourself, this repository installs nothing:

```
pip install web3 py-solc-x
python -c "import solcx; solcx.install_solc('0.8.24')"
# install Foundry (it provides anvil): https://getfoundry.sh
git submodule update --init      # from the repository root: fetches OpenZeppelin v5.7.0 sources
```

No `npm install` and no scripts from the OpenZeppelin repository are needed: the test compiles with the remapping
`@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/`.

## Run

From inside this folder (`cd lesson-2-merkle-wallet`):

```
python wallet_test.py
```

`wallet_test.py` starts its own `anvil` nodes on `127.0.0.1:8598` and `127.0.0.1:8597` (the second one with
`--hardfork cancun`), uses anvil's pre-funded local accounts and random throw-away recipient addresses, and stops
anvil when it ends. It never connects to a public network and contains no private keys. A successful run ends with `OK`.

The first run builds the tree of 16,384 keys on all CPU cores (about 6 seconds on a 12-thread desktop) and caches it
(1 MiB: the tree only, hashes of public keys, no secrets). Later runs read it from the cache in milliseconds.
The cache lives in `$QSW_CACHE_DIR` if it is set, otherwise in `~/.cache/quantum-safe-wallet`.
The test uses fixed, **public** seeds so that the cache works. A real owner uses 32 random bytes.

## How a signature works

**Keys.** From the seed, the owner derives 16,384 one-time Lamport keys. One key is 512 secrets of 32 bytes; its public
key is the `sha256` of each secret: two rows of 256 hashes, `publicKey[0]` for "bit is 0" and `publicKey[1]` for
"bit is 1" (16,384 bytes).

**Tree.** Every public key becomes a leaf, and the leaves are hashed in pairs up to one root:

```
leaf = sha256(0x00 ‖ publicKey[0] ‖ publicKey[1])
node = sha256(0x01 ‖ left ‖ right)
```

The prefixes 0x00 and 0x01 keep a leaf from being passed off as a node. The contract stores only `root`.

**Message.** A transfer is bound to this wallet, this chain and this leaf:

```solidity
uint256 hashBits = uint256(sha256(abi.encode(address(this), block.chainid, leaf, token, to, amount)));
```

**Signature.** For every bit of `hashBits`, the owner reveals one secret of leaf `leaf`'s key.
The contract checks it in two steps:

1. **Lamport:** `sha256(signature[i]) == publicKey[bit][i]` for all 256 bits;
2. **Merkle:** hash the public key into a leaf and climb 14 levels with `path` (the neighbour on every level); the
   result must equal `root`. A correct Lamport signature made with somebody else's key fails here.

Leaves are spent strictly in order: `require(leaf == nextLeaf && leaf < LEAF_COUNT)`, then `nextLeaf = leaf + 1`
**before** the transfer.

**Sizes** (one `transferTokens` call):

| Part | Bytes |
|---|---|
| signature: 256 secrets × 32 | 8,192 |
| one-time public key: 2 × 256 × 32 | 16,384 |
| Merkle path: 14 × 32 | 448 |
| selector + `token`, `to`, `amount`, `leaf` | 132 |
| **calldata in total** | **25,156** |

## Gas

Numbers from scenario f of the test (anvil, latest hardfork):

| | Gas |
|---|---|
| deploy | 543,471 (runtime code 2,262 bytes) |
| transfer 0.1 ETH | ~1,020,850 |
| transfer 250 ERC-20 tokens | ~1,021,390 |

Almost all of it is **calldata**. Since Prague, EIP-7623 sets a floor price for data-heavy transactions:
`21,000 + 10 gas per calldata token`, where a zero byte is 1 token and a non-zero byte is 4.
Our 25,156 bytes are ~100,000 tokens, so the floor is ~1,020,000 gas.
The old formula would give `21,000 + calldata ~400,000 + execution ~361,000 (ETH) / ~340,000 (ERC-20)` ≈ 782,000 / 761,000,
which is below the floor, so the floor is what you pay. The exact number moves by a few hundred gas from run to run:
a random signature has a different number of zero bytes.

The public key is the biggest part. A verifier could rebuild half of it by hashing the revealed secrets and receive
only the other half; that saves 8,192 bytes of calldata. We keep the full key here because it is easier to read.

## Pitfalls: when a leaf can stay unspent while its signature is public

A Lamport key must sign **one** message. Once a signature is broadcast, it is public: in the mempool, at the RPC node,
or inside a block as a failed transaction. The leaf, however, counts as spent only when a transaction **succeeds**.

If a leaf stays unspent while its signature is public, the owner is stuck between two bad choices, because the
contract accepts only the next leaf in order:

- sign **another** message with the same leaf: two signatures of one Lamport key reveal both secrets at many
  positions, and an attacker can start mixing them into new signatures;
- or never move past that leaf: if the same signature can never succeed, **the wallet is frozen for good**.

Every pitfall below is a way to get there, and how the code closes it.

### 1. The transfer fails and reverts the transaction (the bug of lesson 1)

- **What happens.** The lesson 1 vault did `require(sent, "transfer failed")`. A recipient that rejects ether reverted
  the whole transaction, `keyUsed` stayed `false`, and the signature was already public.
- **Fix.** The wallet never reverts because of the transfer. It records the result instead:
  `emit Transferred(leaf, token, to, amount, ok)` with `ok = false`. `nextLeaf` has already moved.
- **Test.** Scenario e: 0.3 ETH to `RefusesEther` is mined with `ok = false`, the ether stays in the wallet,
  `nextLeaf` goes from 3 to 4, a replay of leaf 3 is rejected, and leaf 4 works.

### 2. `safeTransfer` versus `trySafeTransfer`

- **What happens.** OpenZeppelin's `SafeERC20.safeTransfer` reverts when the token fails (not enough balance, returns
  `false`, has no code). Here a revert is pitfall 1 again.
- **Fix.** `IERC20(token).trySafeTransfer(to, amount)`, from OpenZeppelin Contracts v5.7.0. It does the same checks
  but returns `false` instead of reverting. It accepts tokens that return nothing (like USDT), treats any answer other
  than `true` as a failure, treats an address without code as a failure, and reads only the first 32 bytes of the
  answer.
- **Test.** Scenario e2: 10,000 tokens from a balance of 750 gives `ok = false`, the leaf is spent. Scenario e3:
  a token without a return value gives `ok = true`; a token that answers `2` gives `ok = false`; an address with no code
  gives `ok = false`. Every transaction is mined.

### 3. The transaction runs out of gas, or its gas limit is below the floor

- **What happens.** A relayer sets a gas limit that is too small. The contract cannot help: when the transaction
  reverts, `nextLeaf = leaf + 1` reverts too.
  - On chains without EIP-7623 the transaction is **mined and fails**, and the full signature sits in a block.
  - With EIP-7623, a gas limit below the floor (~1,020,000 here) is never mined, but the node has already seen the
    signature. And at the floor itself there is enough gas left for the whole transfer (execution needs ~361,000).
- **Fix: the owner's rule.** *One leaf, one message, forever.* If the transaction did not succeed,
  **resend the same signature with more gas** (anyone can do that; the gas price is not part of the signed message),
  and never sign that leaf again. The owner tool enforces it:
  - the state file keeps, for every signed leaf, the message hash and the signature, saved before the signature is
    handed out;
  - `sign()` reads `nextLeaf` from the chain; the same leaf and the same message return the saved signature;
    a different message raises `LeafNotSpent`;
  - `pending(wallet)` returns the saved signature for the current `nextLeaf`.
- **Test.** Scenario g (latest hardfork): leaf 9 with a 900,000 gas limit is never mined; the owner refuses to sign
  another transfer with leaf 9; `pending()` after a restart from the state file returns the same signature; it goes
  through with 5,000,000 gas; leaf 10 works.
  The scenario repeated on `--hardfork cancun`: leaf 0 with a 600,000 gas limit is mined with status 0 (out of gas),
  then the same steps.
- **Note.** A signed transfer cannot be cancelled. It can only be executed.

### 4. A recipient that burns all its gas

- **What happens.** `call` gives the recipient 63/64 of the remaining gas, and the wallet keeps 1/64. A recipient that
  burns everything it gets makes the call fail. If the remaining 1/64 is not enough to write the event, the whole
  transaction reverts, and we are back at pitfall 3.
- **Result.** With EIP-7623, even the smallest gas limit the node accepts (the floor) leaves enough: the transaction is
  mined with `ok = false` and the leaf is spent. Without the floor, a limit 2,000 below `eth_estimateGas` reverted;
  resending the same signature with the estimate gave `ok = false` and spent the leaf.
- **Test.** Scenario g-grief (latest hardfork, gas limit = floor), and the last two lines of the `cancun` part.

### 5. Return bomb

- **What happens.** `(bool ok, ) = to.call{value: amount}("")` still copies the recipient's whole answer into memory.
  A recipient can answer with a block of data as large as its gas allows. The copy then costs the wallet more than its
  1/64, the transaction runs out of gas, and more gas does not help: the recipient just answers more.
  The leaf can never be spent, and no other leaf is accepted: **the wallet is frozen**.
- **Fix.** Ether is sent with OpenZeppelin's `LowLevelCall.callNoReturn(to, amount, "")`. It calls with an output
  size of zero, so the answer is never copied.
- **Test.** Scenario h. A temporary copy of the contract with the old line freezes at gas limits of 2,000,000,
  8,000,000 and 16,000,000 (status 0 every time, `nextLeaf` stays 0). The real contract sends 0.1 ETH to the same
  recipient: mined, `ok = true` (the recipient accepted the ether; its answer is ignored), the leaf is spent.

### 6. One seed = one wallet on one chain

- **What happens.** The message includes `address(this)` and `block.chainid`, so a signature for one wallet or one chain
  is rejected by any other. But if the same root (the same seed) controlled two wallets, leaf 0 would be signed once
  for each of them: two messages with one key. The second wallet's leaf counter is independent, so this happens on the
  owner's very first transfer.
- **Fix.** Use a new seed for every wallet and every chain. The owner tool remembers the wallet address and chain id
  in its state file and refuses to sign for any other.
- **Test.** Scenario d shows that signatures made for another wallet address or for chain id 1 are rejected
  (`wrong signature`). The owner tool's refusal is in the code (`_check_wallet`) but has no test scenario.

## Why this is a stateful scheme, and how SLH-DSA avoids it

Everything in the pitfalls section comes from one fact: the owner must remember which one-time keys are used.
This is a **stateful** hash-based signature, the same family as XMSS and LMS, which NIST standardises in SP 800-208.
Their security depends on the signer never using a one-time key twice, so the state has to be managed with care
(one restored backup with an old counter is enough to break it).

SLH-DSA (FIPS 205, formerly SPHINCS+) is **stateless**. It does not walk through leaves in order. The leaf is chosen
from a hash of the message (with a randomizer), and the key at the bottom is FORS, a *few-time* signature: landing on
the same leaf more than once is expected and stays safe within the limits of the parameter set.
There is no counter to lose, restore from an old backup, or get stuck on.
The price is bigger signatures and more hashing to verify.

## What is not tested

- The last leaf (16,383) and the end of the tree.
- Real networks: everything here runs on local `anvil` nodes.
- Behaviour of geth or other clients for a gas limit below the floor. Only anvil was checked: it accepted the
  transaction and then dropped it without mining.

---

*Educational code, not audited. Do not put real money in it.*
