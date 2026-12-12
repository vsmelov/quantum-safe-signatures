"""Compile contracts/SimplestQuantumSafeWallet.sol (with OpenZeppelin from lib/openzeppelin-contracts), deploy it to a
local anvil node, fund it with 1 ether and 1,000 test tokens, and run transfers signed by wallet_owner.py:
ether, ERC-20, replays, forgeries, failed transfers, failed transactions.
Needs: py-solc-x with solc 0.8.24, web3, anvil.   usage: python wallet_test.py"""
import hashlib, pathlib, secrets, subprocess, sys, tempfile, time
import solcx
from wallet_owner import (ETHER, LeafNotSpent, Owner, lamport_public_key, lamport_secret_key, lamport_sign,
                          lamport_verify, message)
from web3 import Web3
from web3.exceptions import ContractLogicError

sys.stdout.reconfigure(encoding='utf-8')
HERE = pathlib.Path(__file__).resolve().parent
REMAPPING = '@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/'
# fixed, PUBLIC seeds: tests only (they let the trees come from the cache). A real owner uses 32 random bytes.
TEST_SEED = hashlib.sha256(b'lesson 2 public test seed').digest()
TEST_SEED_2 = hashlib.sha256(b'lesson 2 public test seed 2').digest()
TEST_SEED_3 = hashlib.sha256(b'lesson 2 public test seed 3').digest()

HELPERS = '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract TestToken {        // minimal ERC-20 transfer: returns true, reverts when the balance is too small
    mapping(address => uint256) public balanceOf;
    constructor(address holder, uint256 amount) { balanceOf[holder] = amount; }
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount; balanceOf[to] += amount; return true;
    }
}
contract NoReturnToken {    // like USDT: transfer returns nothing
    mapping(address => uint256) public balanceOf;
    constructor(address holder, uint256 amount) { balanceOf[holder] = amount; }
    function transfer(address to, uint256 amount) external { balanceOf[msg.sender] -= amount; balanceOf[to] += amount; }
}
contract OddAnswerToken {   // answers 2 to everything: not a bool
    fallback() external { assembly { mstore(0, 2) return(0, 32) } }
}
contract RefusesEther { receive() external payable { revert("no ether, thanks"); } }
contract BurnsGas { receive() external payable { while (true) {} } }  // takes all the gas it is given
contract ReturnBomb {      // answers with as much data as half of its gas can pay for
    receive() external payable {
        uint256 g = gasleft(); uint256 words = 64;
        while (3 * words + words * words / 512 < g / 2) words = words * 11 / 10;
        assembly { return(0, mul(words, 32)) }
    }
}'''


NEW_LINE = 'if (token == address(0)) ok = LowLevelCall.callNoReturn(to, amount, "");'
OLD_LINE = 'if (token == address(0)) (ok, ) = to.call{value: amount}("");'


def compile_artifacts() -> dict:
    options = dict(output_values=['abi', 'bin'], solc_version='0.8.24', optimize=True, optimize_runs=200,
                   import_remappings=[REMAPPING], base_path=str(HERE), allow_paths=[str(HERE)])
    source = (HERE / 'contracts' / 'SimplestQuantumSafeWallet.sol').read_text(encoding='utf-8')
    assert source.count(NEW_LINE) == 1
    # a temporary copy with the old ether line, only for scenario h
    old = source.replace(NEW_LINE, OLD_LINE).replace('contract SimplestQuantumSafeWallet', 'contract OldLineWallet')
    compiled = {**solcx.compile_source(source, **options), **solcx.compile_source(old, **options),
                **solcx.compile_source(HELPERS, **options)}
    return {name.split(':')[-1]: artifact for name, artifact in compiled.items()}


ARTIFACTS = None
short = lambda address: address[:6] + '…' + address[-4:]
random_address = lambda: Web3.to_checksum_address('0x' + secrets.token_hex(20))
ether = lambda amount: Web3.to_wei(amount, 'ether')


class Chain:
    """One anvil node, a wallet on it, and the relayer's helpers."""
    def __init__(self, port: int, owner: Owner, *anvil_options: str):
        self.node = subprocess.Popen(['anvil', '--port', str(port), '--silent', *anvil_options])
        self.w3 = Web3(Web3.HTTPProvider(f'http://127.0.0.1:{port}'))
        for attempt in range(50):
            if self.w3.is_connected():
                break
            time.sleep(0.2)
        self.deployer, self.relayer = self.w3.eth.accounts[0], self.w3.eth.accounts[1]
        self.wallet, self.deploy_receipt = self.deploy('SimplestQuantumSafeWallet', owner.root)
        self.w3.eth.wait_for_transaction_receipt(
            self.w3.eth.send_transaction({'from': self.deployer, 'to': self.wallet.address, 'value': ether(1)}))
        assert self.wallet.functions.root().call() == owner.root and self.next_leaf() == 0

    def deploy(self, name, *args):
        factory = self.w3.eth.contract(abi=ARTIFACTS[name]['abi'], bytecode=ARTIFACTS[name]['bin'])
        receipt = self.w3.eth.wait_for_transaction_receipt(factory.constructor(*args).transact({'from': self.deployer}))
        return self.w3.eth.contract(address=receipt.contractAddress, abi=ARTIFACTS[name]['abi']), receipt

    def next_leaf(self) -> int:
        return self.wallet.functions.nextLeaf().call()

    def send(self, arguments, gas=5_000_000, wallet=None):
        """The relayer sends the owner's signed transfer with this gas limit; returns the receipt (no checks)."""
        return self.w3.eth.wait_for_transaction_receipt(
            (wallet or self.wallet).functions.transferTokens(*arguments).transact({'from': self.relayer, 'gas': gas}))

    def transfer(self, arguments, gas=5_000_000):
        """Send, require success; returns (receipt, ok from the Transferred event)."""
        receipt = self.send(arguments, gas)
        assert receipt.status == 1, 'transferTokens reverted'
        event = self.wallet.events.Transferred().process_receipt(receipt)[0]
        assert [event.args.token, event.args.to, event.args.amount, event.args.leaf] == arguments[:4]
        return receipt, event.args.ok

    def rejected(self, label, arguments):
        """The call must revert; prints the reason."""
        try:
            self.wallet.functions.transferTokens(*arguments).call({'from': self.relayer, 'gas': 5_000_000})
        except ContractLogicError as error:
            print(f'{label}: rejected ({error.message.removeprefix("execution reverted: ")})')
            return
        raise AssertionError(f'{label}: accepted, but must be rejected')

    def calldata(self, arguments) -> bytes:
        return bytes.fromhex(self.wallet.encode_abi('transferTokens', args=arguments)[2:])

    def stop(self):
        self.node.terminate()


def floor_of(calldata: bytes) -> int:
    """EIP-7623 (Prague+): the gas limit must be at least 21,000 + 10 gas per calldata token."""
    zeros = calldata.count(0)
    return 21_000 + 10 * (zeros + 4 * (len(calldata) - zeros))


def refuses_other_transfer(owner: Owner, wallet, leaf: int) -> None:
    try:
        owner.sign(wallet, ETHER, random_address(), ether(0.5))
    except LeafNotSpent:
        print(f'owner, asked to sign another transfer with leaf {leaf}: refuses (leaf {leaf} is signed and not spent)')
        return
    raise AssertionError('the owner signed a second message with one leaf')


def main():
    global ARTIFACTS
    ARTIFACTS = compile_artifacts()
    state_dir = tempfile.TemporaryDirectory()
    state_file = pathlib.Path(state_dir.name) / 'owner-state.json'

    print('owner: one 32-byte seed -> 2^14 = 16,384 one-time Lamport keys -> Merkle root ...')
    started = time.time()
    owner = Owner(TEST_SEED, state_file)  # all CPU cores the first time, then from the disk cache
    print(f'root: 0x{owner.root.hex()} ({time.time() - started:.1f} s)')

    chain = Chain(8598, owner, '--steps-tracing')  # latest hardfork; steps: to split the gas
    try:
        w3, wallet = chain.w3, chain.wallet
        chain_id = w3.eth.chain_id
        token, _ = chain.deploy('TestToken', wallet.address, 1000)
        eth_balance = lambda address: w3.from_wei(w3.eth.get_balance(address), 'ether')
        print(f'wallet {wallet.address} on chain {chain_id}: {eth_balance(wallet.address)} ETH, '
              f'{token.functions.balanceOf(wallet.address).call()} TT (test token), nextLeaf 0')

        print('\n--- a) leaf 0: ether')
        recipient = random_address()
        leaf_0 = owner.sign(wallet, ETHER, recipient, ether(0.1))
        ether_receipt, ok = chain.transfer(leaf_0)
        assert ok and w3.eth.get_balance(recipient) == ether(0.1) and chain.next_leaf() == 1
        print(f'leaf 0: 0.1 ETH → {short(recipient)}: ok | recipient has {eth_balance(recipient)} ETH, nextLeaf 1')

        print('\n--- b) leaf 1: ERC-20')
        token_recipient = random_address()
        token_receipt, ok = chain.transfer(owner.sign(wallet, token.address, token_recipient, 250))
        assert ok and token.functions.balanceOf(token_recipient).call() == 250 and chain.next_leaf() == 2
        print(f'leaf 1: 250 TT → {short(token_recipient)}: ok | recipient has 250 TT, '
              f'wallet {token.functions.balanceOf(wallet.address).call()} TT, nextLeaf 2')

        print('\n--- c) replay and wrong order')
        chain.rejected('replay leaf 0', leaf_0)
        recipient_2 = random_address()
        leaf_2 = owner.sign(wallet, ETHER, recipient_2, ether(0.2))
        chain.rejected('leaf 2 signature sent as leaf 3', leaf_2[:3] + [3] + leaf_2[4:])

        print('\n--- d) forgeries against the leaf 2 signature (0.2 ETH → recipient 2)')
        token_, to, amount, leaf, signature, public_key, path = leaf_2
        chain.rejected('same signature, token = TT instead of ether', [token.address, to, amount, leaf, signature, public_key, path])
        chain.rejected('same signature, to = attacker', [token_, random_address(), amount, leaf, signature, public_key, path])
        chain.rejected('same signature, amount = 1 ETH', [token_, to, ether(1), leaf, signature, public_key, path])
        chain.rejected('signature made for another wallet address',
                       owner.sign_at_leaf_for_tests(2, random_address(), chain_id, token_, to, amount))
        chain.rejected('signature made for chainId 1', owner.sign_at_leaf_for_tests(2, wallet.address, 1, token_, to, amount))
        # the attacker's own one-time key, a correct Lamport signature with it, and the owner's path of leaf 2
        attacker_key = lamport_secret_key(secrets.token_bytes(32), 0)
        attacker_public_key = lamport_public_key(attacker_key)
        signed = message(wallet.address, chain_id, 2, token_, to, amount)
        attacker_signature = lamport_sign(attacker_key, signed)
        assert lamport_verify(attacker_public_key, signed, attacker_signature)
        chain.rejected('attacker\'s own one-time key (valid Lamport), owner\'s path',
                       [token_, to, amount, 2, attacker_signature, attacker_public_key, path])
        receipt, ok = chain.transfer(leaf_2)
        assert ok and w3.eth.get_balance(recipient_2) == ether(0.2) and chain.next_leaf() == 3
        print(f'leaf 2 as signed: 0.2 ETH → {short(recipient_2)}: ok, nextLeaf 3')

        print('\n--- e) the recipient refuses ether: the leaf is spent anyway (the bug of lesson 1 is closed)')
        refuser, _ = chain.deploy('RefusesEther')
        before = w3.eth.get_balance(wallet.address)
        leaf_3 = owner.sign(wallet, ETHER, refuser.address, ether(0.3))
        receipt, ok = chain.transfer(leaf_3)
        assert not ok and chain.next_leaf() == 4 and w3.eth.get_balance(wallet.address) == before
        assert w3.eth.get_balance(refuser.address) == 0
        print(f'leaf 3: 0.3 ETH → RefusesEther({short(refuser.address)}): transaction mined, ok = false '
              f'| ether stays: wallet {eth_balance(wallet.address)} ETH, nextLeaf 4')
        chain.rejected('replay leaf 3', leaf_3)
        recipient_4 = random_address()
        receipt, ok = chain.transfer(owner.sign(wallet, ETHER, recipient_4, ether(0.1)))
        assert ok and w3.eth.get_balance(recipient_4) == ether(0.1) and chain.next_leaf() == 5
        print(f'leaf 4: 0.1 ETH → {short(recipient_4)}: ok, nextLeaf 5')

        print('\n--- e2) more tokens than the wallet has (trySafeTransfer): ok = false, the leaf is spent')
        receipt, ok = chain.transfer(owner.sign(wallet, token.address, token_recipient, 10_000))
        assert not ok and chain.next_leaf() == 6 and token.functions.balanceOf(wallet.address).call() == 750
        print(f'leaf 5: 10,000 TT → {short(token_recipient)}: transaction mined, ok = false '
              f'| wallet still has 750 TT, nextLeaf 6')

        print('\n--- e3) the token answers in an unusual way (trySafeTransfer)')
        no_return, _ = chain.deploy('NoReturnToken', wallet.address, 1000)
        receipt, ok = chain.transfer(owner.sign(wallet, no_return.address, token_recipient, 100))
        assert ok and no_return.functions.balanceOf(token_recipient).call() == 100 and chain.next_leaf() == 7
        print(f'leaf 6: 100 USDT-like tokens (transfer returns nothing) → {short(token_recipient)}: ok, nextLeaf 7')
        odd, _ = chain.deploy('OddAnswerToken')
        receipt, ok = chain.transfer(owner.sign(wallet, odd.address, token_recipient, 100))
        assert not ok and chain.next_leaf() == 8
        print('leaf 7: token that answers 2 instead of true/false: transaction mined, ok = false, nextLeaf 8')
        no_code = random_address()
        receipt, ok = chain.transfer(owner.sign(wallet, no_code, token_recipient, 100))
        assert not ok and chain.next_leaf() == 9
        print(f'leaf 8: "token" {short(no_code)} with no code: transaction mined, ok = false, nextLeaf 9')
        assert w3.eth.get_balance(wallet.address) == ether(0.6)
        print(f'wallet balance: {eth_balance(wallet.address)} ETH (1 - 0.1 - 0.2 - 0.1), '
              f'{token.functions.balanceOf(wallet.address).call()} TT (1,000 - 250)')

        print('\n--- g) the transaction fails: send the same signature again, never sign the leaf anew')
        recipient_9 = random_address()
        leaf_9 = owner.sign(wallet, ETHER, recipient_9, ether(0.05))
        floor = floor_of(chain.calldata(leaf_9))
        # anvil takes it (returns a hash) and then drops it when building the block; geth refuses it at once
        answer = w3.provider.make_request('eth_sendTransaction', [{
            'from': chain.relayer, 'to': wallet.address, 'gas': hex(900_000), 'data': '0x' + chain.calldata(leaf_9).hex()}])
        w3.provider.make_request('evm_mine', [])
        dropped = 'result' not in answer or w3.provider.make_request('eth_getTransactionByHash', [answer['result']])['result'] is None
        assert dropped and chain.next_leaf() == 9
        print(f'leaf 9 sent with gas limit 900,000 (< EIP-7623 floor {floor:,}): never mined, nextLeaf 9 '
              f'| but the node has seen the signature')
        refuses_other_transfer(owner, wallet, 9)
        again = Owner(TEST_SEED, state_file).pending(wallet)  # a fresh start from the state file
        assert again == leaf_9
        print('pending() after a restart, from the state file: the same signature for leaf 9')
        receipt, ok = chain.transfer(again)
        assert ok and w3.eth.get_balance(recipient_9) == ether(0.05) and chain.next_leaf() == 10
        print(f'leaf 9 sent again with gas limit 5,000,000: 0.05 ETH → {short(recipient_9)}: ok, nextLeaf 10')
        recipient_10 = random_address()
        receipt, ok = chain.transfer(owner.sign(wallet, ETHER, recipient_10, ether(0.05)))
        assert ok and chain.next_leaf() == 11 and owner.pending(wallet) is None
        print(f'leaf 10: 0.05 ETH → {short(recipient_10)}: ok, nextLeaf 11')

        print('\n--- g-grief) the recipient burns all the gas it gets; the smallest gas limit the node accepts')
        burner, _ = chain.deploy('BurnsGas')
        leaf_11 = owner.sign(wallet, ETHER, burner.address, ether(0.1))
        floor = floor_of(chain.calldata(leaf_11))
        receipt, ok = chain.transfer(leaf_11, gas=floor)
        assert not ok and chain.next_leaf() == 12
        print(f'leaf 11: 0.1 ETH → BurnsGas, gas limit = floor {floor:,}: mined, ok = false, nextLeaf 12 '
              f'| the 1/64 left after the call paid for the event')

        print('\n--- h) return bomb: the recipient answers with a huge block of data')
        bomb, _ = chain.deploy('ReturnBomb')
        owner_3 = Owner(TEST_SEED_3)
        old_wallet, _ = chain.deploy('OldLineWallet', owner_3.root)
        w3.eth.wait_for_transaction_receipt(
            w3.eth.send_transaction({'from': chain.deployer, 'to': old_wallet.address, 'value': ether(1)}))
        leaf_0_old = owner_3.sign(old_wallet, ETHER, bomb.address, ether(0.1))
        for gas in (2_000_000, 8_000_000, 16_000_000):
            receipt = chain.send(leaf_0_old, gas=gas, wallet=old_wallet)
            assert receipt.status == 0 and receipt.gasUsed == gas and old_wallet.functions.nextLeaf().call() == 0
            print(f'old line (ok, ) = to.call{{value: amount}}(""), gas limit {gas:,}: out of gas, status 0, nextLeaf 0')
        print('  -> that leaf can never be spent and no other leaf is accepted: the wallet is frozen')
        receipt, ok = chain.transfer(owner.sign(wallet, ETHER, bomb.address, ether(0.1)))
        # the bomb accepts the ether and returns normally: the transfer worked, its answer is simply not read
        assert ok and w3.eth.get_balance(bomb.address) == ether(0.1) and chain.next_leaf() == 13
        print(f'LowLevelCall.callNoReturn, leaf 12: 0.1 ETH → ReturnBomb, gas limit 5,000,000: mined, ok = true '
              f'(the ether arrived, the answer is ignored), nextLeaf 13')

        print('\n--- f) gas and size')
        print(f'deploy: {chain.deploy_receipt.gasUsed:,} gas | runtime code {len(w3.eth.get_code(wallet.address)):,} bytes')

        def gas_report(label, receipt):
            calldata = bytes(w3.eth.get_transaction(receipt.transactionHash).input)
            zeros = calldata.count(0)
            nonzeros = len(calldata) - zeros
            standard = 4 * zeros + 16 * nonzeros  # calldata price before EIP-7623
            floor = floor_of(calldata)
            logs = w3.provider.make_request('debug_traceTransaction', [Web3.to_hex(receipt.transactionHash),
                                            {'disableStack': True, 'disableMemory': True, 'disableStorage': True}])['result']['structLogs']
            execution = logs[0]['gas'] - (logs[-1]['gas'] - logs[-1]['gasCost'])
            assert receipt.gasUsed == max(21_000 + standard + execution, floor)
            charged = 'the floor: calldata alone sets the price' if floor > 21_000 + standard + execution else 'the old price'
            print(f'{label}: {receipt.gasUsed:,} gas')
            print(f'  calldata: {len(calldata):,} bytes ({nonzeros:,} non-zero, {zeros:,} zero)')
            print(f'  old price: 21,000 + calldata {standard:,} + execution {execution:,} = {21_000 + standard + execution:,}')
            print(f'  EIP-7623 floor: 21,000 + 10 × {zeros + 4 * nonzeros:,} tokens = {floor:,}')
            print(f'  charged: {receipt.gasUsed:,} = {charged}')

        gas_report('transfer 0.1 ETH (leaf 0)', ether_receipt)
        gas_report('transfer 250 TT (leaf 1)', token_receipt)
        print('  calldata = selector 4 + token, to, amount, leaf 4×32 + signature 256×32 = 8,192'
              ' + one-time public key 2×256×32 = 16,384 + path 14×32 = 448')
    finally:
        chain.stop()

    print('\n--- g on a chain without the EIP-7623 floor (anvil --hardfork cancun): an out-of-gas transaction is mined')
    owner_2 = Owner(TEST_SEED_2, pathlib.Path(state_dir.name) / 'owner-2-state.json')
    old = Chain(8597, owner_2, '--hardfork', 'cancun')
    try:
        wallet = old.wallet
        recipient = random_address()
        leaf_0 = owner_2.sign(wallet, ETHER, recipient, ether(0.1))
        receipt = old.send(leaf_0, gas=600_000)
        in_block = bytes(old.w3.eth.get_transaction(receipt.transactionHash).input) == old.calldata(leaf_0)
        assert receipt.status == 0 and old.next_leaf() == 0 and in_block
        print(f'leaf 0 sent with gas limit 600,000: mined in block {receipt.blockNumber} with status 0 (out of gas), '
              f'nextLeaf 0 | the full signature is now public in that block')
        refuses_other_transfer(owner_2, wallet, 0)
        receipt, ok = old.transfer(owner_2.pending(wallet))
        assert ok and old.w3.eth.get_balance(recipient) == ether(0.1) and old.next_leaf() == 1
        print(f'leaf 0 sent again with gas limit 5,000,000: 0.1 ETH → {short(recipient)}: ok, nextLeaf 1')
        recipient = random_address()
        receipt, ok = old.transfer(owner_2.sign(wallet, ETHER, recipient, ether(0.1)))
        assert ok and old.next_leaf() == 2
        print(f'leaf 1: 0.1 ETH → {short(recipient)}: ok, nextLeaf 2')

        burner, _ = old.deploy('BurnsGas')
        leaf_2 = owner_2.sign(wallet, ETHER, burner.address, ether(0.1))
        estimate = old.wallet.functions.transferTokens(*leaf_2).estimate_gas({'from': old.relayer})
        tight = estimate - 2_000
        receipt = old.send(leaf_2, gas=tight)
        print(f'leaf 2: 0.1 ETH → BurnsGas, gas limit {tight:,} (estimate {estimate:,} - 2,000): '
              f'status {receipt.status}, nextLeaf {old.next_leaf()}')
        if receipt.status == 0:
            assert old.next_leaf() == 2
            receipt, ok = old.transfer(owner_2.pending(wallet), gas=estimate)
            assert not ok and old.next_leaf() == 3
            print(f'leaf 2 sent again with the estimate {estimate:,}: mined, ok = false, nextLeaf 3')
    finally:
        old.stop()
    print('\nOK')


if __name__ == '__main__':  # the tree is built by worker processes, which import this file
    main()
