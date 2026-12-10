"""Compile SimplestQuantumSafeVault.sol, deploy it to a local anvil node with
1 ether inside, and withdraw with a Lamport signature made by vault_owner.py.
Needs: py-solc-x with solc 0.8.24, web3, anvil.   usage: python vault_test.py"""
import hashlib, pathlib, secrets, subprocess, time
import solcx
from vault_owner import generate_keys, message_hash, sign
from web3 import Web3
from web3.exceptions import ContractLogicError

HERE = pathlib.Path(__file__).resolve().parent
PORT = 8599


source = (HERE / 'SimplestQuantumSafeVault.sol').read_text(encoding='utf-8')
compiled = solcx.compile_source(source, output_values=['abi', 'bin'], solc_version='0.8.24',
                                optimize=True, optimize_runs=200)
artifact = next(iter(compiled.values()))

node = subprocess.Popen(['anvil', '--port', str(PORT), '--silent'])
try:
    w3 = Web3(Web3.HTTPProvider(f'http://127.0.0.1:{PORT}'))
    for attempt in range(50):
        if w3.is_connected():
            break
        time.sleep(0.2)
    deployer, relayer, attacker = w3.eth.accounts[0], w3.eth.accounts[1], w3.eth.accounts[2]
    recipient = '0x' + secrets.token_hex(20)
    recipient = Web3.to_checksum_address(recipient)
    one_ether = w3.to_wei(1, 'ether')

    secret_key_0, secret_key_1, public_key_0, public_key_1 = generate_keys()
    factory = w3.eth.contract(abi=artifact['abi'], bytecode=artifact['bin'])
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor(public_key_0, public_key_1).transact(
        {'from': deployer, 'gas': 29_000_000, 'value': one_ether}))
    vault = w3.eth.contract(address=receipt.contractAddress, abi=artifact['abi'])
    print('deploy gas:', receipt.gasUsed, '| vault balance:', w3.from_wei(w3.eth.get_balance(vault.address), 'ether'), 'ether')

    hash_bits = message_hash(bytes.fromhex(recipient[2:]))
    assert hash_bits == vault.functions.messageHash(recipient).call()
    signature = sign(secret_key_0, secret_key_1, hash_bits)

    def reverts(call, sender):
        try:
            call.call({'from': sender})
            return False
        except ContractLogicError as error:
            return str(error)

    print('attacker redirects to himself with the same signature ->', reverts(vault.functions.withdraw(attacker, signature), attacker))
    forged = list(signature); forged[7] = secrets.token_bytes(32)
    print('one secret replaced ->', reverts(vault.functions.withdraw(recipient, forged), attacker))

    receipt = w3.eth.wait_for_transaction_receipt(
        vault.functions.withdraw(recipient, signature).transact({'from': relayer, 'gas': 5_000_000}))
    print('withdraw gas:', receipt.gasUsed, '| status:', receipt.status)
    print('recipient balance:', w3.from_wei(w3.eth.get_balance(recipient), 'ether'), 'ether | vault balance:', w3.eth.get_balance(vault.address))
    print('second withdraw with the same key ->', reverts(vault.functions.withdraw(recipient, signature), relayer))
    assert w3.eth.get_balance(recipient) == one_ether and w3.eth.get_balance(vault.address) == 0
    assert vault.functions.keyUsed().call()
    print('OK')
finally:
    node.terminate()
