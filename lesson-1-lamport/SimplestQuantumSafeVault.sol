// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// The simplest quantum-safe vault.
/// Ether is locked by a Lamport signature (1979): nothing but hashes.
/// Educational code, not audited. Do not put real money in it.
contract SimplestQuantumSafeVault {
    // secretKey0, secretKey1: 256 random secrets each, kept by the owner.
    // publicKey0[i] = sha256(secretKey0[i])   used when bit i is 0
    // publicKey1[i] = sha256(secretKey1[i])   used when bit i is 1
    bytes32[256] public publicKey0;
    bytes32[256] public publicKey1;

    // A Lamport key can sign only once.
    bool public keyUsed;

    /// The owner deploys the vault with the public key
    /// and with the ether to lock (payable).
    constructor(
        bytes32[256] memory ownerPublicKey0,
        bytes32[256] memory ownerPublicKey1
    ) payable {
        publicKey0 = ownerPublicKey0;
        publicKey1 = ownerPublicKey1;
    }

    /// The message the owner signs: the recipient's address.
    /// It means "pay everything to recipient".
    /// The signature fits this vault only: no other vault has this key.
    function messageHash(address recipient)
        public pure returns (uint256)
    {
        return uint256(sha256(abi.encodePacked(recipient)));
    }

    /// Anyone may send this transaction.
    /// Only the owner can produce the signature.
    function withdraw(
        address payable recipient,
        bytes32[256] calldata signature
    ) external {
        require(!keyUsed, "key already used");
        uint256 hashBits = messageHash(recipient);

        for (uint256 i = 0; i < 256; i++) {
            // bit i of the message hash, from the left
            uint256 bit = (hashBits >> (255 - i)) & 1;

            // which published hash must match:
            // publicKey0[i] if the bit is 0, else publicKey1[i]
            bytes32 expected;
            if (bit == 0) {
                expected = publicKey0[i];
            } else {
                expected = publicKey1[i];
            }

            // hash the revealed secret
            bytes32 actual =
                sha256(abi.encodePacked(signature[i]));

            require(actual == expected, "wrong signature");
        }

        keyUsed = true;
        (bool sent, ) = recipient.call{
            value: address(this).balance
        }("");
        require(sent, "transfer failed");
    }
}
