// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";

/// The simplest reusable quantum-safe wallet: one Merkle root over 2^14 one-time Lamport keys (sha256 only).
/// Every transfer spends the next leaf. Educational code, not audited. Do not put real money in it.
/// A real wallet would also have a generic execute; this one only transfers, to stay short.
/// No ERC-1271: isValidSignature is a view function, it cannot mark a leaf as used.
contract SimplestQuantumSafeWallet {
    using SafeERC20 for IERC20;

    // leaf = sha256(0x00 ‖ publicKey[0] ‖ publicKey[1]), node = sha256(0x01 ‖ left ‖ right)
    bytes32 public immutable root;
    uint256 constant TREE_HEIGHT = 14;
    uint256 constant LEAF_COUNT = 2 ** TREE_HEIGHT; // 16,384 one-time keys
    uint256 public nextLeaf; // leaves are spent strictly in order: 0, 1, 2, ..., LEAF_COUNT - 1

    event Transferred(uint256 leaf, address token, address to, uint256 amount, bool ok);

    constructor(bytes32 treeRoot) {
        root = treeRoot;
    }

    receive() external payable {}

    /// Sends `amount` of `token` (address(0) = ether) to `to`.
    /// Anyone may send this transaction. Only the owner can make the signature.
    function transferTokens(
        address token, address to, uint256 amount, uint256 leaf,
        bytes32[256] calldata signature,         // one revealed secret per bit of the message hash
        bytes32[256][2] calldata publicKey,      // the leaf's one-time key: [0] for bit 0, [1] for bit 1
        bytes32[TREE_HEIGHT] calldata path       // the neighbour on every level, from the leaf up
    ) external {
        require(leaf == nextLeaf && leaf < LEAF_COUNT, "wrong leaf");
        nextLeaf = leaf + 1; // spent now, whatever happens to the transfer below

        // the signed message: this wallet, this chain, this leaf, and the transfer
        uint256 hashBits = uint256(sha256(abi.encode(address(this), block.chainid, leaf, token, to, amount)));

        // 1. Lamport: hash every revealed secret and compare it with the one-time public key
        for (uint256 i = 0; i < 256; i++) {
            uint256 bit = (hashBits >> (255 - i)) & 1; // bit i, from the left
            require(sha256(abi.encodePacked(signature[i])) == publicKey[bit][i], "wrong signature");
        }

        // 2. Merkle: climb from this one-time key to the root
        bytes32 node = sha256(abi.encodePacked(bytes1(0x00), publicKey[0], publicKey[1]));
        for (uint256 level = 0; level < TREE_HEIGHT; level++) {
            if ((leaf >> level) & 1 == 1) node = sha256(abi.encodePacked(bytes1(0x01), path[level], node)); // right child
            else node = sha256(abi.encodePacked(bytes1(0x01), node, path[level])); // left child
        }
        require(node == root, "key not in tree");

        // 3. Transfer. A failed transfer does not revert the transaction:
        // the leaf's signature is public now, so the leaf must stay spent.
        bool ok;
        // not to.call: it would copy the recipient's answer, and a huge answer could freeze the wallet
        if (token == address(0)) ok = LowLevelCall.callNoReturn(to, amount, "");
        else ok = IERC20(token).trySafeTransfer(to, amount); // like safeTransfer, but returns false instead of reverting
        emit Transferred(leaf, token, to, amount, ok);
    }
}
