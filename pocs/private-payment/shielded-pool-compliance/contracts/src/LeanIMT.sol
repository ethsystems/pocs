// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {HashScheme, SchemeHash} from "./HashScheme.sol";

// Based on zk-kit `@zk-kit/lean-imt.sol` 2.0.1.
// Portions Copyright (c) 2024 Ethereum Foundation, under the MIT License:
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// This file keeps `InternalLeanIMT._insert`, `_has` and `_root` behind the public
// `LeanIMT` wrapper. Upstream hashes with `PoseidonT3` and rejects leaves at or above
// the BN254 modulus; here both go through the caller's `HashScheme`. The
// `PoseidonBn254V1` path is the upstream code, so storage, roots and reverts match,
// except that upstream's `LeafGreaterThanSnarkScalarField` is `LeafNotAWord`: the
// check now depends on the scheme.
// Only the functions the pool and the registry call are kept.

struct LeanIMTData {
    // Tracks the current number of leaves in the tree.
    uint256 size;
    // Represents the current depth of the tree, which can increase as new leaves are inserted.
    uint256 depth;
    // A mapping from each level of the tree to the node value of the last even position at that level.
    // Used for efficient inserts, updates and root calculations.
    mapping(uint256 => uint256) sideNodes;
    // A mapping from leaf values to their respective indices in the tree.
    // This facilitates checks for leaf existence and retrieval of leaf positions.
    mapping(uint256 => uint256) leaves;
}

/// @notice The leaf is not a word of the tree's scheme (`SchemeHash.isWord`).
error LeafNotAWord();
error LeafCannotBeZero();
error LeafAlreadyExists();

/// @title Lean Incremental binary Merkle tree.
/// @dev When a node has no right child, the node's value becomes that of its left
///      child, and the depth grows with the number of leaves. A public library, as
///      upstream, so the pool and the registry link one deployed copy.
library LeanIMT {
    /// @dev Inserts a new leaf into the incremental merkle tree.
    /// @param self: A storage reference to the 'LeanIMTData' struct.
    /// @param scheme: The hash the tree's nodes use; fixed for the life of the tree.
    /// @param leaf: The value of the new leaf to be inserted into the tree.
    /// @return The new hash of the node after the leaf has been inserted.
    function insert(LeanIMTData storage self, HashScheme scheme, uint256 leaf) public returns (uint256) {
        if (!SchemeHash.isWord(scheme, leaf)) {
            revert LeafNotAWord();
        } else if (leaf == 0) {
            revert LeafCannotBeZero();
        } else if (_has(self, leaf)) {
            revert LeafAlreadyExists();
        }

        uint256 index = self.size;

        // Cache tree depth to optimize gas
        uint256 treeDepth = self.depth;

        // A new insertion can increase a tree's depth by at most 1,
        // and only if the number of leaves supported by the current
        // depth is less than the number of leaves to be supported after insertion.
        if (2 ** treeDepth < index + 1) {
            ++treeDepth;
        }

        self.depth = treeDepth;

        uint256 node = leaf;

        for (uint256 level = 0; level < treeDepth;) {
            if ((index >> level) & 1 == 1) {
                node = SchemeHash.hash2(scheme, self.sideNodes[level], node);
            } else {
                self.sideNodes[level] = node;
            }

            unchecked {
                ++level;
            }
        }

        self.size = ++index;

        self.sideNodes[treeDepth] = node;
        self.leaves[leaf] = index;

        return node;
    }

    /// @dev Retrieves the root of the tree from the 'sideNodes' mapping using the
    /// current tree depth.
    /// @param self: A storage reference to the 'LeanIMTData' struct.
    /// @return The root hash of the tree.
    function root(LeanIMTData storage self) public view returns (uint256) {
        return self.sideNodes[self.depth];
    }

    function _has(LeanIMTData storage self, uint256 leaf) private view returns (bool) {
        return self.leaves[leaf] != 0;
    }
}
