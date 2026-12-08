// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

import {EEZ} from "eez/EEZ.sol";
import {IRollupContract} from "eez/interfaces/IRollup.sol";
import {IERC20} from "openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ProofAdapter} from "./ProofAdapter.sol";

/// @notice SPEC 5.4: the zone's rollup contract on EEZ. Holds the inbox, the withdrawal
///         records, the halt state and the proof adapter, and the zone's public tokens.
contract PolicyContract is IRollupContract {
    struct Params {
        uint64 cadence;
        uint64 skew;
        uint64 forceDelay;
        uint64 slots;
        uint64 adapterTimelock;
        uint256 fee;
    }

    struct Record {
        address token;
        uint128 amount;
        address to;
        bool paid;
    }

    enum Action {
        Halt,
        Resume,
        ChooseAdapter
    }

    /// @notice The fixed nonzero constant reported as the proof adapter's vkey (SPEC 4.14).
    bytes32 public constant VKEY = bytes32(uint256(1));
    uint256 internal constant LEG_DATA = 5077;

    EEZ public immutable eez;
    bytes32 public immutable genesisRoot;
    uint64 public immutable cadence;
    uint64 public immutable skew;
    uint64 public immutable forceDelay;
    uint64 public immutable slots;
    uint64 public immutable adapterTimelock;
    uint256 public immutable fee;
    /// @notice `T ‖ T` of the tag "zone/inbox" (SPEC 4.1).
    bytes32 internal immutable inboxTag;

    uint64 public rollupId;
    address public zoneProxy;

    /// @notice Inbox entry `i` (from 1): its append time and accumulator. `acc[0]` is zero.
    uint64[] internal tau;
    bytes32[] internal acc;
    uint64 public applied;

    Record[] public records;

    bool public halted;
    uint64 public h;
    uint64 public haltStart;
    uint64 public lastHaltEnd;

    address public chosenAdapter;
    uint64 public chosenAt;
    address public previousAdapter;

    uint256 public actionCounter;
    mapping(bytes32 => address) public firstApproval;

    bool internal locked;

    event Appended(uint256 indexed i, uint64 tau, uint8 kind, bytes entry);
    event Recorded(uint256 indexed id, address token, uint128 amount, address to);
    /// @notice One per post, with its `last` and number of records. A follower pairs it with EEZ's
    ///         next `L2ExecutionPerformed` of this rollup in the same transaction for the root.
    event Settled(uint64 last, uint256 records);
    event Paid(uint256 indexed id);
    event Approved(address indexed party, Action action, bytes params, uint256 counter);
    event Acted(Action action, bytes params, uint256 counter);

    error NotEez();
    error AlreadyRegistered();
    error NotGenesis();
    error Fee();
    error Locked();
    error BadAmount();
    error BadEntry();
    error NotRunning();
    error BadTime();
    error BadProofSystems();
    error NotZoneProxy();
    error NoRecord();
    error TransferFailed();
    error NotApprover();
    error StaleApproval();
    error SameApprover();
    error BadAction();

    constructor(EEZ eez_, bytes32 genesisRoot_, ProofAdapter adapter, Params memory p) {
        eez = eez_;
        genesisRoot = genesisRoot_;
        (cadence, skew, forceDelay, slots, adapterTimelock, fee) =
        (p.cadence, p.skew, p.forceDelay, p.slots, p.adapterTimelock, p.fee);
        bytes32 t = sha256(abi.encodePacked(uint64(block.chainid), address(this), "zone/inbox"));
        inboxTag = t;
        tau.push(0);
        acc.push(bytes32(0));
        chosenAdapter = address(adapter);
        previousAdapter = address(adapter);
    }

    modifier lock() {
        if (locked) revert Locked();
        locked = true;
        _;
        locked = false;
    }

    function rollupContractRegistered(uint64 rid, address) external {
        if (msg.sender != address(eez)) revert NotEez();
        if (rollupId != 0) revert AlreadyRegistered();
        (, bytes32 root,) = eez.rollups(rid);
        if (root != genesisRoot) revert NotGenesis();
        rollupId = rid;
        zoneProxy = eez.computeCrossChainProxyAddress(address(0), rid);
    }

    function checkProofSystemsAndGetVkeys(address[] calldata ps) external view returns (bytes32[] memory v) {
        if (ps.length != 1 || ps[0] != currentAdapter()) revert BadProofSystems();
        v = new bytes32[](1);
        v[0] = VKEY;
    }

    /// @return `u64(t) ‖ u64(h) ‖ acc_applied ‖ u64(last) ‖ acc_last`.
    function getCustomData(uint64 t) external view returns (bytes memory) {
        if (halted) revert NotRunning();
        if (t < lastHaltEnd || block.timestamp < t || block.timestamp > t + skew) revert BadTime();
        uint64 n = uint64(tau.length - 1);
        uint64 cap = applied + slots < n ? applied + slots : n;
        uint64 last = applied;
        while (last < cap && tau[last + 1] + forceDelay <= t) last++;
        return abi.encodePacked(t, h, acc[applied], last, acc[last]);
    }

    /// @notice The withdrawal call (SPEC 4.14): 56-byte records `token ‖ u128(amount) ‖ to`.
    function withdraw(bytes calldata recs, uint64 last) external {
        if (msg.sender != zoneProxy) revert NotZoneProxy();
        if (recs.length % 56 != 0) revert BadEntry();
        for (uint256 o; o < recs.length; o += 56) {
            address token = address(bytes20(recs[o:o + 20]));
            uint128 amount = uint128(bytes16(recs[o + 20:o + 36]));
            address to = address(bytes20(recs[o + 36:o + 56]));
            emit Recorded(records.length, token, amount, to);
            records.push(Record(token, amount, to, false));
        }
        applied = last;
        emit Settled(last, recs.length / 56);
    }

    function deposit(IERC20 token, uint256 amount, bytes32 lockHash) external payable lock {
        if (msg.value != fee) revert Fee();
        uint256 before = token.balanceOf(address(this));
        _call(address(token), abi.encodeCall(IERC20.transferFrom, (msg.sender, address(this), amount)));
        uint256 delta = token.balanceOf(address(this)) - before;
        if (delta == 0 || delta >= 2 ** 128) revert BadAmount();
        _append(0, abi.encodePacked(address(token), uint128(delta), lockHash));
    }

    /// @notice Appends a match (kind 1) with its two leg proofs, or a registry update (kind 2).
    function append(uint8 kind, bytes calldata entry, bytes calldata seal0, bytes calldata seal1) external payable {
        if (msg.value != fee) revert Fee();
        if (kind == 1) {
            if (entry.length != 2 * LEG_DATA) revert BadEntry();
            ProofAdapter a = ProofAdapter(currentAdapter());
            a.verifyLeg(seal0, entry[:LEG_DATA]);
            a.verifyLeg(seal1, entry[LEG_DATA:]);
            _append(1, abi.encodePacked(a.legKey(), entry));
        } else if (kind == 2) {
            if (entry.length == 0) revert BadEntry();
            uint8 k = uint8(entry[0]);
            uint256[4] memory len = [uint256(286), 138, 138, 299];
            if (k > 3 || entry.length != len[k]) revert BadEntry();
            _append(2, entry);
        } else {
            revert BadEntry();
        }
    }

    function _append(uint8 kind, bytes memory entry) internal {
        uint256 i = tau.length;
        uint64 now_ = uint64(block.timestamp);
        bytes32 t = inboxTag;
        acc.push(sha256(abi.encodePacked(t, t, acc[i - 1], now_, kind, entry)));
        tau.push(now_);
        emit Appended(i, now_, kind, entry);
    }

    function entries() external view returns (uint256) {
        return tau.length - 1;
    }

    function inboxAt(uint256 i) external view returns (uint64, bytes32) {
        return (tau[i], acc[i]);
    }

    function pay(uint256 id) external lock {
        if (id >= records.length || records[id].paid) revert NoRecord();
        Record storage r = records[id];
        r.paid = true;
        _call(r.token, abi.encodeCall(IERC20.transfer, (r.to, r.amount)));
        emit Paid(id);
    }

    function _call(address token, bytes memory data) internal {
        (bool ok, bytes memory ret) = token.call(data);
        if (!ok || token.code.length == 0 || (ret.length != 0 && (ret.length != 32 || !abi.decode(ret, (bool))))) {
            revert TransferFailed();
        }
    }

    function zoneTime() public view returns (uint64) {
        uint64 now_ = uint64(block.timestamp);
        return now_ - h - (halted ? now_ - haltStart : 0);
    }

    function currentAdapter() public view returns (address) {
        return zoneTime() >= chosenAt + adapterTimelock ? chosenAdapter : previousAdapter;
    }

    function approve(Action action, bytes calldata params, uint256 counter, address adapter) external {
        address cur = currentAdapter();
        if (adapter != cur || counter != actionCounter) revert StaleApproval();
        address[3] memory parties = ProofAdapter(cur).approvalAddresses();
        if (msg.sender != parties[0] && msg.sender != parties[1] && msg.sender != parties[2]) revert NotApprover();
        if (action == Action.Halt ? halted : action == Action.Resume ? !halted : false) revert BadAction();
        // Reverts for an address that is not a proof adapter: an EOA, zero or a typo.
        if (action == Action.ChooseAdapter) ProofAdapter(abi.decode(params, (address))).approvalAddresses();
        emit Approved(msg.sender, action, params, counter);
        bytes32 key = keccak256(abi.encode(action, params, counter, adapter));
        address first = firstApproval[key];
        if (first == address(0)) {
            firstApproval[key] = msg.sender;
            return;
        }
        if (first == msg.sender) revert SameApprover();
        actionCounter = counter + 1;
        uint64 now_ = uint64(block.timestamp);
        if (action == Action.Halt) {
            halted = true;
            haltStart = now_;
        } else if (action == Action.Resume) {
            h += now_ - haltStart;
            lastHaltEnd = now_;
            halted = false;
        } else {
            previousAdapter = cur;
            chosenAdapter = abi.decode(params, (address));
            chosenAt = zoneTime();
        }
        emit Acted(action, params, counter);
    }
}
