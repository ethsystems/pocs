// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

/// Tests of the policy contract (SPEC 4.13, 4.14, 5.4). The proof adapter calls RISC Zero's mock
/// verifier, so every seal is a mock seal: these tests check the policy contract's own checks
/// (time, fee, lengths, records, halt, approvals, adapter timelock), not proof soundness.
/// `cadence` has no check here: SPEC 5.3 step 3 puts it in the batch statement.

import {Test} from "forge-std/Test.sol";
import {ERC20} from "openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "openzeppelin/contracts/token/ERC20/IERC20.sol";
import {EEZ, ProofSystemBatchPerVerificationEntries, RollupIdWithProofSystems} from "eez/EEZ.sol";
import {
    ExecutionEntry,
    RollupUpdate,
    L2ToL1Call,
    ExpectedL1ToL2Call,
    StaticExecutionEntry,
    ExpectedRootPerRollup
} from "eez/interfaces/IEEZ.sol";
import {VerificationFailed} from "risc0/IRiscZeroVerifier.sol";
import {RiscZeroMockVerifier} from "risc0/test/RiscZeroMockVerifier.sol";
import {ProofAdapter} from "../src/ProofAdapter.sol";
import {PolicyContract} from "../src/PolicyContract.sol";

/// ERC-20 fake whose transfers can return false, revert, return no data, burn one unit on
/// arrival, or call back into another contract once.
contract FakeToken is ERC20 {
    enum Mode {
        Normal,
        ReturnFalse,
        Revert,
        EmptyReturn,
        BurnOne,
        Reenter
    }

    Mode public mode;
    address internal target;
    bytes internal data;
    bytes public reentryResult;

    constructor() ERC20("Fake", "FAKE") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function setMode(Mode m) external {
        mode = m;
    }

    /// The next transfer first calls `target` with `data` and this contract's ETH.
    function arm(address target_, bytes calldata data_) external {
        (mode, target, data) = (Mode.Reenter, target_, data_);
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        _before();
        if (mode == Mode.ReturnFalse) return false;
        super.transfer(to, amount);
        if (mode == Mode.EmptyReturn) {
            assembly {
                return(0, 0)
            }
        }
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        _before();
        if (mode == Mode.ReturnFalse) return false;
        super.transferFrom(from, to, amount);
        if (mode == Mode.BurnOne) _burn(to, 1);
        return true;
    }

    function _before() internal {
        if (mode == Mode.Revert) revert("fake");
        if (mode == Mode.Reenter) {
            mode = Mode.Normal;
            (, bytes memory r) = target.call{value: address(this).balance}(data);
            reentryResult = r;
        }
    }
}

contract PolicyContractTest is Test {
    // SPEC 4.2 defaults, as in deployments.toml.
    uint64 constant CADENCE = 30;
    uint64 constant SKEW = 300;
    uint64 constant FORCE_DELAY = 600;
    uint64 constant SLOTS = 32;
    uint64 constant TIMELOCK = 172800;
    uint256 constant FEE = 0.01 ether;

    uint256 constant LEG_DATA = 5077;
    uint64 constant START = 1_700_000_000;
    bytes32 constant GENESIS = bytes32(uint256(0xabc));
    bytes32 constant NEXT = bytes32(uint256(0xdef));
    bytes32 constant BATCH_KEY = keccak256("batch program");
    bytes32 constant LEG_KEY = keccak256("leg program");
    bytes32 constant LEG_KEY_B = keccak256("leg program b");

    address constant A1 = address(0xa1);
    address constant A2 = address(0xa2);
    address constant A3 = address(0xa3);
    address constant B3 = address(0xb3);
    address constant USER = address(0x5e9);

    EEZ eez;
    RiscZeroMockVerifier verifier;
    ProofAdapter adapter;
    /// Shares A1 and A2 with `adapter`; its third party is B3.
    ProofAdapter adapterB;
    PolicyContract policy;
    FakeToken token;
    uint64 rid;

    function setUp() public {
        vm.warp(START);
        // Deploy.s.sol order: EEZ, verifier, adapter, policy, registration.
        eez = new EEZ(makeAddr("recovery"));
        verifier = new RiscZeroMockVerifier(bytes4(0xffffffff));
        adapter = new ProofAdapter(verifier, BATCH_KEY, LEG_KEY, [A1, A2, A3]);
        adapterB = new ProofAdapter(verifier, keccak256("batch program b"), LEG_KEY_B, [A1, A2, B3]);
        policy = new PolicyContract(eez, GENESIS, adapter, _params());
        rid = eez.registerRollup(address(policy), GENESIS);

        token = new FakeToken();
        token.mint(USER, 1000);
        vm.prank(USER);
        token.approve(address(policy), type(uint256).max);
        vm.deal(USER, 100 ether);
    }

    function _params() internal pure returns (PolicyContract.Params memory) {
        return PolicyContract.Params({
            cadence: CADENCE, skew: SKEW, forceDelay: FORCE_DELAY, slots: SLOTS, adapterTimelock: TIMELOCK, fee: FEE
        });
    }

    /// SPEC 4.1 and 4.13: `acc_i = SHA-256(T ‖ T ‖ acc_{i-1} ‖ u64(τ_i) ‖ u8(kind) ‖ entry_i)`.
    function _acc(bytes32 prev, uint64 tau, uint8 kind, bytes memory entry) internal view returns (bytes32) {
        bytes32 t = sha256(abi.encodePacked(uint64(block.chainid), address(policy), "zone/inbox"));
        return sha256(abi.encodePacked(t, t, prev, tau, kind, entry));
    }

    function _registryUpdate(uint8 k, uint256 len) internal pure returns (bytes memory e) {
        e = new bytes(len);
        if (len > 0) e[0] = bytes1(k);
    }

    function _appendRegistryUpdate() internal returns (bytes memory e) {
        e = _registryUpdate(1, 138);
        vm.prank(USER);
        policy.append{value: FEE}(2, e, "", "");
    }

    function _legs() internal pure returns (bytes memory leg0, bytes memory leg1) {
        leg0 = new bytes(LEG_DATA);
        leg1 = new bytes(LEG_DATA);
        leg0[0] = 0x01;
        leg1[0] = 0x02;
    }

    function _seal(bytes32 key, bytes memory legData) internal view returns (bytes memory) {
        return verifier.mockProve(key, sha256(legData)).seal;
    }

    function _approve(address who, PolicyContract.Action a, bytes memory p) internal {
        uint256 c = policy.actionCounter();
        address cur = policy.currentAdapter();
        vm.prank(who);
        policy.approve(a, p, c, cur);
    }

    function _act(PolicyContract.Action a, bytes memory p) internal {
        _approve(A1, a, p);
        _approve(A2, a, p);
    }

    function _halt() internal {
        _act(PolicyContract.Action.Halt, "");
    }

    function _resume() internal {
        _act(PolicyContract.Action.Resume, "");
    }

    function _choose(address a) internal {
        _act(PolicyContract.Action.ChooseAdapter, abi.encode(a));
    }

    function _withdraw(bytes memory recs, uint64 last) internal {
        address proxy = policy.zoneProxy();
        vm.prank(proxy);
        policy.withdraw(recs, last);
    }

    function _record(address tok, uint128 amount, address to) internal pure returns (bytes memory) {
        return abi.encodePacked(tok, amount, to);
    }

    /// Stores one record of 10 units of `token` to `to`, held by the policy contract.
    function _storeRecord(address to) internal {
        token.mint(address(policy), 10);
        _withdraw(_record(address(token), 10, to), 0);
    }

    function _customData(uint64 t, uint64 h, uint64 applied, uint64 last) internal view returns (bytes memory) {
        (, bytes32 accApplied) = policy.inboxAt(applied);
        (, bytes32 accLast) = policy.inboxAt(last);
        return abi.encodePacked(t, h, accApplied, last, accLast);
    }

    function test_constructor_keepsInputsAndStartsWithDeployedAdapterChosenAndPrevious() public view {
        assertEq(address(policy.eez()), address(eez));
        assertEq(policy.genesisRoot(), GENESIS);
        assertEq(policy.cadence(), CADENCE);
        assertEq(policy.skew(), SKEW);
        assertEq(policy.forceDelay(), FORCE_DELAY);
        assertEq(policy.slots(), SLOTS);
        assertEq(policy.adapterTimelock(), TIMELOCK);
        assertEq(policy.fee(), FEE);
        assertEq(policy.chosenAdapter(), address(adapter));
        assertEq(policy.previousAdapter(), address(adapter));
        assertEq(policy.currentAdapter(), address(adapter));
    }

    function test_rollupContractRegistered_storesRollupIdAndZoneProxyOfSourceZero() public view {
        assertEq(policy.rollupId(), rid);
        assertEq(policy.zoneProxy(), eez.computeCrossChainProxyAddress(address(0), rid));
    }

    function test_rollupContractRegistered_revertsWhenNotFromEez() public {
        PolicyContract fresh = new PolicyContract(eez, GENESIS, adapter, _params());
        vm.expectRevert(PolicyContract.NotEez.selector);
        fresh.rollupContractRegistered(1, address(this));
    }

    function test_rollupContractRegistered_revertsWhenAlreadyRegistered() public {
        vm.expectRevert(PolicyContract.AlreadyRegistered.selector);
        eez.registerRollup(address(policy), GENESIS);
    }

    function test_rollupContractRegistered_revertsWhenRootIsNotGenesis() public {
        PolicyContract fresh = new PolicyContract(eez, GENESIS, adapter, _params());
        vm.expectRevert(PolicyContract.NotGenesis.selector);
        eez.registerRollup(address(fresh), NEXT);
    }

    function test_checkProofSystems_returnsFixedVkeyForCurrentAdapterAlone() public view {
        address[] memory ps = new address[](1);
        ps[0] = address(adapter);
        bytes32[] memory v = policy.checkProofSystemsAndGetVkeys(ps);
        assertEq(v.length, 1);
        assertEq(v[0], bytes32(uint256(1)));
    }

    function test_checkProofSystems_revertsForOtherAdapter() public {
        address[] memory ps = new address[](1);
        ps[0] = address(adapterB);
        vm.expectRevert(PolicyContract.BadProofSystems.selector);
        policy.checkProofSystemsAndGetVkeys(ps);
    }

    function test_checkProofSystems_revertsForCurrentAdapterTwice() public {
        address[] memory ps = new address[](2);
        (ps[0], ps[1]) = (address(adapter), address(adapter));
        vm.expectRevert(PolicyContract.BadProofSystems.selector);
        policy.checkProofSystemsAndGetVkeys(ps);
    }

    function test_checkProofSystems_revertsForNoProofSystem() public {
        vm.expectRevert(PolicyContract.BadProofSystems.selector);
        policy.checkProofSystemsAndGetVkeys(new address[](0));
    }

    function test_checkProofSystems_acceptsChosenAdapterOnlyAfterTimelock() public {
        _choose(address(adapterB));
        address[] memory ps = new address[](1);
        ps[0] = address(adapterB);
        vm.expectRevert(PolicyContract.BadProofSystems.selector);
        policy.checkProofSystemsAndGetVkeys(ps);
        vm.warp(START + TIMELOCK);
        assertEq(policy.checkProofSystemsAndGetVkeys(ps)[0], bytes32(uint256(1)));
    }

    function test_getCustomData_acceptsTAtBlockTimeWith88ByteLayout() public view {
        bytes memory d = policy.getCustomData(START);
        assertEq(d.length, 88);
        assertEq(d, abi.encodePacked(START, uint64(0), bytes32(0), uint64(0), bytes32(0)));
    }

    function test_getCustomData_revertsWhenTAfterBlockTime() public {
        vm.expectRevert(PolicyContract.BadTime.selector);
        policy.getCustomData(START + 1);
    }

    function test_getCustomData_acceptsBlockTimeAtTPlusSkew() public view {
        policy.getCustomData(START - SKEW);
    }

    function test_getCustomData_revertsWhenBlockTimePastTPlusSkew() public {
        vm.expectRevert(PolicyContract.BadTime.selector);
        policy.getCustomData(START - SKEW - 1);
    }

    function test_getCustomData_revertsWhileHalted() public {
        _halt();
        vm.expectRevert(PolicyContract.NotRunning.selector);
        policy.getCustomData(START);
    }

    function test_getCustomData_revertsWhenTBeforeLastHaltEnd() public {
        _halt();
        vm.warp(START + 100);
        _resume();
        vm.expectRevert(PolicyContract.BadTime.selector);
        policy.getCustomData(START + 99);
    }

    function test_getCustomData_acceptsTAtLastHaltEndAndReportsH() public {
        _halt();
        vm.warp(START + 100);
        _resume();
        assertEq(policy.getCustomData(START + 100), _customData(START + 100, 100, 0, 0));
    }

    function test_getCustomData_entryNotDueOneSecondBeforeForceDelay() public {
        _appendRegistryUpdate();
        vm.warp(START + FORCE_DELAY);
        assertEq(policy.getCustomData(START + FORCE_DELAY - 1), _customData(START + FORCE_DELAY - 1, 0, 0, 0));
    }

    function test_getCustomData_entryDueAtForceDelay() public {
        _appendRegistryUpdate();
        vm.warp(START + FORCE_DELAY);
        assertEq(policy.getCustomData(START + FORCE_DELAY), _customData(START + FORCE_DELAY, 0, 0, 1));
    }

    function test_getCustomData_dueCountStopsAtFirstEntryNotDue() public {
        _appendRegistryUpdate();
        vm.warp(START + 1);
        _appendRegistryUpdate();
        vm.warp(START + FORCE_DELAY);
        assertEq(policy.getCustomData(START + FORCE_DELAY), _customData(START + FORCE_DELAY, 0, 0, 1));
    }

    function test_getCustomData_capsLastAtAppliedPlusSlots() public {
        for (uint256 i; i <= SLOTS; i++) {
            _appendRegistryUpdate();
        }
        vm.warp(START + FORCE_DELAY);
        uint64 t = START + FORCE_DELAY;
        assertEq(policy.getCustomData(t), _customData(t, 0, 0, SLOTS));
        _withdraw("", SLOTS);
        assertEq(policy.getCustomData(t), _customData(t, 0, SLOTS, SLOTS + 1));
    }

    function test_deposit_revertsWhenFeeShort() public {
        vm.prank(USER);
        vm.expectRevert(PolicyContract.Fee.selector);
        policy.deposit{value: FEE - 1}(token, 1, 0);
    }

    function test_deposit_revertsWhenFeeOver() public {
        vm.prank(USER);
        vm.expectRevert(PolicyContract.Fee.selector);
        policy.deposit{value: FEE + 1}(token, 1, 0);
    }

    function test_deposit_appendsMeasuredChangeAndHoldsFee() public {
        token.setMode(FakeToken.Mode.BurnOne);
        bytes32 lockHash = keccak256("lock");
        bytes memory entry = abi.encodePacked(address(token), uint128(99), lockHash);
        vm.expectEmit(address(policy));
        emit PolicyContract.Appended(1, START, 0, entry);
        vm.prank(USER);
        policy.deposit{value: FEE}(token, 100, lockHash);

        assertEq(entry.length, 68);
        assertEq(policy.entries(), 1);
        (uint64 tau, bytes32 acc) = policy.inboxAt(1);
        assertEq(tau, START);
        assertEq(acc, _acc(0, START, 0, entry));
        assertEq(address(policy).balance, FEE);
    }

    function test_deposit_revertsWhenChangeIsZero() public {
        vm.prank(USER);
        vm.expectRevert(PolicyContract.BadAmount.selector);
        policy.deposit{value: FEE}(token, 0, 0);
    }

    function test_deposit_acceptsChangeOf2Pow128Minus1() public {
        token.mint(USER, 2 ** 128);
        vm.prank(USER);
        policy.deposit{value: FEE}(token, 2 ** 128 - 1, 0);
        assertEq(policy.entries(), 1);
    }

    function test_deposit_revertsWhenChangeIs2Pow128() public {
        token.mint(USER, 2 ** 128);
        vm.prank(USER);
        vm.expectRevert(PolicyContract.BadAmount.selector);
        policy.deposit{value: FEE}(token, 2 ** 128, 0);
    }

    function test_deposit_revertsWhenTransferFromReturnsFalse() public {
        token.setMode(FakeToken.Mode.ReturnFalse);
        vm.prank(USER);
        vm.expectRevert(PolicyContract.TransferFailed.selector);
        policy.deposit{value: FEE}(token, 1, 0);
    }

    function test_deposit_acceptedWhileHalted() public {
        _halt();
        vm.prank(USER);
        policy.deposit{value: FEE}(token, 1, 0);
        assertEq(policy.entries(), 1);
    }

    function test_deposit_lockRejectsPayReenteredFromToken() public {
        token.arm(address(policy), abi.encodeCall(PolicyContract.pay, (0)));
        vm.prank(USER);
        policy.deposit{value: FEE}(token, 1, 0);
        assertEq(token.reentryResult(), abi.encodeWithSelector(PolicyContract.Locked.selector));
    }

    function test_append_revertsWhenFeeShort() public {
        bytes memory e = _registryUpdate(1, 138);
        vm.prank(USER);
        vm.expectRevert(PolicyContract.Fee.selector);
        policy.append{value: FEE - 1}(2, e, "", "");
    }

    function test_append_revertsWhenFeeOver() public {
        bytes memory e = _registryUpdate(1, 138);
        vm.prank(USER);
        vm.expectRevert(PolicyContract.Fee.selector);
        policy.append{value: FEE + 1}(2, e, "", "");
    }

    function test_append_revertsForKindZero() public {
        bytes memory e = abi.encodePacked(address(token), uint128(1), bytes32(0));
        vm.prank(USER);
        vm.expectRevert(PolicyContract.BadEntry.selector);
        policy.append{value: FEE}(0, e, "", "");
    }

    function test_append_revertsForKindThree() public {
        bytes memory e = _registryUpdate(1, 138);
        vm.prank(USER);
        vm.expectRevert(PolicyContract.BadEntry.selector);
        policy.append{value: FEE}(3, e, "", "");
    }

    function test_append_acceptsEachRegistryUpdateKindAtItsLength() public {
        uint256[4] memory len = [uint256(286), 138, 138, 299];
        for (uint8 k; k < 4; k++) {
            vm.prank(USER);
            policy.append{value: FEE}(2, _registryUpdate(k, len[k]), "", "");
        }
        assertEq(policy.entries(), 4);
    }

    function test_append_revertsRegistryUpdateOneByteShortOrLong() public {
        uint256[4] memory len = [uint256(286), 138, 138, 299];
        for (uint8 k; k < 4; k++) {
            bytes memory shortE = _registryUpdate(k, len[k] - 1);
            bytes memory longE = _registryUpdate(k, len[k] + 1);
            vm.startPrank(USER);
            vm.expectRevert(PolicyContract.BadEntry.selector);
            policy.append{value: FEE}(2, shortE, "", "");
            vm.expectRevert(PolicyContract.BadEntry.selector);
            policy.append{value: FEE}(2, longE, "", "");
            vm.stopPrank();
        }
    }

    function test_append_revertsRegistryUpdateKindFour() public {
        bytes memory e = _registryUpdate(4, 286);
        vm.prank(USER);
        vm.expectRevert(PolicyContract.BadEntry.selector);
        policy.append{value: FEE}(2, e, "", "");
    }

    function test_append_revertsEmptyRegistryUpdate() public {
        vm.prank(USER);
        vm.expectRevert(PolicyContract.BadEntry.selector);
        policy.append{value: FEE}(2, "", "", "");
    }

    function test_append_matchWritesLegKeyAndChainsAccumulator() public {
        bytes memory reg = _appendRegistryUpdate();
        (bytes memory leg0, bytes memory leg1) = _legs();
        bytes memory stored = abi.encodePacked(LEG_KEY, leg0, leg1);
        bytes memory seal0 = _seal(LEG_KEY, leg0);
        bytes memory seal1 = _seal(LEG_KEY, leg1);

        vm.expectEmit(address(policy));
        emit PolicyContract.Appended(2, START, 1, stored);
        vm.prank(USER);
        policy.append{value: FEE}(1, abi.encodePacked(leg0, leg1), seal0, seal1);

        (, bytes32 acc2) = policy.inboxAt(2);
        assertEq(acc2, _acc(_acc(0, START, 2, reg), START, 1, stored));
    }

    function test_append_revertsMatchOneByteShort() public {
        (bytes memory leg0, bytes memory leg1) = _legs();
        bytes memory e = abi.encodePacked(leg0, leg1);
        assembly {
            mstore(e, sub(mload(e), 1))
        }
        bytes memory seal0 = _seal(LEG_KEY, leg0);
        vm.prank(USER);
        vm.expectRevert(PolicyContract.BadEntry.selector);
        policy.append{value: FEE}(1, e, seal0, seal0);
    }

    function test_append_revertsMatchOneByteLong() public {
        (bytes memory leg0, bytes memory leg1) = _legs();
        bytes memory e = abi.encodePacked(leg0, leg1, bytes1(0));
        bytes memory seal0 = _seal(LEG_KEY, leg0);
        vm.prank(USER);
        vm.expectRevert(PolicyContract.BadEntry.selector);
        policy.append{value: FEE}(1, e, seal0, seal0);
    }

    function test_append_revertsMatchWhenLeg0ProofFails() public {
        (bytes memory leg0, bytes memory leg1) = _legs();
        bytes memory seal1 = _seal(LEG_KEY, leg1);
        vm.prank(USER);
        vm.expectRevert(VerificationFailed.selector);
        policy.append{value: FEE}(1, abi.encodePacked(leg0, leg1), seal1, seal1);
    }

    function test_append_revertsMatchWhenLeg1ProofFails() public {
        (bytes memory leg0, bytes memory leg1) = _legs();
        bytes memory seal0 = _seal(LEG_KEY, leg0);
        vm.prank(USER);
        vm.expectRevert(VerificationFailed.selector);
        policy.append{value: FEE}(1, abi.encodePacked(leg0, leg1), seal0, seal0);
    }

    function test_append_revertsMatchProvedUnderBatchKey() public {
        (bytes memory leg0, bytes memory leg1) = _legs();
        bytes memory seal0 = _seal(BATCH_KEY, leg0);
        bytes memory seal1 = _seal(BATCH_KEY, leg1);
        vm.prank(USER);
        vm.expectRevert(VerificationFailed.selector);
        policy.append{value: FEE}(1, abi.encodePacked(leg0, leg1), seal0, seal1);
    }

    function test_append_matchUsesNewAdapterLegKeyAfterTimelock() public {
        _choose(address(adapterB));
        vm.warp(START + TIMELOCK);
        (bytes memory leg0, bytes memory leg1) = _legs();
        bytes memory entry = abi.encodePacked(leg0, leg1);
        bytes memory old0 = _seal(LEG_KEY, leg0);
        bytes memory old1 = _seal(LEG_KEY, leg1);
        vm.prank(USER);
        vm.expectRevert(VerificationFailed.selector);
        policy.append{value: FEE}(1, entry, old0, old1);

        bytes memory new0 = _seal(LEG_KEY_B, leg0);
        bytes memory new1 = _seal(LEG_KEY_B, leg1);
        vm.expectEmit(address(policy));
        emit PolicyContract.Appended(1, START + TIMELOCK, 1, abi.encodePacked(LEG_KEY_B, entry));
        vm.prank(USER);
        policy.append{value: FEE}(1, entry, new0, new1);
    }

    function test_append_acceptedWhileHalted() public {
        _halt();
        _appendRegistryUpdate();
        assertEq(policy.entries(), 1);
    }

    function test_withdraw_revertsWhenNotZoneProxy() public {
        vm.expectRevert(PolicyContract.NotZoneProxy.selector);
        policy.withdraw("", 0);
    }

    function test_withdraw_revertsWhenRecordsNotWholeRecords() public {
        address proxy = policy.zoneProxy();
        vm.prank(proxy);
        vm.expectRevert(PolicyContract.BadEntry.selector);
        policy.withdraw(new bytes(55), 0);
    }

    function test_withdraw_storesRecordsUnderNextNumbersAndSetsApplied() public {
        _withdraw(abi.encodePacked(_record(address(1), 5, address(0xb1)), _record(address(2), 6, address(0xb2))), 3);
        _withdraw(_record(address(3), 7, address(0xb3)), 4);

        (address tok, uint128 amount, address to, bool paid) = policy.records(2);
        assertEq(tok, address(3));
        assertEq(amount, 7);
        assertEq(to, address(0xb3));
        assertFalse(paid);
        (tok,,,) = policy.records(1);
        assertEq(tok, address(2));
        assertEq(policy.applied(), 4);
    }

    function test_pay_byAnyAddressTransfersAndMarksPaid() public {
        _storeRecord(address(0xb0b));
        vm.prank(address(0xa11ce));
        policy.pay(0);
        assertEq(token.balanceOf(address(0xb0b)), 10);
        (,,, bool paid) = policy.records(0);
        assertTrue(paid);
    }

    function test_pay_revertsWhenRecordMissing() public {
        _storeRecord(address(0xb0b));
        vm.expectRevert(PolicyContract.NoRecord.selector);
        policy.pay(1);
    }

    function test_pay_revertsWhenRecordAlreadyPaid() public {
        _storeRecord(address(0xb0b));
        policy.pay(0);
        vm.expectRevert(PolicyContract.NoRecord.selector);
        policy.pay(0);
    }

    function test_pay_revertsAndLeavesRecordUnpaidWhenTransferReturnsFalse() public {
        _storeRecord(address(0xb0b));
        token.setMode(FakeToken.Mode.ReturnFalse);
        vm.expectRevert(PolicyContract.TransferFailed.selector);
        policy.pay(0);
        (,,, bool paid) = policy.records(0);
        assertFalse(paid);
    }

    function test_pay_revertsWhenTransferReverts() public {
        _storeRecord(address(0xb0b));
        token.setMode(FakeToken.Mode.Revert);
        vm.expectRevert(PolicyContract.TransferFailed.selector);
        policy.pay(0);
    }

    function test_pay_acceptsTransferWithEmptyReturnData() public {
        _storeRecord(address(0xb0b));
        token.setMode(FakeToken.Mode.EmptyReturn);
        policy.pay(0);
        assertEq(token.balanceOf(address(0xb0b)), 10);
    }

    function test_pay_revertsWhenTokenHasNoCode() public {
        _withdraw(_record(address(0xdead), 10, address(0xb0b)), 0);
        vm.expectRevert(PolicyContract.TransferFailed.selector);
        policy.pay(0);
    }

    function test_pay_lockRejectsDepositReenteredFromToken() public {
        _storeRecord(address(0xb0b));
        vm.deal(address(token), FEE);
        token.arm(address(policy), abi.encodeCall(PolicyContract.deposit, (IERC20(address(token)), 1, bytes32(0))));
        policy.pay(0);
        assertEq(token.reentryResult(), abi.encodeWithSelector(PolicyContract.Locked.selector));
        assertEq(policy.entries(), 0);
    }

    function test_approve_revertsWhenNotApprovalAddress() public {
        vm.prank(address(0xbad));
        vm.expectRevert(PolicyContract.NotApprover.selector);
        policy.approve(PolicyContract.Action.Halt, "", 0, address(adapter));
    }

    function test_approve_revertsWhenCounterIsNotCurrent() public {
        vm.prank(A1);
        vm.expectRevert(PolicyContract.StaleApproval.selector);
        policy.approve(PolicyContract.Action.Halt, "", 1, address(adapter));
    }

    function test_approve_revertsWhenNamingAdapterThatIsNotCurrent() public {
        vm.prank(A1);
        vm.expectRevert(PolicyContract.StaleApproval.selector);
        policy.approve(PolicyContract.Action.Halt, "", 0, address(adapterB));
    }

    function test_approve_firstApprovalDoesNotAct() public {
        _approve(A1, PolicyContract.Action.Halt, "");
        assertFalse(policy.halted());
        assertEq(policy.actionCounter(), 0);
    }

    function test_approve_revertsSecondApprovalFromSameAddress() public {
        _approve(A1, PolicyContract.Action.Halt, "");
        vm.prank(A1);
        vm.expectRevert(PolicyContract.SameApprover.selector);
        policy.approve(PolicyContract.Action.Halt, "", 0, address(adapter));
    }

    function test_approve_secondApprovalFromDistinctPartyHaltsAndIncrementsCounter() public {
        _approve(A3, PolicyContract.Action.Halt, "");
        _approve(A2, PolicyContract.Action.Halt, "");
        assertTrue(policy.halted());
        assertEq(policy.haltStart(), START);
        assertEq(policy.actionCounter(), 1);
    }

    function test_approve_doesNotCombineApprovalsWithDifferentParams() public {
        _approve(A1, PolicyContract.Action.Halt, "a");
        _approve(A2, PolicyContract.Action.Halt, "b");
        assertFalse(policy.halted());
    }

    function test_approve_revertsApprovalOfSpentCounter() public {
        _approve(A1, PolicyContract.Action.Halt, "");
        _approve(A2, PolicyContract.Action.Halt, "");
        vm.prank(A3);
        vm.expectRevert(PolicyContract.StaleApproval.selector);
        policy.approve(PolicyContract.Action.Halt, "", 0, address(adapter));
    }

    function test_approve_revertsHaltWhileHalted() public {
        _halt();
        vm.prank(A1);
        vm.expectRevert(PolicyContract.BadAction.selector);
        policy.approve(PolicyContract.Action.Halt, "", 1, address(adapter));
    }

    function test_approve_revertsResumeWhileRunning() public {
        vm.prank(A1);
        vm.expectRevert(PolicyContract.BadAction.selector);
        policy.approve(PolicyContract.Action.Resume, "", 0, address(adapter));
    }

    function test_resume_addsHaltLengthToHAndRecordsHaltEnd() public {
        _halt();
        vm.warp(START + 100);
        _resume();
        assertFalse(policy.halted());
        assertEq(policy.h(), 100);
        assertEq(policy.lastHaltEnd(), START + 100);
        assertEq(policy.actionCounter(), 2);
    }

    function test_zoneTime_stopsDuringHaltAndExcludesItAfter() public {
        _halt();
        vm.warp(START + 100);
        assertEq(policy.zoneTime(), START);
        _resume();
        vm.warp(START + 150);
        assertEq(policy.zoneTime(), START + 50);
    }

    function test_currentAdapter_isPreviousOneSecondBeforeTimelock() public {
        _choose(address(adapterB));
        vm.warp(START + TIMELOCK - 1);
        assertEq(policy.currentAdapter(), address(adapter));
    }

    function test_currentAdapter_isChosenAtTimelock() public {
        _choose(address(adapterB));
        vm.warp(START + TIMELOCK);
        assertEq(policy.currentAdapter(), address(adapterB));
    }

    function test_currentAdapter_timelockCountsZoneTimeNotHalts() public {
        _choose(address(adapterB));
        vm.warp(START + 10);
        _halt();
        vm.warp(START + 1010);
        _resume();
        vm.warp(START + TIMELOCK + 1000 - 1);
        assertEq(policy.currentAdapter(), address(adapter));
        vm.warp(START + TIMELOCK + 1000);
        assertEq(policy.currentAdapter(), address(adapterB));
    }

    function test_chooseAdapter_replacesPendingChoiceAndRestartsTimelock() public {
        ProofAdapter adapterC = new ProofAdapter(verifier, BATCH_KEY, LEG_KEY, [A1, A2, A3]);
        _choose(address(adapterB));
        vm.warp(START + 1000);
        _choose(address(adapterC));
        assertEq(policy.previousAdapter(), address(adapter));
        assertEq(policy.chosenAdapter(), address(adapterC));
        assertEq(policy.chosenAt(), START + 1000);

        vm.warp(START + TIMELOCK);
        assertEq(policy.currentAdapter(), address(adapter));
        vm.warp(START + 1000 + TIMELOCK);
        assertEq(policy.currentAdapter(), address(adapterC));
    }

    function test_chooseAdapter_revertsForAnAddressThatIsNotAnAdapter() public {
        address[2] memory notAdapters = [address(0), address(0xBEEF)];
        for (uint256 i; i < notAdapters.length; i++) {
            uint256 c = policy.actionCounter();
            address cur = policy.currentAdapter();
            vm.prank(A1);
            vm.expectRevert();
            policy.approve(PolicyContract.Action.ChooseAdapter, abi.encode(notAdapters[i]), c, cur);
        }
        assertEq(policy.chosenAdapter(), address(adapter));
    }

    function test_chooseAdapter_afterSwitchRecordsChosenAsPrevious() public {
        _choose(address(adapterB));
        vm.warp(START + TIMELOCK);
        _choose(address(adapter));
        assertEq(policy.previousAdapter(), address(adapterB));
        assertEq(policy.currentAdapter(), address(adapterB));
    }

    function test_approve_usesApprovalAddressesOfNewAdapterAfterTimelock() public {
        _choose(address(adapterB));
        vm.warp(START + TIMELOCK);
        vm.prank(A3);
        vm.expectRevert(PolicyContract.NotApprover.selector);
        policy.approve(PolicyContract.Action.Halt, "", 1, address(adapterB));

        _approve(B3, PolicyContract.Action.Halt, "");
        _approve(A1, PolicyContract.Action.Halt, "");
        assertTrue(policy.halted());
    }

    function test_approve_storedApprovalStopsCountingWhenItsAdapterIsReplaced() public {
        _choose(address(adapterB));
        _approve(A1, PolicyContract.Action.Halt, "");
        vm.warp(START + TIMELOCK);
        vm.prank(A2);
        vm.expectRevert(PolicyContract.StaleApproval.selector);
        policy.approve(PolicyContract.Action.Halt, "", 1, address(adapter));

        _approve(A2, PolicyContract.Action.Halt, "");
        assertFalse(policy.halted());
    }

    /// The batch with one withdrawal call that SPEC 4.14 fixes, as in EezPostSpike.t.sol.
    function _entry(bytes memory callData) internal view returns (ExecutionEntry memory e) {
        RollupUpdate[] memory ups = new RollupUpdate[](1);
        ups[0] = RollupUpdate({rollupId: rid, etherDelta: 0, currentRoot: GENESIS, newRoot: NEXT});
        L2ToL1Call[] memory calls = new L2ToL1Call[](1);
        calls[0] = L2ToL1Call({
            revertNextNCalls: 0,
            isStatic: false,
            gas: 0,
            sourceAddress: address(0),
            sourceRollupId: rid,
            targetAddress: address(policy),
            value: 0,
            data: callData
        });
        bytes32 roots = keccak256(abi.encodePacked(bytes32(0), rid, GENESIS));
        bytes32 h = keccak256(abi.encodePacked(roots, bytes32(0)));
        bytes32 cc =
            keccak256(abi.encode(false, address(0), rid, address(policy), uint64(0), uint256(0), uint64(0), callData));
        h = keccak256(abi.encodePacked(h, uint8(1), cc));
        h = keccak256(abi.encodePacked(h, uint8(2), true, bytes("")));
        e = ExecutionEntry({
            rollupUpdates: ups,
            proxyEntryHash: bytes32(0),
            l2ToL1Calls: calls,
            expectedL1ToL2Calls: new ExpectedL1ToL2Call[](0),
            rollingHash: h,
            destinationRollupId: rid,
            success: true,
            returnData: ""
        });
    }

    function _publicInputsHash(ExecutionEntry memory e, uint64 t) internal view returns (bytes32) {
        bytes32[] memory entryHashes = new bytes32[](1);
        entryHashes[0] = keccak256(abi.encode(e));
        bytes32[] memory cd = new bytes32[](1);
        cd[0] = keccak256(abi.encode(rid, policy.getCustomData(t)));
        bytes32 shared = keccak256(
            abi.encodePacked(
                abi.encode(entryHashes),
                abi.encode(new bytes32[](0)),
                abi.encode(new bytes32[](0)),
                keccak256(""),
                abi.encode(cd),
                USER
            )
        );
        return keccak256(abi.encodePacked(shared, keccak256(abi.encode(bytes32(0), rid, bytes32(uint256(1))))));
    }

    function _batch(ExecutionEntry memory e, uint64 t, address ps, bytes memory proof)
        internal
        view
        returns (ProofSystemBatchPerVerificationEntries memory b)
    {
        ExecutionEntry[] memory es = new ExecutionEntry[](1);
        es[0] = e;
        address[] memory pss = new address[](1);
        pss[0] = ps;
        RollupIdWithProofSystems[] memory r = new RollupIdWithProofSystems[](1);
        r[0] = RollupIdWithProofSystems({rollupId: rid, proofSystemIndexes: new uint64[](1)});
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = proof;
        b = ProofSystemBatchPerVerificationEntries({
            expectedRootPerRollup: new ExpectedRootPerRollup[](0),
            entries: es,
            staticEntries: new StaticExecutionEntry[](0),
            immediateEntryCount: 1,
            immediateStaticEntryCount: 0,
            proofSystems: pss,
            rollupIdsWithProofSystems: r,
            blobIndices: new uint256[](0),
            callData: "",
            proofs: proofs,
            blockNumber: t,
            bindMsgSenderInPublicInput: true
        });
    }

    function test_post_throughEezStoresRecordsFromZoneProxyAndMovesRoot() public {
        _appendRegistryUpdate();
        vm.warp(START + FORCE_DELAY + 10);
        uint64 t = START + FORCE_DELAY;
        bytes memory recs = _record(address(token), 10, address(0xb0b));
        ExecutionEntry memory e = _entry(abi.encodeCall(PolicyContract.withdraw, (recs, 1)));
        bytes32 pih = _publicInputsHash(e, t);
        bytes memory proof = verifier.mockProve(BATCH_KEY, sha256(abi.encodePacked(pih))).seal;
        ProofSystemBatchPerVerificationEntries memory b = _batch(e, t, address(adapter), proof);

        vm.prank(USER);
        eez.postAndVerifyBatch(b);

        (, bytes32 root,) = eez.rollups(rid);
        assertEq(root, NEXT);
        assertEq(policy.applied(), 1);
        (address tok, uint128 amount, address to,) = policy.records(0);
        assertEq(abi.encodePacked(tok, amount, to), recs);
    }

    function test_post_throughEezRevertsWhenProofSystemIsNotCurrentAdapter() public {
        uint64 t = START;
        ExecutionEntry memory e = _entry(abi.encodeCall(PolicyContract.withdraw, ("", 0)));
        bytes32 pih = _publicInputsHash(e, t);
        bytes memory proof = verifier.mockProve(adapterB.batchKey(), sha256(abi.encodePacked(pih))).seal;
        ProofSystemBatchPerVerificationEntries memory b = _batch(e, t, address(adapterB), proof);

        vm.prank(USER);
        vm.expectRevert(PolicyContract.BadProofSystems.selector);
        eez.postAndVerifyBatch(b);
    }
}
