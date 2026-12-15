//! The funder actor (`Funder`, from the core crate) and the on-chain call that
//! recovers a round's residual through the funder multisig.

use alloy::{
    primitives::{
        Address as AlloyAddress,
        Bytes,
        TxHash,
        U256,
    },
    providers::Provider,
    sol,
    sol_types::SolCall,
};
pub use resilient_disbursement_rails_core::funder::{
    Funder,
    error,
    types,
};

use self::error::FunderError;

// alloy bindings for the on-chain Multisig and ClaimContract residual call.
sol! {
    #[sol(rpc)]
    interface IMultisig {
        function propose(address target, bytes calldata data) external returns (uint256);
        function confirm(uint256 proposalId) external;
        function execute(uint256 proposalId) external;
        function proposalCount() external view returns (uint256);
    }

    interface IClaimContract {
        function funderUnshieldResidual(uint256 roundId) external;
    }
}

/// Drive the on-chain `Multisig` propose/confirm/execute flow to invoke
/// `claimContract.funderUnshieldResidual(roundId)`.
///
/// `signer_providers[i]` MUST correspond to `multisig_signers[i]` (i.e.
/// the provider's wallet signs from that signer's EOA). Pre-wiring
/// providers at the call site keeps alloy's nonce filler consistent
/// across multiple txns from the same EOA. Returns the `execute`
/// transaction hash on success.
pub async fn recover_residual<P: Provider + Clone>(
    funder: &Funder,
    round_id: U256,
    signer_providers: &[P],
) -> Result<TxHash, FunderError> {
    if funder.threshold == 0 {
        return Err(FunderError::ThresholdConfig(
            "recover_residual requires a non-zero threshold; use with_multisig"
                .to_string(),
        ));
    }
    if signer_providers.len() < funder.threshold {
        return Err(FunderError::ThresholdConfig(format!(
            "have {} providers but need {}",
            signer_providers.len(),
            funder.threshold
        )));
    }

    let multisig_addr = AlloyAddress::from_slice(&funder.multisig_address);
    let claim_contract_addr = AlloyAddress::from_slice(&funder.claim_contract);

    // 1. ABI-encode `funderUnshieldResidual(roundId)` calldata.
    let call_data = Bytes::from(
        IClaimContract::funderUnshieldResidualCall { roundId: round_id }.abi_encode(),
    );

    // Read the next proposal id BEFORE proposing.
    let proposal_id = IMultisig::new(multisig_addr, &signer_providers[0])
        .proposalCount()
        .call()
        .await
        .map_err(|e| FunderError::MultisigPropose(format!("proposalCount: {e}")))?;

    // 2. Signer 0 proposes.
    let propose_tx = IMultisig::new(multisig_addr, &signer_providers[0])
        .propose(claim_contract_addr, call_data)
        .send()
        .await
        .map_err(|e| FunderError::MultisigPropose(format!("send: {e}")))?;
    let propose_receipt = propose_tx
        .get_receipt()
        .await
        .map_err(|e| FunderError::MultisigPropose(format!("receipt: {e}")))?;
    if !propose_receipt.status() {
        return Err(FunderError::MultisigPropose(
            "propose tx reverted".to_string(),
        ));
    }

    // 3. Confirm from each of the `threshold` signers (Multisig.sol does
    //    NOT auto-confirm in `propose`, so signer 0 must also confirm).
    for (i, p) in signer_providers.iter().take(funder.threshold).enumerate() {
        let confirm_tx = IMultisig::new(multisig_addr, p)
            .confirm(proposal_id)
            .send()
            .await
            .map_err(|e| FunderError::MultisigConfirm(format!("signer {i} send: {e}")))?;
        let confirm_receipt = confirm_tx.get_receipt().await.map_err(|e| {
            FunderError::MultisigConfirm(format!("signer {i} receipt: {e}"))
        })?;
        if !confirm_receipt.status() {
            return Err(FunderError::MultisigConfirm(format!(
                "signer {i} confirm tx reverted"
            )));
        }
    }

    // 4. Signer 0 executes; capture tx hash.
    let execute_tx = IMultisig::new(multisig_addr, &signer_providers[0])
        .execute(proposal_id)
        .send()
        .await
        .map_err(|e| FunderError::MultisigExecute(format!("send: {e}")))?;
    let execute_receipt = execute_tx
        .get_receipt()
        .await
        .map_err(|e| FunderError::MultisigExecute(format!("receipt: {e}")))?;
    if !execute_receipt.status() {
        return Err(FunderError::MultisigExecute(
            "execute tx reverted".to_string(),
        ));
    }
    Ok(execute_receipt.transaction_hash)
}
