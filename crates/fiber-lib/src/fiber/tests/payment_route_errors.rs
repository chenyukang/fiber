use ractor::{Actor, ActorProcessingErr, ActorRef};

use super::*;
use crate::tests::test_utils::{
    create_n_nodes_network_with_params, establish_channel_between_nodes, ChannelParameters,
    NetworkNode, MIN_RESERVED_CKB,
};

fn insert_failed_trampoline_mpp_attempt(
    payer: &NetworkNode,
    first_hop: Pubkey,
    target: Pubkey,
    funding_tx_hash: Hash256,
    context: TrampolineContext,
) -> PaymentSessionKey {
    let request = SendPaymentDataBuilder::new(target, 1_000, crate::gen_rand_sha256_hash())
        .max_fee_amount(Some(100))
        .max_parts(Some(2))
        .allow_mpp(true)
        .trampoline_context(Some(context))
        .build()
        .unwrap();
    let session_key = request.session_key();
    let session = PaymentSession::new_session(&payer.store, request, 12);
    let mut attempt = session.new_attempt(
        1,
        payer.pubkey,
        target,
        vec![
            PaymentHopData {
                amount: 500,
                next_hop: Some(first_hop),
                funding_tx_hash,
                ..Default::default()
            },
            PaymentHopData {
                amount: 500,
                ..Default::default()
            },
        ],
    );
    attempt.tried_times = attempt.try_limit + 1;
    attempt.set_failed_status("old first hop failed", true);
    assert!(attempt.is_failed());
    payer.store.insert_payment_session(session);
    payer.store.insert_attempt(attempt);
    assert!(can_recover_failed_mpp_part(
        &payer.store.get_payment_session(session_key).unwrap(),
        &payer.store
    ));
    session_key
}

async fn make_indirect_trampoline_route(
    a_tlc_fee_proportional_millionths: Option<u128>,
) -> ([NetworkNode; 3], Vec<Hash256>) {
    let funding = (100_000_000_000, MIN_RESERVED_CKB);
    let (nodes, channels) = create_n_nodes_network_with_params(
        &[
            (
                (0, 1),
                ChannelParameters {
                    a_tlc_fee_proportional_millionths,
                    ..ChannelParameters::new(funding.0, funding.1)
                },
            ),
            ((1, 2), ChannelParameters::new(funding.0, funding.1)),
        ],
        3,
        None,
    )
    .await;
    (nodes.try_into().expect("three nodes"), channels)
}

async fn resume_recoverable_mpp(
    payer: &NetworkNode,
    session_key: PaymentSessionKey,
) -> Result<(), Error> {
    let actor = PaymentActor::new(
        payer.store.clone(),
        payer.network_graph.clone(),
        FiberActorRef::from_network(&payer.network_actor),
    );
    let mut state = PaymentActorState::new(PaymentActorArguments {
        session_key,
        init_command: PaymentActorMessage::TlcUpdated,
    });
    let (mailbox, mailbox_task) = Actor::spawn(None, RetryMailbox, ()).await.unwrap();
    let result = actor
        .resume_payment_session(mailbox.clone(), &mut state, None, true)
        .await;
    mailbox.stop(None);
    mailbox_task.await.unwrap();
    result
}

struct RetryMailbox;

#[async_trait::async_trait]
impl Actor for RetryMailbox {
    type Msg = PaymentActorMessage;
    type State = ();
    type Arguments = ();

    async fn pre_start(&self, _: ActorRef<Self::Msg>, _: ()) -> Result<(), ActorProcessingErr> {
        Ok(())
    }

    async fn handle(
        &self,
        _: ActorRef<Self::Msg>,
        _: Self::Msg,
        _: &mut (),
    ) -> Result<(), ActorProcessingErr> {
        Ok(())
    }
}

#[tokio::test]
async fn trampoline_mpp_capacity_probe_preserves_no_path_as_temporary() {
    let mut node = NetworkNode::new_with_node_name("trampoline-mpp-no-path").await;
    let target = Privkey::from(&[2; 32]).pubkey();
    let payment_hash = crate::gen_rand_sha256_hash();
    let request = SendPaymentDataBuilder::new(target, 1_000, payment_hash)
        .max_fee_amount(Some(100))
        .max_parts(Some(2))
        .allow_mpp(true)
        .trampoline_context(Some(TrampolineContext::default()))
        .build()
        .unwrap();
    let session_key = request.session_key();
    node.store
        .insert_payment_session(PaymentSession::new_session(&node.store, request, 2));

    let actor = PaymentActor::new(
        node.store.clone(),
        node.network_graph.clone(),
        FiberActorRef::from_network(&node.network_actor),
    );
    let mut state = PaymentActorState::new(PaymentActorArguments {
        session_key,
        init_command: PaymentActorMessage::TlcUpdated,
    });
    let (mailbox, mailbox_task) = Actor::spawn(None, RetryMailbox, ()).await.unwrap();
    let result = actor
        .resume_payment_session(mailbox.clone(), &mut state, None, false)
        .await;
    assert!(matches!(
        result,
        Err(Error::NetworkGraphError(PathFindError::NoPathFound))
    ));
    let failed = node.store.get_payment_session(session_key).unwrap();
    assert_eq!(failed.status, PaymentStatus::Failed);
    assert_eq!(
        failed.last_error_code,
        Some(TlcErrorCode::TemporaryNodeFailure)
    );

    mailbox.stop(None);
    mailbox_task.await.unwrap();
    node.stop().await;
}

#[tokio::test]
async fn trampoline_route_configuration_error_clears_stale_temporary_code() {
    let mut node = NetworkNode::new_with_node_name("trampoline-invalid-route").await;
    let target = Privkey::from(&[3; 32]).pubkey();
    let payment_hash = crate::gen_rand_sha256_hash();
    let mut request = SendPaymentDataBuilder::new(target, 1_000, payment_hash)
        .max_fee_amount(Some(100))
        .max_parts(Some(2))
        .allow_mpp(true)
        .trampoline_context(Some(TrampolineContext::default()))
        .build()
        .unwrap();
    // Simulate a persisted session whose prior failed attempt was temporary,
    // but whose current routing configuration is now invalid.
    request.tlc_expiry_limit = 0;
    let session_key = request.session_key();
    let mut session = PaymentSession::new_session(&node.store, request, 2);
    session.last_error_code = Some(TlcErrorCode::TemporaryNodeFailure);
    node.store.insert_payment_session(session);

    let actor = PaymentActor::new(
        node.store.clone(),
        node.network_graph.clone(),
        FiberActorRef::from_network(&node.network_actor),
    );
    let mut state = PaymentActorState::new(PaymentActorArguments {
        session_key,
        init_command: PaymentActorMessage::TlcUpdated,
    });
    let (mailbox, mailbox_task) = Actor::spawn(None, RetryMailbox, ()).await.unwrap();
    let result = actor
        .resume_payment_session(mailbox.clone(), &mut state, None, false)
        .await;
    assert!(matches!(
        result,
        Err(Error::NetworkGraphError(PathFindError::Overflow(_)))
    ));
    let failed = node.store.get_payment_session(session_key).unwrap();
    assert_eq!(failed.status, PaymentStatus::Failed);
    assert_eq!(failed.last_error_code, None);

    mailbox.stop(None);
    mailbox_task.await.unwrap();
    node.stop().await;
}

#[tokio::test]
async fn recovered_trampoline_mpp_waits_for_a_route_within_fee_budget() {
    let ([mut payer, mut middle, mut payee], channels) =
        make_indirect_trampoline_route(Some(1_000_000)).await;
    let session_key = insert_failed_trampoline_mpp_attempt(
        &payer,
        middle.pubkey,
        payee.pubkey,
        payer.get_channel_funding_tx(&channels[0]).unwrap(),
        TrampolineContext::default(),
    );

    // The indirect route can carry the payment but its first-hop forwarding
    // fee exceeds the upstream budget. A later direct channel can still work.
    let result = resume_recoverable_mpp(&payer, session_key).await;
    let stored = payer.store.get_payment_session(session_key).unwrap();
    assert!(
        result.is_ok(),
        "result: {result:?}, status: {:?}",
        stored.status
    );
    assert_ne!(stored.status, PaymentStatus::Failed);
    assert_eq!(stored.attempts_count(), 1);

    let (direct_channel, _) = establish_channel_between_nodes(
        &mut payer,
        &mut payee,
        ChannelParameters::new(100_000_000_000, MIN_RESERVED_CKB),
    )
    .await;
    let actor = PaymentActor::new(
        payer.store.clone(),
        payer.network_graph.clone(),
        FiberActorRef::from_network(&payer.network_actor),
    );
    let mut session = payer.store.get_payment_session(session_key).unwrap();
    let routes = actor.build_payment_routes(&mut session).await.unwrap();
    assert_eq!(
        routes[0].first_hop_channel_outpoint(),
        payer.get_channel_outpoint(&direct_channel).as_ref()
    );

    payer.stop().await;
    middle.stop().await;
    payee.stop().await;
}

#[tokio::test]
async fn recovered_trampoline_mpp_waits_for_a_route_within_expiry_budget() {
    let ([mut payer, mut middle, mut payee], channels) =
        make_indirect_trampoline_route(Some(0)).await;
    let context = TrampolineContext {
        max_outgoing_tlc_expiry: Some(
            crate::now_timestamp_as_millis_u64() + DEFAULT_FINAL_TLC_EXPIRY_DELTA + 60 * 60 * 1000,
        ),
        ..Default::default()
    };
    let session_key = insert_failed_trampoline_mpp_attempt(
        &payer,
        middle.pubkey,
        payee.pubkey,
        payer.get_channel_funding_tx(&channels[0]).unwrap(),
        context,
    );

    let result = resume_recoverable_mpp(&payer, session_key).await;
    let stored = payer.store.get_payment_session(session_key).unwrap();
    assert!(
        result.is_ok(),
        "result: {result:?}, status: {:?}",
        stored.status
    );
    assert_ne!(stored.status, PaymentStatus::Failed);
    assert_eq!(stored.attempts_count(), 1);

    let (direct_channel, _) = establish_channel_between_nodes(
        &mut payer,
        &mut payee,
        ChannelParameters::new(100_000_000_000, MIN_RESERVED_CKB),
    )
    .await;
    let actor = PaymentActor::new(
        payer.store.clone(),
        payer.network_graph.clone(),
        FiberActorRef::from_network(&payer.network_actor),
    );
    let mut session = payer.store.get_payment_session(session_key).unwrap();
    let routes = actor.build_payment_routes(&mut session).await.unwrap();
    assert_eq!(
        routes[0].first_hop_channel_outpoint(),
        payer.get_channel_outpoint(&direct_channel).as_ref()
    );

    payer.stop().await;
    middle.stop().await;
    payee.stop().await;
}

#[tokio::test]
async fn recovered_trampoline_mpp_fails_when_upstream_expiry_budget_is_exhausted() {
    let ([mut payer, mut middle, mut payee], channels) =
        make_indirect_trampoline_route(Some(0)).await;
    let context = TrampolineContext {
        max_outgoing_tlc_expiry: Some(crate::now_timestamp_as_millis_u64() - 1),
        ..Default::default()
    };
    let session_key = insert_failed_trampoline_mpp_attempt(
        &payer,
        middle.pubkey,
        payee.pubkey,
        payer.get_channel_funding_tx(&channels[0]).unwrap(),
        context,
    );

    let result = resume_recoverable_mpp(&payer, session_key).await;
    assert!(
        matches!(result, Err(Error::SendPaymentError(message)) if message == "Trampoline outgoing TLC expiry exceeds upstream expiry budget")
    );
    assert_eq!(
        payer.store.get_payment_session(session_key).unwrap().status,
        PaymentStatus::Failed
    );

    payer.stop().await;
    middle.stop().await;
    payee.stop().await;
}

#[tokio::test]
async fn recovered_trampoline_mpp_no_path_fails_after_upstream_budget_expires() {
    let mut payer = NetworkNode::new_with_node_name("trampoline-mpp-expired-no-path").await;
    let first_hop = Privkey::from(&[4; 32]).pubkey();
    let target = Privkey::from(&[5; 32]).pubkey();
    let context = TrampolineContext {
        max_outgoing_tlc_expiry: Some(crate::now_timestamp_as_millis_u64() - 1),
        ..Default::default()
    };
    let session_key = insert_failed_trampoline_mpp_attempt(
        &payer,
        first_hop,
        target,
        crate::gen_rand_sha256_hash(),
        context,
    );

    let result = resume_recoverable_mpp(&payer, session_key).await;
    assert!(matches!(
        result,
        Err(Error::NetworkGraphError(PathFindError::NoPathFound))
    ));
    assert_eq!(
        payer.store.get_payment_session(session_key).unwrap().status,
        PaymentStatus::Failed
    );
    payer.stop().await;
}

#[tokio::test]
async fn recovered_trampoline_mpp_does_not_reuse_stale_fee_error_code() {
    let ([mut payer, mut middle, mut payee], channels) =
        make_indirect_trampoline_route(Some(0)).await;
    let session_key = insert_failed_trampoline_mpp_attempt(
        &payer,
        middle.pubkey,
        payee.pubkey,
        payer.get_channel_funding_tx(&channels[0]).unwrap(),
        TrampolineContext::default(),
    );
    let mut session = payer.store.get_payment_session(session_key).unwrap();
    session.request.max_fee_amount = None;
    session.last_error_code = Some(TlcErrorCode::FeeInsufficient);
    payer.store.insert_payment_session(session);

    let result = resume_recoverable_mpp(&payer, session_key).await;
    assert!(
        matches!(result, Err(Error::SendPaymentError(message)) if message == "Trampoline forwarding requires max_fee_amount")
    );
    let stored = payer.store.get_payment_session(session_key).unwrap();
    assert_eq!(stored.status, PaymentStatus::Failed);
    assert_eq!(stored.last_error_code, None);

    payer.stop().await;
    middle.stop().await;
    payee.stop().await;
}

#[tokio::test]
async fn sender_trampoline_with_one_effective_part_is_not_mpp_recovery() {
    let mut payer = NetworkNode::new_with_node_name("trampoline-single-part").await;
    let target = Privkey::from(&[3; 32]).pubkey();
    let trampoline = Privkey::from(&[4; 32]).pubkey();
    let request = SendPaymentDataBuilder::new(target, 1_000, crate::gen_rand_sha256_hash())
        .max_fee_amount(Some(100))
        .max_parts(Some(2))
        .allow_mpp(true)
        .trampoline_hops(Some(vec![trampoline]))
        .build()
        .unwrap();
    let session_key = request.session_key();
    let session = PaymentSession::new_session(&payer.store, request, 12);
    assert!(session.allow_mpp());
    assert_eq!(session.max_parts(), 1);
    let mut attempt = session.new_attempt(
        1,
        payer.pubkey,
        target,
        vec![
            PaymentHopData {
                amount: 500,
                next_hop: Some(trampoline),
                funding_tx_hash: crate::gen_rand_sha256_hash(),
                ..Default::default()
            },
            PaymentHopData {
                amount: 500,
                ..Default::default()
            },
        ],
    );
    attempt.tried_times = attempt.try_limit + 1;
    attempt.set_failed_status("old first hop failed", true);
    payer.store.insert_payment_session(session);
    payer.store.insert_attempt(attempt);

    assert!(!can_recover_failed_mpp_part(
        &payer.store.get_payment_session(session_key).unwrap(),
        &payer.store
    ));
    payer.stop().await;
}
