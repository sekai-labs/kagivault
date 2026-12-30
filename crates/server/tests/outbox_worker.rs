//! Outbox handler and bounded retry tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use kagivault_application::organization::process_next_outbox_job;
use kagivault_application::ports::{
    Clock, IdentityUnitOfWorkFactory, OrganizationUnitOfWorkFactory,
};
use kagivault_application::testing::{MemoryIdentityStore, MemoryOrgStore};
use kagivault_domain::{
    AccountId, OutboxJob, OutboxJobId, OutboxJobState, Seconds, Session, SessionId, SessionPolicy,
    SessionState, Timestamp,
};
use kagivault_server::outbox::{TOPIC_MEMBER_OFFBOARDED, handle_outbox_job};
use uuid::Uuid;

struct TestClock(AtomicI64);

impl TestClock {
    fn new(secs: i64) -> Self {
        Self(AtomicI64::new(secs))
    }

    fn advance(&self, secs: i64) {
        self.0.fetch_add(secs, Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_secs(self.0.load(Ordering::Relaxed))
    }
}

fn offboard_payload(account: AccountId) -> String {
    format!(
        "{{\"orgId\":\"{}\",\"accountId\":\"{}\"}}",
        Uuid::now_v7(),
        account.as_uuid()
    )
}

#[tokio::test]
async fn member_offboarded_revokes_sessions_and_unknown_topic_dead_letters() {
    let identity = Arc::new(MemoryIdentityStore::new());
    let org = MemoryOrgStore::new();
    let clock = TestClock::new(1_000);
    let account = AccountId::from_uuid(Uuid::now_v7());
    let policy = SessionPolicy::new(Seconds::from_secs(300), Seconds::from_secs(3600)).unwrap();
    let session = Session::issue(
        SessionId::from_uuid(Uuid::now_v7()),
        account,
        kagivault_domain::DeviceId::from_uuid(Uuid::now_v7()),
        clock.now(),
        policy,
    )
    .unwrap();
    let session_id = session.id();
    {
        let mut uow = identity.begin().await.unwrap();
        uow.put_session(&session).await.unwrap();
        uow.commit().await.unwrap();
    }

    // Known topic: enqueue, process through real dispatcher, session revoked.
    let known = OutboxJob::enqueue(
        OutboxJobId::from_uuid(Uuid::now_v7()),
        TOPIC_MEMBER_OFFBOARDED,
        format!("offboard:{}", account.as_uuid()),
        offboard_payload(account),
        3,
        clock.now(),
    )
    .unwrap();
    let known_id = known.id();
    {
        let mut uow = org.begin().await.unwrap();
        uow.enqueue_outbox(&known).await.unwrap();
        uow.commit().await.unwrap();
    }
    let processed = process_next_outbox_job(
        &org,
        &clock,
        "test-worker",
        Seconds::from_secs(30),
        Seconds::from_secs(10),
        |job| {
            let identity = Arc::clone(&identity);
            async move { handle_outbox_job(&job, &*identity).await.map_err(|_| ()) }
        },
    )
    .await
    .unwrap();
    assert!(processed);
    {
        let mut uow = org.begin().await.unwrap();
        let job = uow.get_outbox(known_id).await.unwrap().unwrap();
        assert_eq!(job.state(), OutboxJobState::Completed);
        let mut id_uow = identity.begin().await.unwrap();
        let session = id_uow.get_session(session_id).await.unwrap().unwrap();
        assert_eq!(session.state(), SessionState::Revoked);
    }

    // Unknown topic: fail with bounded retries, then dead-letter.
    let unknown = OutboxJob::enqueue(
        OutboxJobId::from_uuid(Uuid::now_v7()),
        "organization.unknown_event",
        "unknown-key",
        "{}",
        2,
        clock.now(),
    )
    .unwrap();
    let unknown_id = unknown.id();
    {
        let mut uow = org.begin().await.unwrap();
        uow.enqueue_outbox(&unknown).await.unwrap();
        uow.commit().await.unwrap();
    }
    let mut attempts = 0;
    for _ in 0..2 {
        let processed = process_next_outbox_job(
            &org,
            &clock,
            "test-worker",
            Seconds::from_secs(30),
            Seconds::from_secs(10),
            |job| {
                let identity = Arc::clone(&identity);
                async move { handle_outbox_job(&job, &*identity).await.map_err(|_| ()) }
            },
        )
        .await
        .unwrap();
        assert!(processed);
        attempts += 1;
        clock.advance(10);
    }
    assert_eq!(attempts, 2);
    let mut uow = org.begin().await.unwrap();
    let job = uow.get_outbox(unknown_id).await.unwrap().unwrap();
    assert_eq!(job.attempts(), 2);
    assert_eq!(job.state(), OutboxJobState::DeadLetter);
    assert_eq!(uow.list_dead_letter_outbox().await.unwrap().len(), 1);
}
