use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_protocol::auth::{
    DeviceDescriptor, DeviceKind, KdfProfile, KeyBundle, LoginFinishRequest, LoginFinishResponse,
    LoginStartRequest, LoginStartResponse, MachineIdentityCreateRequest, MachineTokenIssueResponse,
    OperatorAccountActionRequest, RecoveryFinishRequest, RecoveryStartRequest,
    RegistrationFinishRequest, RegistrationFinishResponse, RegistrationStartRequest,
    RegistrationStartResponse, SessionRefreshResponse, SessionRevokeRequest, SsoCallbackRequest,
    SsoStartResponse, TwoFactorEnrollStartRequest, TwoFactorMethodDto, TwoFactorVerifyRequest,
};
use kagivault_protocol::{
    CRYPTO_SUITE, CollectionRecord, Cursor, Envelope, ErrorBody, ErrorCode, ErrorResponse,
    GrantAccepted, GrantPayload, GrantUpload, ItemRecord, OpaqueMessage, PROTOCOL_VERSION,
    PublicKey, Salt, SecretString, Signature, SyncRequest, SyncResponse, Tombstone, VaultRecord,
    VersionResponse,
};
use serde_json::{Value, json};
use uuid::Uuid;

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

#[test]
fn envelope_is_base64_in_json() {
    let envelope = Envelope::new(vec![0x4B, 0x47, 0x56, 0x31, 0xFF]);
    let value = serde_json::to_value(&envelope).unwrap();
    assert_eq!(value, json!("S0dWMf8="));
    let back: Envelope = serde_json::from_value(value).unwrap();
    assert_eq!(back.as_bytes(), &[0x4B, 0x47, 0x56, 0x31, 0xFF]);
}

#[test]
fn binary_wrappers_reject_bad_base64() {
    assert!(serde_json::from_value::<Envelope>(json!("not base64!")).is_err());
    assert!(serde_json::from_value::<OpaqueMessage>(json!(42)).is_err());
    assert!(serde_json::from_value::<GrantPayload>(json!("====")).is_err());
}

#[test]
fn fixed_length_wrappers_enforce_their_length() {
    let public = b64(&[1u8; 32]);
    let key: PublicKey = serde_json::from_value(json!(public)).unwrap();
    assert_eq!(key.as_bytes(), &[1u8; 32]);
    assert!(serde_json::from_value::<PublicKey>(json!(b64(&[1u8; 31]))).is_err());
    assert!(serde_json::from_value::<PublicKey>(json!(b64(&[1u8; 33]))).is_err());

    let signature: Signature = serde_json::from_value(json!(b64(&[2u8; 64]))).unwrap();
    assert_eq!(signature.as_bytes(), &[2u8; 64]);
    assert!(serde_json::from_value::<Signature>(json!(b64(&[2u8; 63]))).is_err());

    let salt: Salt = serde_json::from_value(json!(b64(&[3u8; 16]))).unwrap();
    assert_eq!(salt.as_bytes(), &[3u8; 16]);
    assert!(serde_json::from_value::<Salt>(json!(b64(&[3u8; 15]))).is_err());
}

#[test]
fn debug_output_does_not_print_binary_or_secret_contents() {
    assert_eq!(
        format!("{:?}", Envelope::new(vec![0xAB; 10])),
        "Envelope(10 bytes)"
    );
    assert_eq!(
        format!("{:?}", OpaqueMessage::new(vec![0xCD; 3])),
        "OpaqueMessage(3 bytes)"
    );
    assert_eq!(
        format!("{:?}", GrantPayload::new(vec![0xEF; 7])),
        "GrantPayload(7 bytes)"
    );
    assert_eq!(
        format!("{:?}", PublicKey::new([0xAB; 32])),
        "PublicKey(<32 bytes>)"
    );
    assert_eq!(
        format!("{:?}", Signature::new([0xAB; 64])),
        "Signature(<64 bytes>)"
    );
    assert_eq!(format!("{:?}", Salt::new([0xAB; 16])), "Salt(<16 bytes>)");
    let secret = SecretString::new("invite-secret-value".to_owned());
    assert_eq!(format!("{secret:?}"), "SecretString(<redacted>)");
    assert_eq!(
        serde_json::to_value(&secret).unwrap(),
        json!("invite-secret-value")
    );
}

#[test]
fn error_codes_serialize_snake_case_and_reject_unknown_fields() {
    let response = ErrorResponse {
        error: ErrorBody {
            code: ErrorCode::RateLimited,
            correlation_id: Uuid::nil(),
        },
    };
    let value = serde_json::to_value(&response).unwrap();
    assert_eq!(value["error"]["code"], json!("rate_limited"));
    assert_eq!(
        value["error"]["correlationId"],
        json!("00000000-0000-0000-0000-000000000000")
    );
    let back: ErrorResponse = serde_json::from_value(value).unwrap();
    assert_eq!(back, response);

    let with_extra = json!({
        "error": {
            "code": "internal",
            "correlationId": "00000000-0000-0000-0000-000000000000",
            "detail": "leak"
        }
    });
    assert!(serde_json::from_value::<ErrorResponse>(with_extra).is_err());
}

#[test]
fn version_round_trip() {
    let version = VersionResponse {
        protocol_version: PROTOCOL_VERSION,
        crypto_suite: CRYPTO_SUITE,
    };
    let value = serde_json::to_value(version).unwrap();
    assert_eq!(value["protocolVersion"], json!(1));
    assert_eq!(value["cryptoSuite"], json!(1));
    assert_eq!(
        serde_json::from_value::<VersionResponse>(value).unwrap(),
        version
    );
}

#[test]
fn cursor_and_sync_round_trip() {
    let request = SyncRequest {
        cursor: Some(Cursor::from_u64(42)),
        limit: Some(500),
    };
    let value = serde_json::to_value(request).unwrap();
    assert_eq!(value["cursor"], json!(42));
    assert_eq!(
        serde_json::from_value::<SyncRequest>(value).unwrap(),
        request
    );

    let response = SyncResponse {
        vaults: vec![VaultRecord {
            vault_id: Uuid::nil(),
            key_version: 1,
            wrapped_vault_key: Envelope::new(vec![7, 8]),
            travel_safe: true,
        }],
        items: vec![ItemRecord {
            item_id: Uuid::nil(),
            revision: 3,
            key_version: 2,
            envelope: Envelope::new(vec![1, 2, 3]),
            wrapped_item_key: Envelope::new(vec![9, 10]),
        }],
        collections: vec![CollectionRecord {
            collection_id: Uuid::nil(),
            key_version: 1,
            envelope: Envelope::new(vec![4, 5, 6]),
        }],
        tombstones: vec![Tombstone {
            entity_id: Uuid::nil(),
            revision: 4,
        }],
        next_cursor: Cursor::from_u64(99),
        has_more: true,
    };
    let value = serde_json::to_value(&response).unwrap();
    assert!(value["items"][0]["envelope"].is_string());
    assert_eq!(value["nextCursor"], json!(99));
    assert_eq!(
        serde_json::from_value::<SyncResponse>(value).unwrap(),
        response
    );
}

#[test]
fn unknown_fields_are_rejected() {
    let value = json!({
        "cursor": 1,
        "limit": 10,
        "unexpected": true
    });
    assert!(serde_json::from_value::<SyncRequest>(value).is_err());
}

#[test]
fn auth_handshake_transport_round_trips() {
    let start = RegistrationStartRequest {
        invitation_token: SecretString::new("invite".to_owned()),
        credential_request: OpaqueMessage::new(vec![7; 40]),
    };
    let value = serde_json::to_value(&start).unwrap();
    assert_eq!(value["invitationToken"], json!("invite"));
    assert!(value["credentialRequest"].is_string());
    assert_eq!(
        serde_json::from_value::<RegistrationStartRequest>(value).unwrap(),
        start
    );

    let finish = RegistrationFinishRequest {
        credential_record: OpaqueMessage::new(vec![8; 64]),
        key_bundle: KeyBundle {
            agreement_public_key: PublicKey::new([9; 32]),
            signing_public_key: PublicKey::new([10; 32]),
            signature: Signature::new([11; 64]),
        },
        account_salt: Some(Salt::new([7; 16])),
    };
    let value = serde_json::to_value(&finish).unwrap();
    assert_eq!(
        serde_json::from_value::<RegistrationFinishRequest>(value).unwrap(),
        finish
    );

    let login = LoginStartRequest {
        email: "owner@example.com".to_owned(),
        credential_request: OpaqueMessage::new(vec![12; 32]),
    };
    assert_eq!(
        serde_json::from_value::<LoginStartRequest>(serde_json::to_value(&login).unwrap()).unwrap(),
        login
    );

    let response = LoginStartResponse {
        credential_response: OpaqueMessage::new(vec![13; 32]),
        account_salt: Salt::new([14; 16]),
        kdf_profile: KdfProfile { version: 1 },
    };
    let value = serde_json::to_value(&response).unwrap();
    assert_eq!(value["kdfProfile"]["version"], json!(1));
    assert_eq!(
        serde_json::from_value::<LoginStartResponse>(value).unwrap(),
        response
    );

    let login_finish = LoginFinishRequest {
        credential_finalization: OpaqueMessage::new(vec![15; 32]),
        device: DeviceDescriptor {
            name: "Laptop".to_owned(),
            kind: DeviceKind::Cli,
        },
    };
    let value = serde_json::to_value(&login_finish).unwrap();
    assert_eq!(value["device"]["kind"], json!("cli"));
    assert_eq!(
        serde_json::from_value::<LoginFinishRequest>(value).unwrap(),
        login_finish
    );

    let registration_ack = RegistrationFinishResponse {
        account_id: Uuid::nil(),
    };
    assert_eq!(
        serde_json::from_value::<RegistrationFinishResponse>(
            serde_json::to_value(registration_ack).unwrap()
        )
        .unwrap(),
        registration_ack
    );

    let registration_start_ack = RegistrationStartResponse {
        credential_response: OpaqueMessage::new(vec![16; 8]),
    };
    assert_eq!(
        serde_json::from_value::<RegistrationStartResponse>(
            serde_json::to_value(&registration_start_ack).unwrap()
        )
        .unwrap(),
        registration_start_ack
    );
}

#[test]
fn grant_upload_round_trips() {
    let upload = GrantUpload {
        payload: GrantPayload::new(vec![0xAA; 88 + 48]),
        signature: Signature::new([0xBB; 64]),
    };
    let value = serde_json::to_value(&upload).unwrap();
    assert!(value["payload"].is_string());
    assert!(value["signature"].is_string());
    assert_eq!(
        serde_json::from_value::<GrantUpload>(value).unwrap(),
        upload
    );

    let accepted = GrantAccepted {
        grant_id: Uuid::nil(),
    };
    assert_eq!(
        serde_json::from_value::<GrantAccepted>(serde_json::to_value(accepted).unwrap()).unwrap(),
        accepted
    );
}

fn collect_keys(value: &Value, keys: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                keys.push(key.clone());
                collect_keys(nested, keys);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_keys(item, keys);
            }
        }
        _ => {}
    }
}

#[test]
fn wire_dtos_carry_no_secret_material_fields() {
    let values = [
        serde_json::to_value(RegistrationStartRequest {
            invitation_token: SecretString::new("invite".to_owned()),
            credential_request: OpaqueMessage::new(vec![1; 4]),
        })
        .unwrap(),
        serde_json::to_value(LoginStartRequest {
            email: "owner@example.com".to_owned(),
            credential_request: OpaqueMessage::new(vec![1; 4]),
        })
        .unwrap(),
        serde_json::to_value(LoginStartResponse {
            credential_response: OpaqueMessage::new(vec![1; 4]),
            account_salt: Salt::new([0; 16]),
            kdf_profile: KdfProfile { version: 1 },
        })
        .unwrap(),
        serde_json::to_value(LoginFinishRequest {
            credential_finalization: OpaqueMessage::new(vec![1; 4]),
            device: DeviceDescriptor {
                name: "Laptop".to_owned(),
                kind: DeviceKind::Cli,
            },
        })
        .unwrap(),
        serde_json::to_value(GrantUpload {
            payload: GrantPayload::new(vec![1; 4]),
            signature: Signature::new([0; 64]),
        })
        .unwrap(),
        serde_json::to_value(SyncResponse {
            vaults: vec![],
            items: vec![ItemRecord {
                item_id: Uuid::nil(),
                revision: 1,
                key_version: 1,
                envelope: Envelope::new(vec![1; 4]),
                wrapped_item_key: Envelope::new(vec![2; 4]),
            }],
            collections: vec![],
            tombstones: vec![],
            next_cursor: Cursor::from_u64(1),
            has_more: false,
        })
        .unwrap(),
    ];
    let mut keys = Vec::new();
    for value in &values {
        collect_keys(value, &mut keys);
    }
    assert!(!keys.is_empty());
    for key in keys {
        let lowered = key.to_ascii_lowercase();
        for forbidden in [
            "password",
            "passphrase",
            "secretkey",
            "masterkey",
            "recoverykey",
            "plaintext",
            "secretvalue",
        ] {
            assert!(
                !lowered.contains(forbidden),
                "field {key} looks like secret material"
            );
        }
        assert_ne!(lowered, "secret", "field {key} looks like secret material");
    }
}

#[test]
fn phase3_auth_dtos_round_trip_and_reject_unknown_fields() {
    let login_resp = LoginFinishResponse {
        session_id: Uuid::nil(),
        bearer_token: Some(SecretString::new("tok".to_owned())),
        csrf_token: Some(SecretString::new("csrf".to_owned())),
        requires_two_factor: true,
    };
    let val = serde_json::to_value(&login_resp).unwrap();
    assert_eq!(
        serde_json::from_value::<LoginFinishResponse>(val).unwrap(),
        login_resp
    );

    let bad = json!({
        "sessionId": "00000000-0000-0000-0000-000000000000",
        "requiresTwoFactor": false,
        "extra": 1
    });
    assert!(serde_json::from_value::<LoginFinishResponse>(bad).is_err());

    let _ = serde_json::to_value(SessionRefreshResponse {
        session_id: Uuid::nil(),
        idle_expires_at: 10,
        absolute_expires_at: 20,
    })
    .unwrap();
    let _ = serde_json::to_value(SessionRevokeRequest {
        session_id: Uuid::nil(),
    })
    .unwrap();
    let _ = serde_json::to_value(TwoFactorEnrollStartRequest {
        method: TwoFactorMethodDto::Totp,
    })
    .unwrap();
    let _ = serde_json::to_value(TwoFactorVerifyRequest {
        session_id: Uuid::nil(),
        method: TwoFactorMethodDto::Totp,
        proof: SecretString::new("123456".to_owned()),
    })
    .unwrap();
    let _ = serde_json::to_value(RecoveryStartRequest {
        email: "a@b.co".to_owned(),
        credential_request: OpaqueMessage::new(vec![1, 2]),
    })
    .unwrap();
    let _ = serde_json::to_value(RecoveryFinishRequest {
        credential_finalization: OpaqueMessage::new(vec![1]),
        new_credential_record: OpaqueMessage::new(vec![2]),
        replacement_recovery_record: None,
    })
    .unwrap();
    let _ = serde_json::to_value(MachineIdentityCreateRequest {
        organization_id: Uuid::nil(),
        name: "ci".to_owned(),
        scopes: vec!["read_secrets".to_owned()],
        agreement_public_key: PublicKey::new([1; 32]),
        signing_public_key: PublicKey::new([2; 32]),
    })
    .unwrap();
    let _ = serde_json::to_value(MachineTokenIssueResponse {
        machine_id: Uuid::nil(),
        bearer_token: SecretString::new("mach".to_owned()),
        expires_at: 99,
    })
    .unwrap();
    let _ = serde_json::to_value(SsoStartResponse {
        authorization_url: "https://idp.example/auth".to_owned(),
        state: "s".to_owned(),
    })
    .unwrap();
    let _ = serde_json::to_value(SsoCallbackRequest {
        code: "c".to_owned(),
        state: "s".to_owned(),
        device: DeviceDescriptor {
            name: "Web".to_owned(),
            kind: DeviceKind::Web,
        },
    })
    .unwrap();
    let _ = serde_json::to_value(OperatorAccountActionRequest {
        account_id: Uuid::nil(),
        enabled: false,
    })
    .unwrap();
}
