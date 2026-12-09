// SPDX-License-Identifier: Apache-2.0
//! Sprint 01 end-to-end demo: `cargo run -p unio-core --example demo_conversa`.
//!
//! 1. Alice (laptop + phone) and Bob form an MLS group under UNIO-PQ-HYBRID-1.
//! 2. They exchange sealed messages: the outer header shows nothing; the inner payload is
//!    opened, authenticated and chained.
//! 3. A relay drops the tail of Alice's stream; her signed checkpoint exposes it.
//! 4. A downgrade to `adapter.email` is refused without consent and allowed with it.
//! 5. An attachment is split into chunks; one is corrupted and only that one is fetched again.
//!
//! Every step asserts its outcome, so the example exits non-zero if a rule stops holding.

use std::collections::HashMap;
use std::error::Error;

use unio_core::envelope::{DeliveryTarget, RenderedLayer, RoutingInfo, StreamOrigin};
use unio_core::ordering::sort_for_display;
use unio_core::{
    chunks_to_retransmit, ciphersuite_for, open_envelope, seal_envelope, Authentication,
    ChainError, ChainTracker, Checkpoint, Confidentiality, CryptoProfile, DowngradeNotice,
    EnvelopeError, IdentityPublicKeys, IdentitySigner, InnerPayload, MerkleTree, MlsMember,
    SealedEnvelope, TypedObject,
};

const PROFILE: CryptoProfile = CryptoProfile::PqHybrid1;
const ALICE: &str = "did:web:alice.example";
const BOB: &str = "did:web:bob.example";
const THREAD: &str = "thr_orcamento";
const ROUTING_TOKEN: &str = "rt_grupo_5b2e";
const CHUNK_SIZE: usize = 1024; // demo size; RFC 0003 §11 default is 1 MiB

type Directory = HashMap<(String, String), IdentityPublicKeys>;

/// One device: its MLS membership, its identity signer and its receiver-side chain state.
struct Device {
    did: &'static str,
    device_id: &'static str,
    mls: MlsMember,
    signer: IdentitySigner,
    tracker: ChainTracker,
    last_sent: Option<InnerPayload>,
    highest_seen_lamport: u64,
}

impl Device {
    fn new(did: &'static str, device_id: &'static str, seed: u8) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            did,
            device_id,
            mls: MlsMember::new(PROFILE, did, device_id)?,
            // shortcut: fixed seeds keep the demo reproducible; real keys come from the OS CSPRNG.
            signer: IdentitySigner::from_seeds(PROFILE, [seed; 32], [seed + 100; 32]),
            tracker: ChainTracker::new(),
            last_sent: None,
            highest_seen_lamport: 0,
        })
    }

    fn name(&self) -> String {
        format!("{}#{}", self.did, self.device_id)
    }

    /// Next payload of this device's stream, signed when `authentication` asks for it.
    fn compose(
        &mut self,
        body: &str,
        authentication: Authentication,
    ) -> Result<InnerPayload, Box<dyn Error>> {
        let next_seq = self.last_sent.as_ref().map_or(0, |p| p.seq_no + 1);
        let envelope_id = opaque_envelope_id(self.device_id, next_seq);
        let object = TypedObject::text_message(body);
        let mut payload = match &self.last_sent {
            None => InnerPayload::genesis(
                StreamOrigin {
                    sender_did: self.did.to_owned(),
                    device_id: self.device_id.to_owned(),
                    thread_id: THREAD.to_owned(),
                    crypto_profile: PROFILE,
                    authentication,
                },
                &envelope_id,
                "2026-12-09T15:00:00Z",
                object,
            ),
            Some(previous) => previous.successor(&envelope_id, "2026-12-09T15:00:05Z", object)?,
        };
        payload.observe_lamport(self.highest_seen_lamport);
        if authentication == Authentication::IdentitySignature {
            payload.sign(&self.signer)?;
        }
        self.last_sent = Some(payload.clone());
        Ok(payload)
    }

    fn send(&mut self, payload: &InnerPayload) -> Result<SealedEnvelope, Box<dyn Error>> {
        Ok(seal_envelope(&mut self.mls, ROUTING_TOKEN, payload, None)?)
    }

    fn receive(
        &mut self,
        envelope: &SealedEnvelope,
        directory: &Directory,
    ) -> Result<InnerPayload, Box<dyn Error>> {
        let keys =
            |did: &str, device: &str| directory.get(&(did.to_owned(), device.to_owned())).cloned();
        let payload = open_envelope(&mut self.mls, envelope, keys, &mut self.tracker)?;
        self.highest_seen_lamport = self.highest_seen_lamport.max(payload.lamport);
        Ok(payload)
    }
}

/// Envelope ids must not identify the device; the demo derives them so runs are reproducible.
fn opaque_envelope_id(device_id: &str, seq_no: u64) -> String {
    let digest = PROFILE
        .hash()
        .digest(&[device_id.as_bytes(), &seq_no.to_be_bytes()]);
    format!("env_{}", hex::encode(&digest.bytes[..8]))
}

fn title(text: &str) {
    println!("\n== {text}");
}

fn main() -> Result<(), Box<dyn Error>> {
    title("1. Alice (2 dispositivos) e Bob criam um grupo MLS");
    let mut laptop = Device::new(ALICE, "dev_laptop", 1)?;
    let mut phone = Device::new(ALICE, "dev_phone", 2)?;
    let mut bob = Device::new(BOB, "dev_bob", 3)?;
    let directory: Directory = [&laptop, &phone, &bob]
        .iter()
        .map(|d| {
            (
                (d.did.to_owned(), d.device_id.to_owned()),
                d.signer.public_keys(),
            )
        })
        .collect();

    laptop.mls.create_group()?;
    let welcome = laptop
        .mls
        .add_members(&[phone.mls.key_package()?, bob.mls.key_package()?])?;
    phone.mls.join(&welcome)?;
    bob.mls.join(&welcome)?;
    let suite = ciphersuite_for(PROFILE)?;
    println!(
        "perfil {} -> suite MLS {suite:?} (0x{:04X}; interina, ver ADR 0001)",
        PROFILE.id(),
        suite as u16
    );
    println!(
        "membros: {}, {}, {}",
        laptop.name(),
        phone.name(),
        bob.name()
    );

    title("2. Mensagens seladas");
    let hello = laptop.compose(
        "Oi Bob! Fechamos o orçamento hoje?",
        Authentication::Deniable,
    )?;
    let hello_envelope = laptop.send(&hello)?;
    let header = serde_json::to_string_pretty(&hello_envelope.outer)?;
    println!("o relay só vê o cabeçalho externo:\n{header}");
    for secret in [
        ALICE,
        BOB,
        "dev_laptop",
        THREAD,
        "chat.message",
        "orçamento",
    ] {
        assert!(!header.contains(secret), "outer header leaks {secret}");
    }
    println!("OK cabeçalho sem remetente, destinatário, thread, tipo ou conteúdo");

    for receiver in [&mut bob, &mut phone] {
        let opened = receiver.receive(&hello_envelope, &directory)?;
        assert_eq!(opened, hello);
        println!(
            "OK {} abriu, autenticou (MLS, negável) e encadeou seq {}: \"{}\"",
            receiver.name(),
            opened.seq_no,
            opened.object.text_fallback.body
        );
    }

    let reply = bob.compose(
        "Fechamos sim. Assino a proposta.",
        Authentication::IdentitySignature,
    )?;
    let reply_envelope = bob.send(&reply)?;
    let reply_at_laptop = laptop.receive(&reply_envelope, &directory)?;
    phone.receive(&reply_envelope, &directory)?;
    println!("OK laptop e celular verificaram a assinatura Ed25519 + ML-DSA-65 de Bob");

    let from_phone = phone.compose("Respondo do celular: combinado!", Authentication::Deniable)?;
    let from_phone_envelope = phone.send(&from_phone)?;
    let from_phone_at_laptop = laptop.receive(&from_phone_envelope, &directory)?;
    bob.receive(&from_phone_envelope, &directory)?;

    let mut timeline = vec![from_phone_at_laptop, reply_at_laptop, hello];
    sort_for_display(&mut timeline);
    println!("ordem de exibição (lamport, remetente, dispositivo, id), igual em todo cliente:");
    for p in &timeline {
        println!(
            "  [lamport {}] {}#{}: {}",
            p.lamport, p.sender_did, p.device_id, p.object.text_fallback.body
        );
    }
    assert!(timeline.windows(2).all(|w| w[0].lamport <= w[1].lamport));

    title("3. Relay corta a cauda do stream da Alice");
    let second = laptop.compose("Envio a planilha em seguida.", Authentication::Deniable)?;
    let second_envelope = laptop.send(&second)?;
    let third = laptop.compose("Valor final: R$ 12.500,00", Authentication::Deniable)?;
    let third_envelope = laptop.send(&third)?;
    bob.receive(&second_envelope, &directory)?;
    println!("relay entregou seq 1 e descartou seq 2 em silêncio");

    let heartbeat = Checkpoint::for_head(&third, "2026-12-09T15:10:05Z", &laptop.signer)?;
    heartbeat.verify(&laptop.signer.public_keys())?;
    let verdict = bob.tracker.reconcile(&heartbeat);
    println!(
        "heartbeat assinado anuncia head seq {}: {verdict:?}",
        heartbeat.head_seq_no
    );
    assert_eq!(
        verdict,
        Err(ChainError::TailTruncated {
            announced: 2,
            received: Some(1)
        })
    );
    println!("OK corte detectado; Bob pede de novo o intervalo faltante");

    bob.receive(&third_envelope, &directory)?;
    assert_eq!(bob.tracker.reconcile(&heartbeat), Ok(()));
    println!("OK seq 2 reentregue; stream em sincronia com o checkpoint");

    title("4. Downgrade para adapter.email");
    let email = DeliveryTarget {
        adapter: "adapter.email".to_owned(),
        supports_unio_e2ee: false,
    };
    // Alice writes to Carol, who only has e-mail, from her phone.
    let for_carol = phone.compose("Carol, segue o orçamento.", Authentication::Deniable)?;
    let silent = seal_envelope(&mut phone.mls, "rt_carol_email", &for_carol, None)?;
    let refused = silent.authorize_delivery(&email);
    println!("sem consentimento: {refused:?}");
    assert!(matches!(
        refused,
        Err(EnvelopeError::DowngradeNotConsented(_))
    ));

    let notice = DowngradeNotice {
        target_adapter: "adapter.email".to_owned(),
        reason: "Carol ainda não usa UNIO".to_owned(),
        consented_by: ALICE.to_owned(),
        consented_at: "2026-12-09T15:12:00Z".to_owned(),
    };
    let consented = seal_envelope(
        &mut phone.mls,
        "rt_carol_email",
        &for_carol,
        Some(notice.clone()),
    )?;
    assert_eq!(consented.authorize_delivery(&email), Ok(()));
    println!("OK com downgrade_notice consentido por Alice para adapter.email: liberado");

    let strict = SealedEnvelope::assemble(
        RoutingInfo {
            envelope_id: "env_gov".to_owned(),
            routing_token: "rt_gov".to_owned(),
            epoch: 1,
            crypto_profile: CryptoProfile::PqStrict1,
            confidentiality: Confidentiality::EndToEnd,
            downgrade_notice: Some(notice),
        },
        Vec::new(),
    );
    println!(
        "perfil UNIO-PQ-STRICT-1, mesmo com consentimento: {:?}",
        strict.as_ref().err()
    );
    assert!(matches!(strict, Err(EnvelopeError::DowngradeForbidden(_))));

    title("5. Anexo em blocos com retransmissão seletiva");
    let attachment: Vec<u8> = (0..5 * CHUNK_SIZE).map(|i| (i % 251) as u8).collect();
    let chunks: Vec<&[u8]> = attachment.chunks(CHUNK_SIZE).collect();
    let tree = MerkleTree::build(PROFILE.hash(), &chunks);
    let mut with_attachment =
        laptop.compose("Planilha do orçamento em anexo.", Authentication::Deniable)?;
    with_attachment.object.rendered = Some(RenderedLayer {
        media_type: "application/vnd.oasis.opendocument.spreadsheet".to_owned(),
        uri: format!("unio-blob://{}", tree.root()),
        merkle_root: tree.root(),
        size_bytes: attachment.len() as u64,
    });
    laptop.last_sent = Some(with_attachment.clone());
    let opened = bob.receive(&laptop.send(&with_attachment)?, &directory)?;
    let root = opened
        .object
        .rendered
        .expect("attachment layer")
        .merkle_root;
    println!("Bob recebeu a raiz Merkle dentro do payload selado: {root}");

    // The blob store sends leaf hashes; they are only trusted if they rebuild the signed root.
    let leaves = tree.leaf_hashes().to_vec();
    assert_eq!(
        MerkleTree::from_leaf_hashes(PROFILE.hash(), leaves.clone()).root(),
        root
    );
    let mut received: Vec<Vec<u8>> = chunks.iter().map(|c| c.to_vec()).collect();
    received[2][10] ^= 0xFF;
    let views: Vec<&[u8]> = received.iter().map(Vec::as_slice).collect();
    let resend = chunks_to_retransmit(PROFILE.hash(), &leaves, &views);
    println!(
        "bloco 2 corrompido em trânsito; blocos a pedir de novo: {resend:?} de {}",
        chunks.len()
    );
    assert_eq!(resend, vec![2]);

    received[2] = chunks[2].to_vec();
    let proof = tree.proof(2).expect("chunk 2 exists");
    assert!(MerkleTree::verify_chunk(&root, &received[2], &proof));
    assert_eq!(received.concat(), attachment);
    println!("OK só o bloco 2 foi reenviado; a prova de inclusão confere e o anexo está íntegro");

    title("Demo concluída: todas as verificações passaram");
    Ok(())
}
