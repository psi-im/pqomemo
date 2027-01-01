// SPDX-License-Identifier: AGPL-3.0-only
//! Synchronous FFI. Callers guarantee valid, aligned, immutable inputs for
//! the duration of the call and exclusive ownership when freeing results.
use libsignal_protocol::*;
use rand::seq::IndexedRandom;
use std::{collections::HashSet, panic::catch_unwind, ptr, time::SystemTime};
use zeroize::Zeroize;

macro_rules! record {
    ($name:ident { $($field:ident : $ty:ty),+ }) => {
        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct $name { $($field: $ty),+ }
    };
}
record!(Bytes { data:*const u8,len:usize });
record!(Identity {
    ec: Bytes,
    pq: Bytes
});
record!(Key {
    id: u32,
    key: Bytes,
    signature: Bytes
});
record!(Manifest { spk:Key,kem:Key,one_time:*const Key,count:usize });
record!(Address {
    jid: Bytes,
    device: u32,
    registration: u32
});
record!(Entry {
    recipient: Address,
    message: Bytes
});
record!(Auth { entries:*const Entry,count:usize,ec_sig:Bytes,pq_sig:Bytes });
record!(Context {
    local: Address,
    remote: Address,
    local_ec_secret: Bytes,
    trusted_remote: Identity,
    session: Bytes
});
record!(Records {
    ec: Bytes,
    spk: Bytes,
    kem: Bytes
});

type Fields = Vec<Vec<u8>>;
pub struct Output(Fields);
impl Drop for Output {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
fn call(f: impl FnOnce() -> Option<Fields> + std::panic::UnwindSafe) -> *mut Output {
    catch_unwind(f)
        .ok()
        .flatten()
        .map_or(ptr::null_mut(), |v| Box::into_raw(Box::new(Output(v))))
}
#[unsafe(no_mangle)]
pub extern "C" fn pq_abi_version() -> u32 {
    1
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_field(out: *const Output, i: usize) -> Bytes {
    unsafe { out.as_ref() }.and_then(|r| r.0.get(i)).map_or(
        Bytes {
            data: ptr::null(),
            len: 0,
        },
        |v| Bytes {
            data: v.as_ptr(),
            len: v.len(),
        },
    )
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_free(out: *mut Output) {
    if !out.is_null() {
        drop(unsafe { Box::from_raw(out) })
    }
}
fn array<T>(p: &*const T, n: usize) -> Option<&[T]> {
    if n == 0 {
        return Some(&[]);
    }
    if p.is_null() || !p.is_aligned() || n > 65536 {
        return None;
    }
    // The caller provides n initialized records for the entire call.
    Some(unsafe { std::slice::from_raw_parts(*p, n) })
}
impl Bytes {
    fn get(&self) -> Option<&[u8]> {
        if self.len == 0 {
            return Some(&[]);
        }
        if self.data.is_null() || self.len > 16 * 1024 * 1024 {
            return None;
        }
        // Input storage is borrowed from C, never retained in an Output.
        Some(unsafe { std::slice::from_raw_parts(self.data, self.len) })
    }
    fn text(&self) -> Option<&str> {
        let s = std::str::from_utf8(self.get()?).ok()?;
        (!s.is_empty() && !s.contains('\0')).then_some(s)
    }
    fn ec(&self) -> Option<PublicKey> {
        (self.len == 33).then_some(())?;
        PublicKey::deserialize(self.get()?).ok()
    }
}
impl Address {
    fn addr(&self) -> Option<ProtocolAddress> {
        if self.device > i32::MAX as u32 {
            return None;
        }
        Some(ProtocolAddress::new(
            self.jid.text()?.into(),
            DeviceId::try_from(self.device).ok()?,
        ))
    }
}
impl Identity {
    fn secret(&self) -> Option<(IdentityKeyPair, PqIdentityKeyPair)> {
        Some((
            IdentityKeyPair::try_from(self.ec.get()?).ok()?,
            PqIdentityKeyPair::deserialize(self.pq.get()?).ok()?,
        ))
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_generate_identity() -> *mut Output {
    call(|| {
        let mut rng = rand::rng();
        let ec = IdentityKeyPair::generate(&mut rng);
        let pq = PqIdentityKeyPair::generate(&mut rng);
        Some(vec![
            ec.serialize().into_vec(),
            pq.serialize().into_vec(),
            ec.identity_key().serialize().into_vec(),
            pq.public_key().serialize().into_vec(),
        ])
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_generate_key(secret: Bytes, kind: u32, id: u32) -> *mut Output {
    call(|| {
        let ik = IdentityKeyPair::try_from(secret.get()?).ok()?;
        if kind == 3 {
            let k =
                KyberPreKeyRecord::generate(kem::KeyType::MLKEM1024, id.into(), ik.private_key())
                    .ok()?;
            return Some(vec![
                k.serialize().ok()?,
                k.public_key().ok()?.serialize().into_vec(),
                k.signature().ok()?,
            ]);
        }
        let mut rng = rand::rng();
        let k = KeyPair::generate(&mut rng);
        let pk = k.public_key.serialize().into_vec();
        match kind {
            1 => Some(vec![
                PreKeyRecord::new(id.into(), &k).serialize().ok()?,
                pk,
                vec![],
            ]),
            2 => {
                let sig = ik
                    .private_key()
                    .calculate_signature(&pk, &mut rng)
                    .ok()?
                    .into_vec();
                let ts = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .ok()?
                    .as_millis();
                let r = SignedPreKeyRecord::new(
                    id.into(),
                    Timestamp::from_epoch_millis(ts as u64),
                    &k,
                    &sig,
                );
                Some(vec![r.serialize().ok()?, pk, sig])
            }
            _ => None,
        }
    })
}
impl Manifest {
    fn binding(&self, ik: &IdentityKey) -> Option<[u8; PQ_KEM_BINDING_LEN]> {
        let keys = array(&self.one_time, self.count)?;
        let mut ids = HashSet::new();
        for k in std::iter::once(&self.spk)
            .chain(std::iter::once(&self.kem))
            .chain(keys)
        {
            if k.signature.len != 64
                || !ik
                    .public_key()
                    .verify_signature(k.key.get()?, k.signature.get()?)
            {
                return None;
            }
        }
        for k in std::iter::once(&self.kem).chain(keys) {
            if !ids.insert(k.id)
                || !matches!(
                    kem::PublicKey::deserialize(k.key.get()?).ok()?.key_type(),
                    kem::KeyType::MLKEM1024
                )
            {
                return None;
            }
        }
        let list = keys
            .iter()
            .map(|k| Some((k.id.into(), k.key.get()?)))
            .collect::<Option<Vec<_>>>()?;
        Some(pq_kem_binding(
            self.kem.id.into(),
            self.kem.key.get()?,
            &list,
        ))
    }
}
fn sign(ik: &IdentityKeyPair, pq: &PqIdentityKeyPair, msg: &[u8]) -> Option<Fields> {
    let mut rng = rand::rng();
    Some(vec![
        ik.private_key()
            .calculate_signature(msg, &mut rng)
            .ok()?
            .into_vec(),
        pq.sign(msg, &mut rng).ok()?.serialize().into_vec(),
    ])
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_sign_bundle(secret: Identity, m: Manifest) -> *mut Output {
    call(|| {
        let (ik, pq) = secret.secret()?;
        let t = pq_bundle_transcript(
            ik.identity_key(),
            &pq.public_key(),
            m.spk.id.into(),
            &m.spk.key.ec()?,
            &m.binding(ik.identity_key())?,
        );
        sign(&ik, &pq, &t)
    })
}
fn entries(list: &[Entry]) -> Option<Vec<KexAuthEntry<'_>>> {
    if list.is_empty() {
        return None;
    }
    list.iter()
        .map(|e| {
            e.recipient.addr()?;
            Some(KexAuthEntry {
                recipient_jid: e.recipient.jid.text()?,
                recipient_device_id: e.recipient.device,
                prekey_message: e.message.get()?,
            })
        })
        .collect()
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_sign_header(
    secret: Identity,
    sender: Address,
    p: *const Entry,
    n: usize,
) -> *mut Output {
    call(|| {
        let (ik, pq) = secret.secret()?;
        sender.addr()?;
        let t = pq_kex_auth_transcript(
            sender.jid.text()?,
            sender.device,
            ik.identity_key(),
            &pq.public_key(),
            &entries(array(&p, n)?)?,
        );
        sign(&ik, &pq, &t)
    })
}

// libsignal's in-memory stores do not perform I/O. Fail closed if an
// upstream change introduces a pending operation.
fn ready<T>(future: impl Future<Output = Result<T, SignalProtocolError>>) -> Option<T> {
    use std::task::{Context, Poll, Waker};
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(Ok(v)) => Some(v),
        _ => None,
    }
}
struct State {
    local: ProtocolAddress,
    remote: ProtocolAddress,
    store: InMemSignalProtocolStore,
    peer: IdentityKey,
}
impl Context {
    fn open(&self) -> Option<State> {
        let local = self.local.addr()?;
        let remote = self.remote.addr()?;
        let ik = IdentityKeyPair::try_from(self.local_ec_secret.get()?).ok()?;
        let peer = IdentityKey::new(self.trusted_remote.ec.ec()?);
        PqIdentityKey::deserialize(self.trusted_remote.pq.get()?).ok()?;
        let mut store = InMemSignalProtocolStore::new(ik, self.local.registration).ok()?;
        ready(store.identity_store.save_identity(&remote, &peer))?;
        if self.session.len != 0 {
            let s = SessionRecord::deserialize(self.session.get()?).ok()?;
            if s.local_identity_key_bytes().ok()? != ik.identity_key().serialize().as_ref()
                || s.remote_identity_key_bytes().ok()?? != self.trusted_remote.ec.get()?
            {
                return None;
            }
            ready(store.session_store.store_session(&remote, &s))?;
        }
        Some(State {
            local,
            remote,
            store,
            peer,
        })
    }
}
impl State {
    fn export(&self) -> Option<Vec<u8>> {
        ready(self.store.session_store.load_session(&self.remote))??
            .serialize()
            .ok()
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_start(
    ctx: Context,
    m: Manifest,
    ec_sig: Bytes,
    pq_sig: Bytes,
    ot: Key,
) -> *mut Output {
    call(|| {
        let mut s = ctx.open()?;
        let binding = m.binding(&s.peer)?;
        let mut rng = rand::rng();
        let k = array(&m.one_time, m.count)?
            .choose(&mut rng)
            .unwrap_or(&m.kem);
        let bundle = PreKeyBundle::new(
            ctx.remote.registration,
            s.remote.device_id(),
            Some((ot.id.into(), ot.key.ec()?)),
            m.spk.id.into(),
            m.spk.key.ec()?,
            m.spk.signature.get()?.to_vec(),
            k.id.into(),
            kem::PublicKey::deserialize(k.key.get()?).ok()?,
            k.signature.get()?.to_vec(),
            s.peer,
        )
        .ok()?
        .with_pq_identity(
            PqIdentityKey::deserialize(ctx.trusted_remote.pq.get()?).ok()?,
            PqSignature::deserialize(pq_sig.get()?).ok()?,
            ec_sig.get()?.to_vec(),
            binding.to_vec(),
        );
        ready(process_prekey_bundle(
            &s.remote,
            &s.local,
            &mut s.store.session_store,
            &mut s.store.identity_store,
            &bundle,
            SystemTime::now(),
            &mut rng,
        ))?;
        Some(vec![s.export()?])
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_encrypt(ctx: Context, key: Bytes) -> *mut Output {
    call(|| {
        if key.len != 32 {
            return None;
        }
        let mut s = ctx.open()?;
        let msg = ready(message_encrypt(
            key.get()?,
            &s.remote,
            &s.local,
            &mut s.store.session_store,
            &mut s.store.identity_store,
            SystemTime::now(),
            &mut rand::rng(),
        ))?;
        Some(vec![
            s.export()?,
            msg.serialize().to_vec(),
            vec![msg.message_type() as u8],
        ])
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekey_info(message: Bytes) -> *mut Output {
    call(|| {
        let pk = PreKeySignalMessage::try_from(message.get()?).ok()?;
        Some(vec![
            u32::from(pk.pre_key_id()?).to_be_bytes().to_vec(),
            u32::from(pk.signed_pre_key_id()).to_be_bytes().to_vec(),
            u32::from(pk.kyber_pre_key_id()?).to_be_bytes().to_vec(),
            pk.base_key().serialize().into_vec(),
        ])
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_decrypt(
    ctx: Context,
    kind: u8,
    message: Bytes,
    auth: Auth,
    records: Records,
) -> *mut Output {
    call(|| {
        let mut s = ctx.open()?;
        let wire = message.get()?;
        let mut base = vec![];
        let msg = match kind {
            2 => CiphertextMessage::SignalMessage(SignalMessage::try_from(wire).ok()?),
            3 => {
                let list = entries(array(&auth.entries, auth.count)?)?;
                let jid = ctx.local.jid.text()?;
                if !list.iter().any(|e| {
                    e.recipient_jid == jid
                        && e.recipient_device_id == ctx.local.device
                        && e.prekey_message == wire
                }) || !pq_kex_auth_verify(
                    ctx.remote.jid.text()?,
                    ctx.remote.device,
                    &s.peer,
                    ctx.trusted_remote.pq.get()?,
                    auth.pq_sig.get()?,
                    auth.ec_sig.get()?,
                    &list,
                ) {
                    return None;
                }
                let pk = PreKeySignalMessage::try_from(wire).ok()?;
                if pk.identity_key() != &s.peer
                    || pk.pre_key_id().is_none()
                    || pk.kyber_pre_key_id().is_none()
                {
                    return None;
                }
                base = pk.base_key().serialize().into_vec();
                if records.ec.len != 0 {
                    let ec = PreKeyRecord::deserialize(records.ec.get()?).ok()?;
                    ready(s.store.save_pre_key(ec.id().ok()?, &ec))?;
                }
                if records.spk.len != 0 {
                    let spk = SignedPreKeyRecord::deserialize(records.spk.get()?).ok()?;
                    ready(s.store.save_signed_pre_key(spk.id().ok()?, &spk))?;
                }
                if records.kem.len != 0 {
                    let kem = KyberPreKeyRecord::deserialize(records.kem.get()?).ok()?;
                    if !matches!(kem.public_key().ok()?.key_type(), kem::KeyType::MLKEM1024) {
                        return None;
                    }
                    ready(s.store.save_kyber_pre_key(kem.id().ok()?, &kem))?;
                }
                CiphertextMessage::PreKeySignalMessage(pk)
            }
            _ => return None,
        };
        let st = &mut s.store;
        let key = ready(message_decrypt(
            &msg,
            &s.remote,
            &s.local,
            &mut st.session_store,
            &mut st.identity_store,
            &mut st.pre_key_store,
            &st.signed_pre_key_store,
            &mut st.kyber_pre_key_store,
            &mut rand::rng(),
        ))?;
        if key.len() != 32 {
            return None;
        }
        Some(vec![s.export()?, key, base])
    })
}
