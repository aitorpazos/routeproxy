//! One bounded cache per immutable policy snapshot. Skip signed, EDNS and unknown records.
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RecordType,
};
use std::{collections::HashMap, sync::Mutex, time::Instant};
struct Entry {
    at: Instant,
    ttl: u32,
    answer: Message,
}
#[derive(Default)]
pub(crate) struct Cache(Mutex<HashMap<Vec<u8>, Entry>>);
impl Cache {
    pub fn get(&self, request: &[u8], id: u16) -> Option<Vec<u8>> {
        let mut cache = self.0.lock().ok()?;
        let key = request.get(2..)?;
        let e = cache.get(key)?;
        let age = e.at.elapsed().as_secs();
        if age >= u64::from(e.ttl) {
            cache.remove(key);
            return None;
        }
        let mut reply = e.answer.clone();
        drop(cache);
        reply.set_id(id);
        for r in reply.answers_mut() {
            r.set_ttl(r.ttl().saturating_sub(age as u32));
        }
        reply.to_vec().ok()
    }
    pub fn save(&self, request: &[u8], reply: &[u8]) {
        if request.len() > 512 || reply.len() > 4096 {
            return;
        }
        let Ok(answer) = Message::from_vec(reply) else {
            return;
        };
        if answer.truncated()
            || answer.response_code() != ResponseCode::NoError
            || answer.answers().is_empty()
            || !answer.name_servers().is_empty()
            || !answer.additionals().is_empty()
            || answer.extensions().is_some()
            || answer.authentic_data()
            || answer.answers().iter().any(|a| {
                !matches!(
                    a.record_type(),
                    RecordType::A
                        | RecordType::AAAA
                        | RecordType::CNAME
                        | RecordType::TXT
                        | RecordType::SRV
                )
            })
        {
            return;
        }
        let ttl = answer
            .answers()
            .iter()
            .map(|r| r.ttl())
            .min()
            .unwrap_or(0)
            .min(3600);
        if ttl == 0 {
            return;
        }
        if let Ok(mut cache) = self.0.lock() {
            if cache.len() >= 1024 {
                cache.clear()
            }
            cache.insert(
                request[2..].to_vec(),
                Entry {
                    at: Instant::now(),
                    ttl,
                    answer,
                },
            );
        }
    }
}
