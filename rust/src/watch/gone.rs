//! Whoever is gone for good: the program is told until it has cleared up.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::Instant;

use super::Inner;
use crate::web::clean;

/// After a failure it is tried again: 1 s, 2 s, 4 s …
const AGAIN: Duration = Duration::from_secs(1);
const AGAIN_AT_MOST: Duration = Duration::from_secs(10 * 60);

/// Runs as long as the watch, unless the program does nothing about it.
pub(super) async fn run(inner: Arc<Inner>) {
    // Who failed since the last try, and what the log knows of whom.
    let (mut failed, mut told) = (BTreeSet::new(), BTreeMap::new());
    let (mut pause, mut again) = (AGAIN, Instant::now());
    loop {
        let mut bell = inner.kept.bell();
        for sub in inner.kept.now().left() {
            if failed.contains(&sub) {
                continue;
            }
            let did = match inner.program.gone(&sub).await {
                Ok(false) => return,
                Ok(true) => inner.kept.change(|s| s.done(&sub)).await,
                Err(why) => Err(why),
            };
            let Err(why) = did else {
                // The account is separated: idp hears it with a comparison.
                inner.changed.store(true, Ordering::Relaxed);
                continue;
            };
            if failed.is_empty() {
                again = Instant::now() + pause;
            }
            failed.insert(sub.clone());
            if told.get(&sub) != Some(&why) {
                let who = clean(&sub);
                let text = format!("the program has not cleared up after {who:?}, who is gone: ");
                inner.kept.say(true, text + &why);
                told.insert(sub, why);
            }
        }
        if failed.is_empty() {
            pause = AGAIN;
            if !std::mem::take(&mut told).is_empty() {
                let text = "the program has cleared up after everybody who is gone";
                inner.kept.say(false, text.into());
            }
            let _ = bell.changed().await; // it rings as long as we live
            continue;
        }
        tokio::select! {
            _ = bell.changed() => {}
            () = tokio::time::sleep_until(again) => {
                failed.clear();
                pause = (pause * 2).min(AGAIN_AT_MOST);
            }
        }
    }
}
