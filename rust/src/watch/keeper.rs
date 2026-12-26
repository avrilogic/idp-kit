//! The state in memory, and in the store that several processes of the program
//! may share.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::{Mutex, watch};

use super::rule::Kept;
use crate::guard::StoreError;
use crate::web::clean;
use crate::{KeyStore, Line, Log};

/// So often the time of the last answer is kept, in seconds, if nothing else is
/// new. After a restart it then looks older, never newer.
const KEPT_EVERY: i64 = 60;
/// To write while others write, too. Each time one of them got on.
const TRIES: usize = 50;

type Soon<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

/// A [`KeyStore`], whichever it is.
trait Store: Send + Sync {
    fn load(&self) -> Soon<'_, Option<String>>;
    fn swap<'a>(&'a self, before: Option<&'a str>, after: &'a str) -> Soon<'a, bool>;
}

impl<S: KeyStore> Store for S {
    fn load(&self) -> Soon<'_, Option<String>> {
        Box::pin(KeyStore::load(self))
    }

    fn swap<'a>(&'a self, before: Option<&'a str>, after: &'a str) -> Soon<'a, bool> {
        Box::pin(KeyStore::swap(self, before, after))
    }
}

/// The store, as it was read or written last, with the time that stands in it.
#[derive(Default)]
struct Written {
    text: Option<String>,
    fresh_at: i64,
}

pub(super) struct Keeper {
    store: Box<dyn Store>,
    log: Log,
    /// Held while the store is read or written.
    writing: Mutex<Written>,
    held: watch::Sender<Arc<Kept>>,
}

fn store_error(e: &StoreError) -> String {
    format!("the store: {}", clean(&e.to_string()))
}

impl Keeper {
    pub async fn new(store: impl KeyStore, log: Log) -> Result<Keeper, String> {
        let keeper = Keeper {
            store: Box::new(store),
            log,
            writing: Mutex::default(),
            held: watch::Sender::default(),
        };
        keeper.refresh().await?;
        Ok(keeper)
    }

    pub fn say(&self, trouble: bool, text: String) {
        (self.log)(Line { trouble, text });
    }

    pub fn now(&self) -> Arc<Kept> {
        self.held.borrow().clone()
    }

    /// Changes when something is new.
    pub fn bell(&self) -> watch::Receiver<Arc<Kept>> {
        self.held.subscribe()
    }

    /// Wakes whoever waits.
    pub fn ring(&self) {
        self.held.send_modify(|_| {});
    }

    /// Forgets everything: the program goes on under another name. It is written
    /// with the first thing that idp says.
    pub async fn begin(&self, issuer: &str, program: &str) {
        let _writing = self.writing.lock().await;
        self.held.send_replace(Arc::new(Kept {
            issuer: issuer.to_owned(),
            program: program.to_owned(),
            ..Kept::default()
        }));
    }

    /// Looks whether another process has written something.
    pub async fn refresh(&self) -> Result<(), String> {
        self.load(&mut *self.writing.lock().await).await
    }

    async fn load(&self, written: &mut Written) -> Result<(), String> {
        let text = self.store.load().await.map_err(|e| store_error(&e))?;
        if text == written.text {
            return Ok(());
        }
        let read = text.as_deref().map(Kept::read);
        *written = Written { text, fresh_at: 0 };
        match read {
            None => {}
            Some(Err(e)) => self.say(true, format!("what was kept about sessions is no use: {e}")),
            Some(Ok(found)) => {
                written.fresh_at = found.fresh_at;
                let next = self.now().or(found);
                self.held.send_replace(Arc::new(next));
            }
        }
        Ok(())
    }

    /// Changes the state, first in the store and then here, also if others do so
    /// at the same moment: then `f` is called once more, with what they wrote.
    pub async fn change<R>(&self, mut f: impl FnMut(&mut Kept) -> R) -> Result<R, String> {
        let mut written = self.writing.lock().await;
        for _ in 0..TRIES {
            let ours = self.now();
            let mut next = Kept::clone(&ours);
            let result = f(&mut next);
            let fresh_at = next.fresh_at;
            next.fresh_at = written.fresh_at;
            let same = written.text.as_deref() == Some(next.text().as_str());
            next.fresh_at = fresh_at;
            if same && (0..KEPT_EVERY).contains(&(fresh_at - written.fresh_at)) {
                if fresh_at != ours.fresh_at {
                    self.held.send_replace(Arc::new(next));
                }
                return Ok(result);
            }
            let text = next.text();
            let swapped = self.store.swap(written.text.as_deref(), &text).await;
            if swapped.map_err(|e| store_error(&e))? {
                *written = Written {
                    text: Some(text),
                    fresh_at,
                };
                self.held.send_replace(Arc::new(next));
                return Ok(result);
            }
            self.load(&mut written).await?;
        }
        Err("the store: it is changed again and again".into())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A store that counts what is written.
    #[derive(Clone, Default)]
    struct Row(Arc<Mutex<Held>>);

    #[derive(Default)]
    struct Held {
        text: Option<String>,
        writes: usize,
        broken: bool,
        /// Somebody else writes this before the next one does.
        between: Option<String>,
    }

    impl Row {
        fn set(&self, f: impl FnOnce(&mut Held)) {
            f(&mut self.0.lock().unwrap());
        }

        fn writes(&self) -> usize {
            self.0.lock().unwrap().writes
        }

        fn kept(&self) -> Kept {
            Kept::read(self.0.lock().unwrap().text.as_ref().unwrap()).unwrap()
        }
    }

    impl KeyStore for Row {
        async fn load(&self) -> Result<Option<String>, StoreError> {
            let held = self.0.lock().unwrap();
            if held.broken {
                return Err("no\nconnection".into());
            }
            Ok(held.text.clone())
        }

        async fn swap(&self, before: Option<&str>, after: &str) -> Result<bool, StoreError> {
            let mut held = self.0.lock().unwrap();
            if let Some(text) = held.between.take() {
                held.text = Some(text);
            }
            if held.broken {
                return Err("no\nconnection".into());
            }
            let same = held.text.as_deref() == before;
            if same {
                held.text = Some(after.to_owned());
                held.writes += 1;
            }
            Ok(same)
        }
    }

    async fn keeps(row: &Row) -> Keeper {
        Keeper::new(row.clone(), Arc::new(|_| {})).await.unwrap()
    }

    #[tokio::test]
    async fn the_time_is_kept_once_a_minute() {
        let row = Row::default();
        let keeper = keeps(&row).await;
        for at in 1000..1060 {
            keeper.change(|s| s.heard_at(at)).await.unwrap();
        }
        assert_eq!((row.writes(), keeper.now().fresh_at), (1, 1059));
        // Whoever starts now knows less, not more.
        assert_eq!(keeps(&row).await.now().fresh_at, 1000);
        keeper.change(|s| s.heard_at(1060)).await.unwrap();
        keeper.change(|s| s.heard_at(1061)).await.unwrap();
        // Anything else is written at once, and the time with it.
        keeper.change(|s| s.end("s", 1061)).await.unwrap();
        assert_eq!((row.writes(), row.kept().fresh_at), (3, 1061));
        keeper.change(|s| s.end("s", 1062)).await.unwrap();
        assert_eq!(row.writes(), 3, "it writes though nothing is new");
    }

    #[tokio::test]
    async fn somebody_else_writes_first() {
        let row = Row::default();
        let (one, other) = (keeps(&row).await, keeps(&row).await);
        one.change(|s| s.end("a", 1000)).await.unwrap();
        let mut theirs = row.kept();
        theirs.end("b", 1000);
        row.set(|held| held.between = Some(theirs.text()));
        one.change(|s| s.end("c", 1000)).await.unwrap();
        assert_eq!(row.kept().sessions.len(), 3);
        other.refresh().await.unwrap();
        assert_eq!(other.now().sessions.len(), 3);
    }

    #[tokio::test]
    async fn a_store_that_does_not_work() {
        let row = Row::default();
        row.set(|held| held.broken = true);
        let error = Keeper::new(row.clone(), Arc::new(|_| {})).await.err();
        assert_eq!(error.as_deref(), Some("the store: noconnection"));
        row.set(|held| held.broken = false);
        let keeper = keeps(&row).await;
        row.set(|held| held.broken = true);
        let error = keeper.change(|s| s.end("a", 1000)).await.err();
        assert_eq!(error.as_deref(), Some("the store: noconnection"));
        // What is not in the store does not count.
        assert!(keeper.now().sessions.is_empty());
    }

    #[tokio::test]
    async fn words_in_the_store() {
        let row = Row::default();
        row.set(|held| held.text = Some("words".into()));
        let keeper = keeps(&row).await;
        keeper.change(|s| s.end("a", 1000)).await.unwrap();
        assert_eq!(row.kept().sessions.len(), 1);
        // While it runs, it goes on with what it knows.
        row.set(|held| held.text = Some("words".into()));
        keeper.change(|s| s.end("b", 1000)).await.unwrap();
        assert_eq!(row.kept().sessions.len(), 2);
    }
}
