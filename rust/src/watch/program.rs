//! What only the program itself knows.

use std::future::Future;
use std::pin::Pin;

use super::rule::Said;
use crate::guard::StoreError;
use crate::web::clean;

/// What only the program itself knows, for the comparison with idp: once a day,
/// and soon after [`Watch::changed`](super::Watch::changed). `Ok(None)` is what
/// each says by itself: the program does not say it. If one fails, nothing is
/// compared, and it is tried again. `()` says nothing.
pub trait Program: Send + Sync + 'static {
    /// All that the program connects with idp, by
    /// [`Person::subject`](crate::Person::subject). Whom it leaves out, idp
    /// forgets here, and so does the watch: say everybody or nothing. Whoever is
    /// signed in is never left out.
    fn accounts(&self) -> impl Future<Output = Result<Option<Vec<String>>, StoreError>> + Send {
        async { Ok(None) }
    }

    /// Those of them who administer something in the program. They have to sign
    /// in with a second factor. For programs whose rights do not come from idp.
    fn administrators(
        &self,
    ) -> impl Future<Output = Result<Option<Vec<String>>, StoreError>> + Send {
        async { Ok(None) }
    }

    /// How many accounts the program keeps itself.
    fn kept_here(&self) -> impl Future<Output = Result<Option<u64>, StoreError>> + Send {
        async { Ok(None) }
    }

    /// This account is gone at idp, for good: the program deletes or empties what
    /// it has of the person, and separates the account. `Ok(Some(()))` once
    /// nothing is left to do. Nothing brings them back afterwards, so do it in one
    /// transaction, and do nothing if nobody is found: several processes may be
    /// told, and one of them more than once.
    ///
    /// Only this one says something is over that can never go on.
    /// [`Standing::Closed`](super::Standing::Closed) can change.
    ///
    /// If it fails, it is told again, after ten minutes at most, and also after a
    /// restart. That holds nothing else up.
    fn gone(&self, sub: &str) -> impl Future<Output = Result<Option<()>, StoreError>> + Send {
        let _ = sub;
        async { Ok(None) }
    }
}

impl Program for () {}

/// A [`Program`], whichever it is.
pub(super) trait Says: Send + Sync {
    fn says(&self) -> Pin<Box<dyn Future<Output = Result<Said, String>> + Send + '_>>;
    /// False: the program does nothing about it.
    fn gone<'a>(
        &'a self,
        sub: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;
}

impl<P: Program> Says for P {
    fn says(&self) -> Pin<Box<dyn Future<Output = Result<Said, String>> + Send + '_>> {
        let why = |what: &'static str| {
            move |e: StoreError| format!("the program cannot say {what}: {}", clean(&e.to_string()))
        };
        Box::pin(async move {
            let accounts = self.accounts().await;
            let administrators = self.administrators().await;
            let kept_here = self.kept_here().await;
            Ok(Said {
                accounts: accounts.map_err(why("its accounts"))?,
                administrators: administrators.map_err(why("its administrators"))?,
                kept_here: kept_here.map_err(why("how many accounts it keeps"))?,
            })
        })
    }

    fn gone<'a>(
        &'a self,
        sub: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            let did = Program::gone(self, sub).await;
            Ok(did.map_err(|e| clean(&e.to_string()))?.is_some())
        })
    }
}
