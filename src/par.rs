//! Run independent checks at the same time, keeping their order.
//!
//! The audit is mostly waiting: on child processes (`node -p`, `brew config`)
//! and on local handshakes. Running independent checks on scoped threads
//! turns the sum of those waits into roughly the longest one, while results
//! come back in the order the checks were listed, so the output is the same.

/// `f` applied to every item, at most `MAX` at a time, results in input order.
pub fn map<T, R, F>(items: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    const MAX: usize = 16;
    let mut out = Vec::with_capacity(items.len());
    for chunk in items.chunks(MAX) {
        std::thread::scope(|s| {
            let handles: Vec<_> = chunk.iter().map(|i| s.spawn(|| f(i))).collect();
            for h in handles {
                out.push(h.join().expect("a check panicked"));
            }
        });
    }
    out
}

/// Run boxed jobs at the same time; results in the order given.
pub fn all<'a, R: Send>(jobs: Vec<Box<dyn FnOnce() -> R + Send + 'a>>) -> Vec<R> {
    std::thread::scope(|s| {
        let handles: Vec<_> = jobs.into_iter().map(|j| s.spawn(j)).collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("a check panicked"))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn keeps_order() {
        let v: Vec<u32> = (0..40).collect();
        let out = super::map(&v, |x| {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(40 - x)));
            x * 2
        });
        assert_eq!(out, (0..40).map(|x| x * 2).collect::<Vec<_>>());
        let jobs: Vec<Box<dyn FnOnce() -> u8 + Send>> = vec![Box::new(|| 1), Box::new(|| 2)];
        assert_eq!(super::all(jobs), vec![1, 2]);
    }
}
