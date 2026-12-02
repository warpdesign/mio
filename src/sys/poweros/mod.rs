//! PowerOS: bsdsocket.library's sockets, through `std::os::poweros::net`.
//!
//! A socket is a descriptor of std's net task, which makes every call on
//! it; std's sockets are non-blocking in the library, and once std's own
//! flag says so (`set_nonblocking`) a call that would wait answers
//! `WouldBlock`. The selector is std's `Poller`: one wait on many
//! sockets, which a `Waker`, or a change to what is registered, ends.
//!
//! The poll is level-triggered, so the selector makes it edge-triggered
//! as mio's `poll(2)` selector does: an interest that fired is put down
//! until an I/O call on the source answers `WouldBlock`, when
//! `IoSourceState::do_io` puts it up again. A poll knows only readable and
//! writable: an error, or the other side's end, is found by the call the
//! event leads to.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::os::poweros::net::{PollSocket, Poller, RawSocket};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(debug_assertions)]
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::{Interest, Token};

/// Unique id for use as `SelectorId`.
#[cfg(debug_assertions)]
static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

#[derive(Debug)]
pub struct Selector {
    state: Arc<State>,
}

/// A registered socket: its token, and what it was registered for that
/// is up - not yet fired since the last `WouldBlock`.
#[derive(Clone, Copy, Debug)]
struct Source {
    token: Token,
    read: bool,
    write: bool,
}

impl Source {
    fn new(token: Token, interests: Interest) -> Source {
        Source {
            token,
            read: interests.is_readable(),
            write: interests.is_writable(),
        }
    }
}

struct State {
    poller: Poller,
    sources: Mutex<HashMap<RawSocket, Source>>,
    /// A select is waiting in the poll: a change ends the poll, for the
    /// select to wait again with the change.
    polling: AtomicBool,
    changed: AtomicBool,
    /// The token of the `Waker` that woke the poll, for the event it gives.
    woken: Mutex<Option<Token>>,
    #[cfg(debug_assertions)]
    id: usize,
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("sources", &self.sources)
            .finish()
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Selector {
    pub fn new() -> io::Result<Selector> {
        Ok(Selector {
            state: Arc::new(State {
                poller: Poller::new(),
                sources: Mutex::new(HashMap::new()),
                polling: AtomicBool::new(false),
                changed: AtomicBool::new(false),
                woken: Mutex::new(None),
                #[cfg(debug_assertions)]
                id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            }),
        })
    }

    pub fn try_clone(&self) -> io::Result<Selector> {
        Ok(Selector {
            state: self.state.clone(),
        })
    }

    cfg_io_source! {
        #[cfg(debug_assertions)]
        pub fn id(&self) -> usize {
            self.state.id
        }
    }

    pub fn select(&self, events: &mut Events, timeout: Option<Duration>) -> io::Result<()> {
        events.clear();
        let state = &*self.state;
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        loop {
            state.polling.store(true, Ordering::SeqCst);
            state.changed.store(false, Ordering::SeqCst);
            let mut sockets: Vec<PollSocket> = locked(&state.sources)
                .iter()
                .filter(|(_, source)| source.read || source.write)
                .map(|(&fd, source)| PollSocket::new(fd, source.read, source.write))
                .collect();
            let left = match deadline {
                Some(deadline) => Some(deadline.saturating_duration_since(Instant::now())),
                None if timeout.is_some() => Some(Duration::MAX),
                None => None,
            };
            let wait = if locked(&state.woken).is_some() {
                Some(Duration::ZERO)
            } else {
                left
            };
            let polled = state.poller.poll(&mut sockets, wait);
            state.polling.store(false, Ordering::SeqCst);
            let ready = polled?;

            if let Some(token) = locked(&state.woken).take() {
                events.push(Event {
                    token,
                    readable: true,
                    writable: false,
                });
            }
            if ready > 0 {
                let mut sources = locked(&state.sources);
                for socket in &sockets {
                    // Gone or changed while the poll waited: what is
                    // registered now counts.
                    let Some(source) = sources.get_mut(&socket.socket()) else {
                        continue;
                    };
                    let readable = socket.is_readable() && source.read;
                    let writable = socket.is_writable() && source.write;
                    if !(readable || writable) {
                        continue;
                    }
                    events.push(Event {
                        token: source.token,
                        readable,
                        writable,
                    });
                    source.read &= !readable;
                    source.write &= !writable;
                }
            }
            let out_of_time = wait == Some(Duration::ZERO)
                || deadline.is_some_and(|deadline| Instant::now() >= deadline);
            if !events.is_empty() || out_of_time || !state.changed.load(Ordering::SeqCst) {
                return Ok(());
            }
            // Woken by a change to what is registered: wait again with it.
        }
    }

    /// What is registered changed: the poll waiting now, if any, ended to
    /// wait again with it.
    fn changed(&self) {
        let state = &*self.state;
        state.changed.store(true, Ordering::SeqCst);
        if state.polling.load(Ordering::SeqCst) {
            state.poller.wake();
        }
    }

    pub fn register(&self, fd: RawSocket, token: Token, interests: Interest) -> io::Result<()> {
        {
            let mut sources = locked(&self.state.sources);
            if sources.contains_key(&fd) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "I/O source already registered with this `Registry`",
                ));
            }
            sources.insert(fd, Source::new(token, interests));
        }
        self.changed();
        Ok(())
    }

    pub fn reregister(&self, fd: RawSocket, token: Token, interests: Interest) -> io::Result<()> {
        {
            let mut sources = locked(&self.state.sources);
            let source = sources.get_mut(&fd).ok_or(io::ErrorKind::NotFound)?;
            *source = Source::new(token, interests);
        }
        self.changed();
        Ok(())
    }

    pub fn deregister(&self, fd: RawSocket) -> io::Result<()> {
        locked(&self.state.sources)
            .remove(&fd)
            .ok_or(io::ErrorKind::NotFound)?;
        self.changed();
        Ok(())
    }

    pub fn wake(&self, token: Token) -> io::Result<()> {
        locked(&self.state.woken).replace(token);
        self.state.poller.wake();
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Event {
    token: Token,
    readable: bool,
    writable: bool,
}

pub type Events = Vec<Event>;

pub mod event {
    use std::fmt;

    use crate::sys::Event;
    use crate::Token;

    pub fn token(event: &Event) -> Token {
        event.token
    }

    pub fn is_readable(event: &Event) -> bool {
        event.readable
    }

    pub fn is_writable(event: &Event) -> bool {
        event.writable
    }

    pub fn is_error(_: &Event) -> bool {
        false
    }

    pub fn is_read_closed(_: &Event) -> bool {
        false
    }

    pub fn is_write_closed(_: &Event) -> bool {
        false
    }

    pub fn is_priority(_: &Event) -> bool {
        false
    }

    pub fn is_aio(_: &Event) -> bool {
        false
    }

    pub fn is_lio(_: &Event) -> bool {
        false
    }

    pub fn debug_details(f: &mut fmt::Formatter<'_>, event: &Event) -> fmt::Result {
        f.debug_struct("poll_event")
            .field("token", &event.token)
            .field("readable", &event.readable)
            .field("writable", &event.writable)
            .finish()
    }
}

#[derive(Debug)]
pub(crate) struct Waker {
    selector: Selector,
    token: Token,
}

impl Waker {
    pub(crate) fn new(selector: &Selector, token: Token) -> io::Result<Waker> {
        Ok(Waker {
            selector: selector.try_clone()?,
            token,
        })
    }

    pub(crate) fn wake(&self) -> io::Result<()> {
        self.selector.wake(self.token)
    }
}

cfg_io_source! {
    use crate::Registry;

    /// A source's registration: the interest a `WouldBlock` puts up again.
    pub(crate) struct IoSourceState {
        inner: Option<Box<Registered>>,
    }

    struct Registered {
        selector: Selector,
        token: Token,
        interests: Interest,
        fd: RawSocket,
        registered: bool,
    }

    impl IoSourceState {
        pub(crate) fn new() -> IoSourceState {
            IoSourceState { inner: None }
        }

        pub(crate) fn do_io<T, F, R>(&self, f: F, io: &T) -> io::Result<R>
        where
            F: FnOnce(&T) -> io::Result<R>,
        {
            let result = f(io);
            if let Err(err) = &result {
                if err.kind() == io::ErrorKind::WouldBlock {
                    if let Some(state) = &self.inner {
                        state.selector.reregister(state.fd, state.token, state.interests)?;
                    }
                }
            }
            result
        }

        pub(crate) fn register(
            &mut self,
            registry: &Registry,
            token: Token,
            interests: Interest,
            fd: RawSocket,
        ) -> io::Result<()> {
            if self.inner.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            let selector = registry.selector().try_clone()?;
            selector.register(fd, token, interests)?;
            self.inner = Some(Box::new(Registered {
                selector,
                token,
                interests,
                fd,
                registered: true,
            }));
            Ok(())
        }

        pub(crate) fn reregister(
            &mut self,
            registry: &Registry,
            token: Token,
            interests: Interest,
            fd: RawSocket,
        ) -> io::Result<()> {
            match self.inner.as_mut() {
                Some(state) => registry.selector().reregister(fd, token, interests).map(|()| {
                    state.token = token;
                    state.interests = interests;
                }),
                None => Err(io::ErrorKind::NotFound.into()),
            }
        }

        pub(crate) fn deregister(&mut self, registry: &Registry, fd: RawSocket) -> io::Result<()> {
            if let Some(mut state) = self.inner.take() {
                // Deregistered here, not again by its drop.
                state.registered = false;
            }
            registry.selector().deregister(fd)
        }
    }

    impl Drop for Registered {
        fn drop(&mut self) {
            if self.registered {
                let _ = self.selector.deregister(self.fd);
            }
        }
    }
}

cfg_net! {
    /// An address as the library takes it: BSD's, its length first.
    fn sockaddr(address: &std::net::SocketAddr) -> ([u8; 28], u32) {
        let mut bytes = [0u8; 28];
        match address {
            std::net::SocketAddr::V4(address) => {
                bytes[0] = 16;
                bytes[1] = 2;
                bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
                bytes[4..8].copy_from_slice(&address.ip().octets());
                (bytes, 16)
            }
            std::net::SocketAddr::V6(address) => {
                bytes[0] = 28;
                bytes[1] = 28;
                bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
                bytes[4..8].copy_from_slice(&address.flowinfo().to_ne_bytes());
                bytes[8..24].copy_from_slice(&address.ip().octets());
                bytes[24..28].copy_from_slice(&address.scope_id().to_ne_bytes());
                (bytes, 28)
            }
        }
    }

    /// A call's answer, or the base's error number.
    fn check(base: *mut std::ffi::c_void, answer: i32) -> Result<i32, i32> {
        use std::os::poweros::net::raw;
        if answer < 0 {
            Err(unsafe { raw::errno(base) })
        } else {
            Ok(answer)
        }
    }

    /// `call` on the net task: an error number as an `io::Error`.
    fn net<T: Send>(
        call: impl FnOnce(*mut std::ffi::c_void) -> Result<T, i32> + Send,
    ) -> io::Result<T> {
        std::os::poweros::net::on_net_task(call)?.map_err(io::Error::from_raw_os_error)
    }

    pub(crate) mod tcp {
        use std::io;
        use std::net::{self, SocketAddr};
        use std::os::poweros::net::{raw, AsRawSocket, RawSocket};

        use super::{check, net, sockaddr};

        const SOCK_STREAM: i32 = 1;
        const FIONBIO: u32 = 0x8004_667E;
        const EINPROGRESS: i32 = 36;
        const SOL_SOCKET: i32 = 0xFFFF;
        const SO_REUSEADDR: i32 = 0x0004;

        /// A stream socket of `address`'s family, non-blocking in the
        /// library as every socket on the net task is.
        pub(crate) fn new_for_addr(address: SocketAddr) -> io::Result<RawSocket> {
            let family = if address.is_ipv4() { 2 } else { 28 };
            net(move |base| {
                let fd = check(base, unsafe { raw::socket(base, family, SOCK_STREAM, 0) })?;
                let mut on = 1i32;
                if let Err(code) = check(base, unsafe {
                    raw::ioctl(base, fd, FIONBIO, (&mut on as *mut i32).cast())
                }) {
                    unsafe { raw::close(base, fd) };
                    return Err(code);
                }
                Ok(fd)
            })
        }

        pub(crate) fn bind(socket: &net::TcpListener, addr: SocketAddr) -> io::Result<()> {
            socket.set_nonblocking(true)?;
            let fd = socket.as_raw_socket();
            let (bytes, length) = sockaddr(&addr);
            net(move |base| {
                check(base, unsafe { raw::bind(base, fd, bytes.as_ptr().cast(), length) }).map(drop)
            })
        }

        /// The connect begun: done once the stream is writable.
        pub(crate) fn connect(socket: &net::TcpStream, addr: SocketAddr) -> io::Result<()> {
            socket.set_nonblocking(true)?;
            let fd = socket.as_raw_socket();
            let (bytes, length) = sockaddr(&addr);
            net(move |base| {
                match check(base, unsafe { raw::connect(base, fd, bytes.as_ptr().cast(), length) }) {
                    Ok(_) | Err(EINPROGRESS) => Ok(()),
                    Err(code) => Err(code),
                }
            })
        }

        pub(crate) fn listen(socket: &net::TcpListener, backlog: i32) -> io::Result<()> {
            let fd = socket.as_raw_socket();
            net(move |base| check(base, unsafe { raw::listen(base, fd, backlog) }).map(drop))
        }

        pub(crate) fn set_reuseaddr(socket: &net::TcpListener, reuseaddr: bool) -> io::Result<()> {
            let fd = socket.as_raw_socket();
            let value = i32::from(reuseaddr);
            net(move |base| {
                check(base, unsafe {
                    raw::setsockopt(
                        base,
                        fd,
                        SOL_SOCKET,
                        SO_REUSEADDR,
                        (&value as *const i32).cast(),
                        4,
                    )
                })
                .map(drop)
            })
        }

        pub(crate) fn accept(listener: &net::TcpListener) -> io::Result<(net::TcpStream, SocketAddr)> {
            let (stream, address) = listener.accept()?;
            stream.set_nonblocking(true)?;
            Ok((stream, address))
        }
    }

    pub(crate) mod udp {
        use std::io;
        use std::net::{self, SocketAddr};
        use std::os::poweros::net::{raw, AsRawSocket};

        use super::{check, net};

        const IPPROTO_IPV6: i32 = 41;
        const IPV6_V6ONLY: i32 = 27;

        pub fn bind(addr: SocketAddr) -> io::Result<net::UdpSocket> {
            let socket = net::UdpSocket::bind(addr)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        }

        pub(crate) fn only_v6(socket: &net::UdpSocket) -> io::Result<bool> {
            let fd = socket.as_raw_socket();
            net(move |base| {
                let mut value = 0i32;
                let mut length = 4u32;
                check(base, unsafe {
                    raw::getsockopt(
                        base,
                        fd,
                        IPPROTO_IPV6,
                        IPV6_V6ONLY,
                        (&mut value as *mut i32).cast(),
                        &mut length,
                    )
                })?;
                Ok(value != 0)
            })
        }
    }
}
