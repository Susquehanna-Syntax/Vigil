// @ts-check
// vigil-docker-live.js
// Owns: the browser half of the docker live channel (dx.2's server socket) —
//   connect once per host, ask for one request at a time, hold streams open,
//   and when the socket drops: wait, dial again, and re-ask for every stream
//   that was open, so the page only has to draw what arrives.
// HTML: none of its own; pages/_containers.html shows its status in the pill.
// Depends on: nothing (loaded before vigil-containers.js, which is its caller).
// API: WS /ws/docker/<host_id>/. A read or a stream carries its arguments in the
//      frame itself, {"id","op","target",…}; a change carries them in "args",
//      which is what the server signs. Back come {"id","ok","data"},
//      {"id","ok":false,"error"}, {"id","ok","stream"}, {"stream","event"}, and
//      {"ok":false,"stream","error"} when a stream ends by itself.

/** The ops the server signs (docker_ws.py MUTATIONS). */
const _DOCKER_CHANGES = new Set(['start', 'stop', 'restart', 'update', 'recreate', 'pull', 'remove',
  'remove_image', 'remove_volume', 'remove_network', 'prune', 'compose_up', 'compose_down',
  'kill', 'pause', 'unpause']);

/** @param {number} id @param {string} op @param {any} args @returns {any} */
function _dockerFrame(id, op, args) {
  return _DOCKER_CHANGES.has(op) ? { id, op, args: args || {} } : { ...args, id, op };
}

/* The one place that reads `location`, so a test can stand in for the page. */
/** @param {string} hostId @param {any} o @returns {string} */
function _dockerLiveUrl(hostId, o) {
  if (o && o.url) return o.url;
  const secure = typeof location !== 'undefined' && location.protocol
    && location.protocol.indexOf('s') > 0;
  const host = typeof location !== 'undefined' ? location.host : '';
  return (secure ? 'wss://' : 'ws://') + host + '/ws/docker/' + hostId + '/';
}

/**
 * Open the docker live channel to one host.
 *
 * @param {string} hostId
 * @param {{baseDelayMs?: number, maxDelayMs?: number, url?: string,
 *   WebSocket?: any}=} opts  baseDelayMs/maxDelayMs shape the backoff (1, 2, 4
 *   … 30 s by default); a test shortens them and hands its own WebSocket.
 * @returns {{request: (op: string, args: object) => Promise<any>,
 *   stream: (op: string, args: object, onEvent: (ev: any) => void,
 *     onEnd?: (error: string) => void) => (() => void),
 *   onStatus: (cb: (status: string) => void) => (() => void),
 *   close: () => void}}
 */
function connectDockerLive(hostId, opts) {
  const o = opts || {};
  const baseDelay = o.baseDelayMs === undefined ? 1000 : o.baseDelayMs;
  const maxDelay = o.maxDelayMs === undefined ? 30000 : o.maxDelayMs;
  const url = _dockerLiveUrl(hostId, o);
  /** @type {any} */
  const WS = o.WebSocket || (typeof WebSocket !== 'undefined' ? WebSocket : null);
  if (!WS) throw new Error('this browser has no WebSocket');

  let nextId = 1;
  /** @type {any} */
  let sock = null;
  let attempt = 0;
  /** @type {any} */
  let retryTimer = null;
  let closedByUs = false;
  /** id -> {resolve, reject, streamKey} waiting for that frame's answer. */
  const pending = new Map();
  /** key -> {op, args, onEvent, onEnd, sid} every stream the page wants open. */
  const streams = new Map();
  /** Frames written before the socket was up, in order. */
  let queue = [];
  let status = 'connecting';
  const statusCbs = new Set();

  const write = (frame) => {
    if (sock && sock.readyState === 1) sock.send(JSON.stringify(frame));
    else queue.push(frame);
  };
  const setStatus = (s) => {
    if (s === status) return;
    status = s;
    for (const cb of [...statusCbs]) cb(s);
  };
  const failAll = (why) => {
    for (const [, p] of pending) p.reject(new Error(why));
    pending.clear();
    // An event that arrives while no stream is acked would be dropped by the
    // sid lookup anyway; dropping the want-list would mean never asking again.
    queue = [];
  };

  /** Over until the next reconnect asks for it again. */
  const streamEnded = (entry, error) => {
    entry.sid = null;
    if (entry.onEnd) entry.onEnd(error || 'the stream ended');
  };

  /** @param {any} frame */
  const onFrame = (frame) => {
    if (!frame || typeof frame !== 'object') return;
    if (frame.stream !== undefined && frame.id === undefined) {
      for (const [, entry] of [...streams]) {
        if (entry.sid !== frame.stream) continue;
        if (frame.ok === false) streamEnded(entry, frame.error);
        else entry.onEvent(frame.event);
      }
      return;
    }
    const p = pending.get(frame.id);
    if (!p) return;
    pending.delete(frame.id);
    if (frame.ok) {
      if (p.streamKey) {
        const entry = streams.get(p.streamKey);
        if (entry) entry.sid = frame.stream;
        // Cancelled before it had an id: it must not stay open over there.
        else write({ id: nextId++, op: 'cancel', stream: frame.stream });
      }
      p.resolve(frame.data);
    } else {
      if (p.streamKey) {
        const entry = streams.get(p.streamKey);
        if (entry) streamEnded(entry, frame.error);
      }
      p.reject(new Error(frame.error || 'the docker channel said no'));
    }
  };

  const open = () => {
    sock = new WS(url);
    sock.onopen = () => {
      attempt = 0;
      setStatus('live');
      const waiting = queue;
      queue = [];
      // Streams first: their events are the thing that keeps the page true,
      // and the gap between the last event and the resubscribe is lost anyway.
      for (const [key, entry] of streams) {
        const id = nextId++;
        pending.set(id, { resolve: () => {}, reject: () => {}, streamKey: key });
        write(_dockerFrame(id, entry.op, entry.args));
      }
      for (const frame of waiting) write(frame);
    };
    sock.onmessage = (/** @type {any} */ ev) => {
      let frame = null;
      try { frame = JSON.parse(String(ev.data)); } catch (e) { return; /* state-ok: not a frame, nothing to show */ }
      onFrame(frame);
    };
    sock.onerror = () => { if (sock) sock.close(); };
    sock.onclose = () => {
      sock = null;
      failAll('the docker channel closed');
      for (const [, entry] of streams) entry.sid = null;
      if (closedByUs) return;
      setStatus('reconnecting');
      const delay = Math.min(maxDelay, baseDelay * (2 ** attempt));
      attempt += 1;
      retryTimer = setTimeout(open, delay);
      // Nothing but an open page should hold a test process on this timer.
      if (retryTimer && typeof retryTimer === 'object' && retryTimer.unref) retryTimer.unref();
    };
  };
  open();

  return {
    /** One read: list, inspect, images, … Resolves with `data`, rejects with
     *  the agent's own error text. Queued until the socket is up. */
    request(op, args) {
      return new Promise((resolve, reject) => {
        const id = nextId++;
        pending.set(id, { resolve, reject, streamKey: null });
        write(_dockerFrame(id, op, args));
      });
    },
    /** Hold *op* open as a stream; onEvent sees every event until cancel() —
     *  and across a reconnect, where the stream is re-asked for by itself.
     *  onEnd hears why when the other side refuses or ends it. */
    stream(op, args, onEvent, onEnd) {
      const key = 'k' + nextId++;
      streams.set(key, { op, args: args || {}, onEvent, onEnd, sid: null });
      // Asking happens on the next open whether or not the socket is up now:
      // writing it here as well would double the frame when the queue flushes.
      if (sock && sock.readyState === 1) {
        const id = nextId++;
        pending.set(id, { resolve: () => {}, reject: () => {}, streamKey: key });
        write(_dockerFrame(id, op, args));
      }
      return () => {
        const entry = streams.get(key);
        streams.delete(key);
        if (entry && entry.sid) write({ id: nextId++, op: 'cancel', stream: entry.sid });
      };
    },
    /** Called with 'live' / 'reconnecting' on every change; returns unsubscribe. */
    onStatus(cb) {
      statusCbs.add(cb);
      cb(status);
      return () => statusCbs.delete(cb);
    },
    close() {
      closedByUs = true;
      if (retryTimer) clearTimeout(retryTimer);
      streams.clear();
      failAll('closed');
      if (sock) { sock.onclose = null; sock.close(); sock = null; }
      setStatus('closed');
    },
  };
}
