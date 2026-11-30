(function (global) {
  'use strict';

  const BACKOFF_MS = [500, 1000, 2000, 4000, 8000, 15000];
  const HEARTBEAT_INTERVAL_MS = 15000;
  const HEARTBEAT_STALE_MS = 35000;
  const MAX_UNACKED_INPUTS = 2048;

  function safeStorageGet(key) {
    if (!key) return null;
    try {
      const raw = global.localStorage.getItem(key);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.sessionId === 'string' && parsed.sessionId) {
        return parsed.sessionId;
      }
    } catch (_) {}
    return null;
  }

  function safeStorageSet(key, sessionId) {
    if (!key || !sessionId) return;
    try {
      global.localStorage.setItem(key, JSON.stringify({
        sessionId: sessionId,
        updatedAt: Date.now()
      }));
    } catch (_) {}
  }

  function safeStorageRemove(key) {
    if (!key) return;
    try {
      global.localStorage.removeItem(key);
    } catch (_) {}
  }

  function decodeBase64ToBytes(b64) {
    const bin = global.atob(b64 || '');
    const len = bin.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  }

  class HostOpsMoshConsole {
    constructor(opts) {
      this.opts = opts || {};
      this.storageKey = this.opts.storageKey || '';
      this.ws = null;
      this.state = 'disconnected'; // disconnected | connecting | connected | reconnecting | ended | superseded
      this.legacyMode = false;
      this.sessionId = safeStorageGet(this.storageKey) || '';
      this.attachedSessionId = '';
      this.lastOutputSeq = 0;
      this.inputSeq = 0;
      this.unackedInputs = [];
      this.rttMs = null;
      this.reconnectAttempt = 0;
      this.reconnectTimer = null;
      this.hbTimer = null;
      this.lastMessageAt = 0;
      this.wantConnected = false;
      this.ready = false;
      this.retriedNotFound = false;
      this.textDecoder = new TextDecoder();
      this.legacyDecoder = new TextDecoder();

      this._onOnline = () => {
        if (this.wantConnected && this.state === 'reconnecting') {
          this._scheduleReconnect(50);
        }
      };
      this._onVisibility = () => {
        if (document.visibilityState === 'visible' && this.wantConnected && this.state === 'reconnecting') {
          this._scheduleReconnect(50);
        }
      };
      global.addEventListener('online', this._onOnline);
      if (typeof document !== 'undefined') {
        document.addEventListener('visibilitychange', this._onVisibility);
      }
    }

    setStorageKey(key) {
      this.storageKey = key || '';
      this.sessionId = safeStorageGet(this.storageKey) || '';
    }

    getStoredSessionId() {
      return safeStorageGet(this.storageKey) || this.sessionId || '';
    }

    isConnected() {
      return this.state === 'connected' && !!this.ws && this.ws.readyState === WebSocket.OPEN;
    }

    isReconnecting() {
      return this.state === 'reconnecting';
    }

    isConnectingOrActive() {
      return this.state === 'connecting' || this.state === 'connected' || this.state === 'reconnecting';
    }

    _emitStatus(state, extra) {
      this.state = state;
      if (typeof this.opts.onStatusChange === 'function') {
        this.opts.onStatusChange(state, Object.assign({
          sessionId: this.sessionId,
          rttMs: this.rttMs,
          legacy: this.legacyMode,
          attempt: this.reconnectAttempt
        }, extra || {}));
      }
    }

    _clearTimers() {
      if (this.reconnectTimer) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      if (this.hbTimer) {
        clearInterval(this.hbTimer);
        this.hbTimer = null;
      }
    }

    _startHeartbeat() {
      if (this.hbTimer) clearInterval(this.hbTimer);
      this.lastMessageAt = Date.now();
      this.hbTimer = setInterval(() => {
        if (!this.ws || this.ws.readyState !== WebSocket.OPEN || this.legacyMode) return;
        if (Date.now() - this.lastMessageAt > HEARTBEAT_STALE_MS) {
          try { this.ws.close(); } catch (_) {}
          return;
        }
        try {
          this.ws.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
        } catch (_) {}
      }, HEARTBEAT_INTERVAL_MS);
    }

    _scheduleReconnect(overrideMs) {
      if (!this.wantConnected || this.legacyMode) return;
      if (this.reconnectTimer) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      const idx = Math.min(this.reconnectAttempt, BACKOFF_MS.length - 1);
      const base = overrideMs !== undefined ? overrideMs : BACKOFF_MS[idx];
      const jitter = overrideMs !== undefined ? 0 : Math.floor(Math.random() * 250);
      this.reconnectAttempt += 1;
      this._emitStatus('reconnecting', { delayMs: base + jitter });
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        if (this.wantConnected && !this.ws) {
          this._openSocket(this.sessionId);
        }
      }, base + jitter);
    }

    connect(options) {
      const cfg = options || {};
      if (cfg.forceNew) {
        safeStorageRemove(this.storageKey);
        this.sessionId = '';
        this.attachedSessionId = '';
        this.lastOutputSeq = 0;
        this.inputSeq = 0;
        this.unackedInputs = [];
      } else if (cfg.resumeSessionId) {
        if (this.attachedSessionId !== cfg.resumeSessionId) {
          this.attachedSessionId = '';
          this.lastOutputSeq = 0;
          this.inputSeq = 0;
          this.unackedInputs = [];
        }
        this.sessionId = cfg.resumeSessionId;
        safeStorageSet(this.storageKey, this.sessionId);
      } else if (!this.sessionId) {
        this.sessionId = safeStorageGet(this.storageKey) || '';
      }

      if (this.ws) {
        const old = this.ws;
        this.ws = null;
        try { old.close(); } catch (_) {}
      }
      this._clearTimers();
      this.wantConnected = true;
      this.legacyMode = false;
      this.ready = false;
      this.retriedNotFound = false;
      this.rttMs = null;
      this._openSocket(this.sessionId);
    }

    _openSocket(targetSessionId) {
      if (!this.wantConnected) return;
      const dims = typeof this.opts.getDims === 'function' ? this.opts.getDims() : { cols: 120, rows: 36 };
      const cols = Math.max(20, Math.min(500, Number(dims.cols) || 120));
      const rows = Math.max(5, Math.min(200, Number(dims.rows) || 36));
      const sameInPage = !!(targetSessionId && this.attachedSessionId === targetSessionId);
      const lastSeq = sameInPage ? this.lastOutputSeq : 0;

      const wsUrl = this.opts.buildWsUrl({
        protocol: 'mosh',
        sessionId: targetSessionId || '',
        lastSeq: lastSeq,
        cols: cols,
        rows: rows
      });

      this._emitStatus(this.reconnectAttempt > 0 ? 'reconnecting' : 'connecting');
      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      this.ws = ws;
      this.ready = false;

      ws.onopen = () => {
        if (this.ws !== ws) return;
        this.lastMessageAt = Date.now();
        this._startHeartbeat();
      };

      ws.onmessage = (ev) => {
        if (this.ws !== ws) return;
        this.lastMessageAt = Date.now();

        if (this.legacyMode) {
          this._handleLegacyPayload(ev.data);
          return;
        }

        if (ev.data instanceof ArrayBuffer) {
          this._enterLegacyMode(ev.data);
          return;
        }

        const text = String(ev.data || '');
        let msg = null;
        try {
          msg = JSON.parse(text);
        } catch (_) {
          this._enterLegacyMode(text);
          return;
        }

        if (!msg || typeof msg !== 'object' || typeof msg.type !== 'string') {
          this._enterLegacyMode(text);
          return;
        }

        switch (msg.type) {
          case 'session_ready': {
            const isDifferentSession = this.attachedSessionId && this.attachedSessionId !== msg.session_id;
            const isFreshReplay = !this.attachedSessionId || isDifferentSession;
            this.sessionId = msg.session_id || '';
            this.attachedSessionId = this.sessionId;
            if (this.sessionId) {
              safeStorageSet(this.storageKey, this.sessionId);
            }
            if (isFreshReplay) {
              this.textDecoder = new TextDecoder();
              this.lastOutputSeq = 0;
              if (typeof this.opts.onBeforeReplay === 'function') {
                this.opts.onBeforeReplay(msg);
              }
            }
            this.ready = true;
            this.reconnectAttempt = 0;
            this.retriedNotFound = false;

            const srvInSeq = Number(msg.last_input_seq) || 0;
            this.unackedInputs = this.unackedInputs.filter((item) => item.seq > srvInSeq);

            this._emitStatus('connected', { reattached: !!msg.reattached, session: msg });
            if (typeof this.opts.onSessionReady === 'function') {
              this.opts.onSessionReady(msg);
            }

            // Resend any unacknowledged inputs buffered while offline.
            for (const item of this.unackedInputs) {
              try {
                ws.send(JSON.stringify({ type: 'input', seq: item.seq, data: item.data }));
              } catch (_) {
                break;
              }
            }
            break;
          }

          case 'output': {
            const endSeq = Number(msg.end_seq) || 0;
            if (endSeq <= this.lastOutputSeq && !msg.replay) {
              return;
            }
            let decoded = '';
            if (msg.data_b64) {
              const bytes = decodeBase64ToBytes(msg.data_b64);
              decoded = this.textDecoder.decode(bytes, { stream: true });
            }
            if (endSeq > this.lastOutputSeq) {
              this.lastOutputSeq = endSeq;
            }
            if (decoded && typeof this.opts.onOutput === 'function') {
              this.opts.onOutput(decoded, { replay: !!msg.replay, seq: msg.seq, endSeq: endSeq });
            }
            if (endSeq > 0 && ws.readyState === WebSocket.OPEN) {
              try {
                ws.send(JSON.stringify({ type: 'ack', output_seq: this.lastOutputSeq }));
              } catch (_) {}
            }
            break;
          }

          case 'ack': {
            const acked = Number(msg.input_seq) || 0;
            if (acked > 0) {
              this.unackedInputs = this.unackedInputs.filter((item) => item.seq > acked);
            }
            break;
          }

          case 'pong': {
            if (typeof msg.ts === 'number') {
              this.rttMs = Math.max(0, Date.now() - msg.ts);
              if (this.state === 'connected') {
                this._emitStatus('connected');
              }
            }
            break;
          }

          case 'superseded': {
            this.wantConnected = false;
            this._clearTimers();
            this._emitStatus('superseded', { reason: msg.reason || 'attached elsewhere' });
            break;
          }

          case 'session_ended': {
            this.wantConnected = false;
            this._clearTimers();
            safeStorageRemove(this.storageKey);
            this.sessionId = '';
            this.attachedSessionId = '';
            this.lastOutputSeq = 0;
            this.unackedInputs = [];
            this._emitStatus('ended', { reason: msg.reason || 'exited', detail: msg.detail || '' });
            if (typeof this.opts.onSessionEnded === 'function') {
              this.opts.onSessionEnded(msg);
            }
            break;
          }

          case 'error': {
            const code = msg.code || 'error';
            if (code === 'session_not_found' && targetSessionId && !this.retriedNotFound && this.wantConnected) {
              this.retriedNotFound = true;
              safeStorageRemove(this.storageKey);
              this.sessionId = '';
              this.attachedSessionId = '';
              this.lastOutputSeq = 0;
              this.unackedInputs = [];
              if (typeof this.opts.onNotice === 'function') {
                this.opts.onNotice('Previous session is no longer active on agent; starting a new session.');
              }
              try { ws.close(); } catch (_) {}
              this.ws = null;
              this._openSocket('');
              return;
            }
            this.wantConnected = false;
            this._clearTimers();
            this._emitStatus('disconnected', { error: msg.message || code, code: code });
            if (typeof this.opts.onError === 'function') {
              this.opts.onError(msg);
            }
            break;
          }
        }
      };

      ws.onclose = () => {
        if (this.ws !== ws) return;
        this.ws = null;
        this.ready = false;
        if (this.hbTimer) {
          clearInterval(this.hbTimer);
          this.hbTimer = null;
        }
        if (this.legacyMode) {
          this.wantConnected = false;
          this._emitStatus('disconnected');
          return;
        }
        if (this.wantConnected) {
          this._scheduleReconnect();
        } else if (this.state !== 'ended' && this.state !== 'superseded') {
          this._emitStatus('disconnected');
        }
      };
    }

    _enterLegacyMode(firstPayload) {
      this.legacyMode = true;
      this.ready = true;
      this.reconnectAttempt = 0;
      safeStorageRemove(this.storageKey);
      this.sessionId = '';
      this.attachedSessionId = '';
      this.legacyDecoder = new TextDecoder();
      this._emitStatus('connected', { legacy: true });
      this._handleLegacyPayload(firstPayload);
    }

    _handleLegacyPayload(data) {
      let chunk = '';
      if (data instanceof ArrayBuffer) {
        chunk = this.legacyDecoder.decode(new Uint8Array(data), { stream: true });
      } else {
        chunk = String(data || '');
      }
      if (chunk && typeof this.opts.onOutput === 'function') {
        this.opts.onOutput(chunk, { replay: false });
      }
    }

    sendInput(data) {
      if (!data) return false;
      if (this.legacyMode) {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
          this.ws.send(JSON.stringify({ type: 'input', data: data }));
          return true;
        }
        return false;
      }

      if (!this.wantConnected) return false;
      this.inputSeq += 1;
      const seq = this.inputSeq;
      this.unackedInputs.push({ seq: seq, data: data });
      if (this.unackedInputs.length > MAX_UNACKED_INPUTS) {
        this.unackedInputs.shift();
      }
      if (this.ws && this.ws.readyState === WebSocket.OPEN && this.ready) {
        try {
          this.ws.send(JSON.stringify({ type: 'input', seq: seq, data: data }));
        } catch (_) {}
      }
      return true;
    }

    sendResize(cols, rows) {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      const c = Math.max(20, Math.min(500, Number(cols) || 120));
      const r = Math.max(5, Math.min(200, Number(rows) || 36));
      try {
        this.ws.send(JSON.stringify({ type: 'resize', cols: c, rows: r }));
      } catch (_) {}
    }

    detach() {
      this.wantConnected = false;
      this._clearTimers();
      if (this.ws) {
        const ws = this.ws;
        this.ws = null;
        if (ws.readyState === WebSocket.OPEN && !this.legacyMode) {
          try { ws.send(JSON.stringify({ type: 'detach' })); } catch (_) {}
        }
        try { ws.close(); } catch (_) {}
      }
      this.ready = false;
      this._emitStatus('disconnected', { detached: true });
    }

    terminate() {
      this.wantConnected = false;
      this._clearTimers();
      safeStorageRemove(this.storageKey);
      const ws = this.ws;
      if (ws && ws.readyState === WebSocket.OPEN && !this.legacyMode) {
        try {
          ws.send(JSON.stringify({ type: 'terminate' }));
        } catch (_) {}
        // Allow session_ended frame to arrive cleanly, with forced close fallback.
        setTimeout(() => {
          if (this.ws === ws) {
            this.ws = null;
            try { ws.close(); } catch (_) {}
            this._emitStatus('ended', { reason: 'terminated' });
          }
        }, 400);
      } else {
        if (ws) {
          this.ws = null;
          try { ws.close(); } catch (_) {}
        }
        this.sessionId = '';
        this.attachedSessionId = '';
        this.lastOutputSeq = 0;
        this.unackedInputs = [];
        this._emitStatus('ended', { reason: 'terminated' });
      }
    }

    destroy() {
      this.detach();
      global.removeEventListener('online', this._onOnline);
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', this._onVisibility);
      }
    }
  }

  global.HostOpsMoshConsole = HostOpsMoshConsole;
})(window);
