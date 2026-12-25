import { AIO_ICO_B64 } from './icon.js';

const CRAWLER_RE = /(?:bot|crawler|spider|slurp|ahrefs|semrush|bytespider|gptbot|claudebot|yandex|googlebot|bingbot|applebot|petalbot|mj12bot|facebookexternalhit|telegrambot|whatsapp|discordbot|headless|lighthouse|pagespeed|uptime|pingdom|check_http|zgrab|masscan|nuclei|sqlmap|nikto)/i;
const DL_META_MAP = {
  'aio.py': ['dl_aio_total', 'dl_aio_cur'],
  'core.py': ['dl_core_total', 'dl_core_cur'],
  'Config.aio': ['dl_cfg_total', 'dl_cfg_cur'],
};

export default {
  DHT_ENGINE_URL: '! Built-in DHT search.',
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    };

    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    if (request.method === 'POST' && url.pathname === '/prefetch') {
      return this.handlePrefetch(request, env, corsHeaders);
    }
    if (request.method === 'POST' && url.pathname === '/fetch') {
      return this.handleFetch(request, env, corsHeaders);
    }
    if (request.method === 'GET' && url.pathname === '/key/site') {
      return this.handleKeySite(request, env, corsHeaders);
    }

    if (request.method === 'GET' && url.pathname === '/plugin/manifest.json') {
      return this.handlePluginAsset(env, corsHeaders, 'manifest', 'application/json; charset=utf-8', '', request, ctx);
    }
    if (request.method === 'GET' && url.pathname === '/plugin/aio.py') {
      const dl = url.searchParams.get('dl') === '1' ? 'aio.py' : '';
      return this.handlePluginAsset(env, corsHeaders, 'aio.py', 'text/plain; charset=utf-8', dl, request, ctx);
    }
    if (request.method === 'GET' && url.pathname === '/plugin/aio.py.sig') {
      return this.handlePluginAsset(env, corsHeaders, 'aio.py.sig', 'text/plain; charset=utf-8', '', request, ctx);
    }
    if (request.method === 'GET' && url.pathname === '/plugin/core.py') {
      return this.handlePluginAsset(env, corsHeaders, 'core.py', 'text/plain; charset=utf-8', '', request, ctx);
    }
    if (request.method === 'GET' && url.pathname === '/plugin/core.py.sig') {
      return this.handlePluginAsset(env, corsHeaders, 'core.py.sig', 'text/plain; charset=utf-8', '', request, ctx);
    }
    if (request.method === 'GET' && url.pathname === '/plugin/Config.aio') {
      return this.handlePluginAsset(env, corsHeaders, 'Config.aio', 'application/json; charset=utf-8', '', request, ctx);
    }
    if (request.method === 'GET' && url.pathname === '/plugin/aio.ico') {
      const bin = atob(AIO_ICO_B64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new Response(bytes, { headers: { ...corsHeaders, 'Content-Type': 'image/x-icon', 'Cache-Control': 'public, max-age=604800' } });
    }

    if (request.method === 'GET' && url.pathname.startsWith('/t/')) {
      return this.handleTorrent(url, env, corsHeaders);
    }

    if (request.method === 'GET' && url.pathname === '/message') {
      return this.handleMessage(url, env, corsHeaders);
    }


    return new Response('Not Found', { status: 404, headers: corsHeaders });
  },

  packBytes(v) {
    try {
      if (v instanceof ArrayBuffer) return new Uint8Array(v);
      if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
      if (typeof v === 'string') {
        const bin = atob(v);
        const u = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
        return u;
      }
    } catch (e) { }
    return null;
  },

  packWalk(bytes, slot) {
    try {
      if (!bytes || bytes.length < 6) return null;
      const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      if (dv.getUint16(0, true) !== 0xA1D2 || dv.getUint16(2, true) !== 1) return null;
      if (slot < 0 || slot >= dv.getUint16(4, true)) return null;
      let pos = 6;
      for (let k = 0; k < slot; k++) {
        if (pos + 22 > bytes.length) return null;
        pos += 20 + 2 + dv.getUint16(pos + 20, true) + 4 + 4 + 8;
      }
      if (pos + 22 > bytes.length) return null;
      const nl = dv.getUint16(pos + 20, true);
      if (pos + 20 + 2 + nl + 4 + 4 + 8 > bytes.length) return null;
      const h = Array.from(bytes.slice(pos, pos + 20), x => x.toString(16).padStart(2, '0')).join('');
      const n = new TextDecoder().decode(bytes.slice(pos + 22, pos + 22 + nl));
      const s = dv.getUint32(pos + 22 + nl, true);
      const p = dv.getUint32(pos + 22 + nl + 4, true);
      const zb = dv.getBigInt64(pos + 22 + nl + 8, true);
      const z = (zb < 0 || zb > BigInt(Number.MAX_SAFE_INTEGER)) ? -1 : Number(zb);
      return { h, n, s, p, z };
    } catch (e) { return null; }
  },

  MAX_BAL: 90000,
  async fb(env, method, path, body, timeoutMs = 8000, query = '') {
    const g = globalThis.__aio_brk || (globalThis.__aio_brk = { fails: 0, until: 0, trial: 0 });
    if (Date.now() < g.until) {
      if (Date.now() - g.trial < 30000) throw new Error('breaker open');
      g.trial = Date.now();
    }
    const base = String(env.FB_URL || '').replace(/\/+$/, '');
    const sec = String(env.FB_SECRET || '');
    if (!base || !sec) throw new Error('no transit');
    const ctl = new AbortController();
    const to = setTimeout(() => ctl.abort(), timeoutMs);
    try {
      const r = await fetch(`${base}${path}.json?auth=${encodeURIComponent(sec)}${query}`,
        { method, headers: { 'Content-Type': 'application/json' },
          body: body === undefined ? undefined : JSON.stringify(body),
          signal: ctl.signal });
      if (!r.ok) throw new Error('fb ' + r.status);
      const t = await r.text();
      g.fails = 0; g.until = 0;
      return t ? JSON.parse(t) : null;
    } catch (e) {
      g.fails++;
      if (g.fails >= 5) g.until = Date.now() + 15 * 60 * 1000;
      throw e;
    } finally { clearTimeout(to); }
  },

  async gunzipB64(b64) {
    const bin = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
    const ds = new DecompressionStream('gzip');
    const text = await new Response(new Blob([bin]).stream().pipeThrough(ds)).text();
    return JSON.parse(text);
  },

  keyNorm(v) {
    const s = String(v || '').toUpperCase().replace(/[^0-9A-Z]/g, '');
    if (s.length !== 16 || /[ILOU]/.test(s)) return '';
    return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}-${s.slice(12)}`;
  },

  keySite(env, origin) {
    return String(env.KEY_SITE || (origin + '/key')).replace(/\/+$/, '');
  },

  keyErr(code, site) {
    let msg = `! Private search is unavailable (${site})`;
    if (code === 'nokey') msg = `! Private search is paid: 1 request = 1 cent. Buy a key at ${site}`;
    else if (code === 'badkey') msg = `! Key not recognised. Check the key at ${site} and save it again`;
    else if (code === 'empty') msg = `! Paid requests are used up. Top up the key at ${site}`;
    else if (code === 'nopay') msg = `! This search is not paid for. Run the search again (${site})`;
    else if (code === 'blocked') msg = `! Key is blocked. Contact support at ${site}`;
    else if (code === 'maint') msg = '! Server maintenance, please try again later';
    return { ok: 0, err: code, msg, url: site };
  },

  async keyCheck(env, code, key) {
    const dup = await env.DB.prepare(
      `SELECT key FROM api_charges WHERE code = ?1`).bind(code).first();
    if (dup) {
      if (dup.key !== key) return { err: 'nopay' };
      const row = await env.DB.prepare(`SELECT bal, blocked FROM api_keys WHERE key = ?1`).bind(key).first();
      if (row && row.blocked) return { err: 'blocked' };
      return { bal: row ? (row.bal || 0) : 0 };
    }
    const row = await env.DB.prepare(`SELECT bal, blocked FROM api_keys WHERE key = ?1`).bind(key).first();
    if (!row) return { err: 'badkey' };
    if (row.blocked) return { err: 'blocked' };
    if ((row.bal || 0) > this.MAX_BAL) {
      await env.DB.prepare(`UPDATE api_keys SET blocked = 1 WHERE key = ?1`).bind(key).run();
      return { err: 'blocked' };
    }
    if ((row.bal || 0) <= 0) return { err: 'empty' };
    return { bal: row.bal || 0 };
  },

  async keyCharge(env, code, key) {
    const now = Date.now();
    const at = new Date(now).toISOString();
    const dup = await env.DB.prepare(
      `SELECT key FROM api_charges WHERE code = ?1`).bind(code).first();
    if (dup) {
      if (dup.key !== key) return { err: 'nopay' };
      const row = await env.DB.prepare(`SELECT bal, blocked FROM api_keys WHERE key = ?1`).bind(key).first();
      if (row && row.blocked) return { err: 'blocked' };
      return { bal: row ? (row.bal || 0) : 0 };
    }
    const row = await env.DB.prepare(`SELECT bal, blocked FROM api_keys WHERE key = ?1`).bind(key).first();
    if (!row) return { err: 'badkey' };
    if (row.blocked) return { err: 'blocked' };
    if ((row.bal || 0) > this.MAX_BAL) {
      await env.DB.prepare(`UPDATE api_keys SET blocked = 1 WHERE key = ?1`).bind(key).run();
      return { err: 'blocked' };
    }
    if ((row.bal || 0) <= 0) return { err: 'empty' };
    const ins = await env.DB.prepare(
      `INSERT INTO api_charges (code, key, at) VALUES (?1, ?2, ?3) ON CONFLICT(code) DO NOTHING`).bind(code, key, now).run();
    if (!((ins && ins.meta && ins.meta.changes) || 0)) {
      const dup2 = await env.DB.prepare(
        `SELECT key FROM api_charges WHERE code = ?1`).bind(code).first();
      if (dup2 && dup2.key === key) {
        const row2 = await env.DB.prepare(`SELECT bal, blocked FROM api_keys WHERE key = ?1`).bind(key).first();
        if (row2 && row2.blocked) return { err: 'blocked' };
        return { bal: row2 ? (row2.bal || 0) : 0 };
      }
      return { err: 'nopay' };
    }
    const u = await env.DB.prepare(
      `UPDATE api_keys SET bal = bal - 1, used_at = ?2 WHERE key = ?1 AND bal > 0`).bind(key, at).run();
    const ch = (u && u.meta && u.meta.changes) || 0;
    if (!ch) {
      await env.DB.prepare(`DELETE FROM api_charges WHERE code = ?1 AND key = ?2`).bind(code, key).run().catch(() => {});
      return { err: 'empty' };
    }
    if (Math.random() < 0.02) {
      await env.DB.prepare(`DELETE FROM api_charges WHERE at < ?1`).bind(now - 3600000).run().catch(() => {});
    }
    return { bal: (row.bal || 0) - 1 };
  },

  async handlePrefetch(request, env, corsHeaders) {
    const J = o => new Response(JSON.stringify(o), {
      headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
    let d = {};
    try { d = await request.json(); } catch (e) { d = {}; }
    const q = String(d.q || '').slice(0, 128);
    let n = parseInt(d.n || '20', 10);
    if (!Number.isFinite(n)) n = 20;
    n = Math.max(1, Math.min(1000, n));
    const code = String(d.code || '').slice(0, 64);
    if (!q.trim() || !code || env.HOME_FIRST === '0') return J({ ok: 0 });
    const origin = new URL(request.url).origin;
    const payOn = String(env.PAY_ON || '0') === '1';
    const site = this.keySite(env, origin);
    let k = '';
    let bal = -1;
    if (payOn) {
      k = this.keyNorm(d.key);
      if (!k) return J(this.keyErr('nokey', site));
      try {
        const chk = await this.keyCheck(env, code, k);
        if (chk.err) return J(this.keyErr(chk.err, site));
        bal = chk.bal;
      } catch (e) {
        return J({ ok: 0 });
      }
    }
    let active = '';
    try {
      const g = globalThis.__aio_meta || (globalThis.__aio_meta = { at: 0, m: {} });
      if (Date.now() - g.at > 60000) {
        const mres = await env.DB.prepare(`SELECT k, v FROM meta`).all();
        g.m = Object.fromEntries(((mres && mres.results) || []).map(r => [r.k, r.v]));
        g.at = Date.now();
      }
      const a = (g.m.pack_active === 'A' || g.m.pack_active === 'B') ? g.m.pack_active : g.m.active;
      active = (a === 'A' || a === 'B') ? a : '';
    } catch (e) { active = ''; }
    try {
      await this.fb(env, 'PUT', `/outbox/${encodeURIComponent(code)}`,
        { q, n, ts: Date.now(), active }, 8000);
    } catch (e) { return J({ ok: 0 }); }
    return J(bal >= 0 ? { ok: 1, bal } : { ok: 1 });
  },

  async handleFetch(request, env, corsHeaders) {
    const J = o => new Response(JSON.stringify(o), {
      headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
    let d = {};
    try { d = await request.json(); } catch (e) { d = {}; }
    const code = String(d.code || '').slice(0, 64);
    if (!code) return J({ results: [] });
    const origin = new URL(request.url).origin;
    const payOn = String(env.PAY_ON || '0') === '1';
    const site = this.keySite(env, origin);
    let k = '';
    if (payOn) {
      k = this.keyNorm(d.key);
      if (!k) return J({ results: [], ...this.keyErr('nokey', site) });
      try {
        const chk = await this.keyCheck(env, code, k);
        if (chk.err) return J({ results: [], ...this.keyErr(chk.err, site) });
      } catch (e) {
        return J({ results: [], ...this.keyErr('maint', site) });
      }
    }
    let dht = [];
    let diag = { tries: 0, waited: 0, fails: 0, breaker: false, err: '', packs: 0, miss: 0 };
    if (env.HOME_FIRST !== '0') {
      const stepMs = env.FETCH_WAIT_MS !== undefined ? Math.max(0, Number(env.FETCH_WAIT_MS) || 0) : 1000;
      const waits = new Array(12).fill(stepMs);
      const t0 = Date.now();
      let seqs = null;
      let gotReply = false;
      for (const w of waits) {
        if (w > 0) await new Promise(r => setTimeout(r, w));
        diag.tries++;
        try {
          const row = await this.fb(env, 'GET', `/inbox/${encodeURIComponent(code)}`,
            undefined, 3000);
          if (row && Array.isArray(row.seq)) {
            seqs = row.seq.filter(s => Number.isInteger(s) && s >= 0).slice(0, 1000);
            gotReply = true;
            break;
          } else if (row && (row.gz || row.results)) {
            const arr = row.gz ? await this.gunzipB64(row.gz) : row.results;
            dht = Array.isArray(arr) ? arr : [];
            gotReply = true;
            break;
          }
        } catch (e) { diag.err = String((e && e.message) || e).slice(0, 64); }
        if (Date.now() - t0 > 15000) break;
      }
      diag.waited = Date.now() - t0;
      const b = globalThis.__aio_brk || {};
      diag.fails = b.fails || 0; diag.breaker = Date.now() < (b.until || 0);
      if (!gotReply) {
        try {
          await this.fb(env, 'DELETE', `/outbox/${encodeURIComponent(code)}`,
            undefined, 3000);
        } catch (e) { }
        return J({ results: [], _diag: diag, ...this.keyErr('maint', site) });
      }
      if (seqs && seqs.length) {
        const byPack = {};
        for (const s of seqs) {
          const pid = Math.floor(s / 100);
          (byPack[pid] || (byPack[pid] = [])).push(s % 100);
        }
        const oneJson = (blob, slots, pack) => {
          const found = []; let missed = 0;
          try {
            const rows = JSON.parse(blob);
            for (const slot of slots) {
              const r = Array.isArray(rows) ? rows[slot] : null;
              if (r && r.h) found.push({ h: r.h, n: r.n || '', s: r.s || 0, p: r.p || 0, z: (r.z === undefined ? -1 : r.z), rid: pack * 100 + slot });
              else missed++;
            }
          } catch (e) { missed += slots.length; }
          return { found, missed };
        };
        try {
          const g = globalThis.__aio_meta || (globalThis.__aio_meta = { at: 0, m: {} });
          if (Date.now() - g.at > 60000) {
            const mres = await env.DB.prepare(`SELECT k, v FROM meta`).all();
            g.m = Object.fromEntries(((mres && mres.results) || []).map(r => [r.k, r.v]));
            g.at = Date.now();
          }
          const a = (g.m.pack_active === 'A' || g.m.pack_active === 'B') ? g.m.pack_active : g.m.active;
          const idb = a === 'B' ? env.IDXB : env.IDXA;
          const pids = Object.keys(byPack).map(Number);
          diag.packs = pids.length;
          const binByPack = {};
          for (let ci = 0; ci < pids.length; ci += 40) {
          const chunk = pids.slice(ci, ci + 40);
          if (chunk.length) {
            const ph = chunk.map(() => '?').join(',');
            let binRows = [];
            try {
              const bres = await idb.prepare(
                `SELECT pack_id, blob FROM pack_bin WHERE pack_id IN (${ph})`).bind(...chunk).all();
              binRows = (bres && bres.results) || [];
            } catch (e) { binRows = []; }
            for (const pr of binRows) {
              const bytes = this.packBytes(pr.blob);
              if (bytes) binByPack[pr.pack_id] = bytes;
            }
          }
          const legacy = [];
          for (const pid of chunk) {
            const bytes = binByPack[pid];
            if (bytes) {
              for (const slot of byPack[pid]) {
                const r = this.packWalk(bytes, slot);
                if (r && r.h) dht.push({ ...r, rid: pid * 100 + slot });
                else diag.miss++;
              }
            } else legacy.push(pid);
          }
          if (legacy.length) {
            const lph = legacy.map(() => '?').join(',');
            try {
              const lres = await idb.prepare(
                `SELECT pack_id, blob FROM packs WHERE pack_id IN (${lph})`).bind(...legacy).all();
              const seen = new Set();
              for (const pr of ((lres && lres.results) || [])) {
                seen.add(pr.pack_id);
                if (typeof pr.blob !== 'string') { diag.miss += (byPack[pr.pack_id] || []).length; continue; }
                const t = oneJson(pr.blob, byPack[pr.pack_id] || [], pr.pack_id);
                for (const r of t.found) dht.push(r);
                diag.miss += t.missed;
              }
              for (const pid of legacy) {
                if (!seen.has(pid)) diag.miss += (byPack[pid] || []).length;
              }
            } catch (e) { diag.err = String((e && e.message) || e).slice(0, 64); }
          }
          }
        } catch (e) { diag.err = String((e && e.message) || e).slice(0, 64); }
      }
      if (payOn) {
        try {
          const r = await this.keyCharge(env, code, k);
          if (r.err) return J({ results: [], ...this.keyErr(r.err, site) });
        } catch (e) {
          return J({ results: [], ...this.keyErr('maint', site) });
        }
      }
      try {
        await this.fb(env, 'DELETE', `/inbox/${encodeURIComponent(code)}`,
          undefined, 6000);
      } catch (e) { }
    }
    const out = [];
    for (const t of dht) {
      if (!t || !t.h) continue;
      out.push({
        name: t.n || '', info_hash: t.h,
        magnet: `magnet:?xt=urn:btih:${t.h}&dn=${encodeURIComponent(t.n || '')}`,
        seeds: t.s || 0, peers: t.p || 0, size: (t.z === undefined ? -1 : t.z),
        rid: t.rid, desc_link: `${origin}/t/${t.rid}`,
        engine_url: this.DHT_ENGINE_URL,
      });
    }
    return J({ results: out, _diag: diag });
  },

  async _activeManifest(env) {
    const mres = await env.DB.prepare(`SELECT k, v FROM meta`).all();
    const m = Object.fromEntries(((mres && mres.results) || []).map(r => [r.k, r.v]));
    const active = (m.pack_active === 'A' || m.pack_active === 'B') ? m.pack_active : m.active;
    if (active !== 'A' && active !== 'B') return null;
    const idb = active === 'B' ? env.IDXB : env.IDXA;
    let mfRaw = m['manifest_' + active];
    if (!mfRaw) {
      try {
        const r = await idb.prepare(`SELECT v FROM meta WHERE k = 'manifest'`).first();
        mfRaw = r && r.v;
      } catch (e) { mfRaw = null; }
    }
    const mf = JSON.parse(mfRaw || 'null');
    if (!mf || (mf.v !== 1 && mf.v !== 2)) return null;
    return { active, mf, idb };
  },

  async handlePluginAsset(env, corsHeaders, name, ctype, dlName = '', request = null, ctx = null) {
    try {
      const now = Date.now();
      const g = globalThis.__aio_pkg || (globalThis.__aio_pkg = { at: 0, items: {} });
      if (now - g.at > 60000) {
        g.items = {};
        g.at = now;
      }
      let body = g.items[name];
      if (typeof body !== 'string') {
        const row = await env.DB.prepare(`SELECT body FROM plugin_assets WHERE name = ?1`).bind(name).first();
        if (!row || typeof row.body !== 'string') {
          return new Response('Not Found', { status: 404, headers: corsHeaders });
        }
        body = row.body;
        g.items[name] = body;
      }
      const keys = DL_META_MAP[name];
      const ua = (request && request.headers && request.headers.get('user-agent')) || '';
      if (keys && env && env.DB && !CRAWLER_RE.test(ua)) {
        const bump = async () => {
          try {
            const stmts = [
              env.DB.prepare(
                `INSERT INTO meta (k, v) VALUES (?1, '1') ON CONFLICT(k) DO UPDATE SET v = CAST(COALESCE(CAST(meta.v AS INTEGER), 0) + 1 AS TEXT)`
              ).bind(keys[0]),
              env.DB.prepare(
                `INSERT INTO meta (k, v) VALUES (?1, '1') ON CONFLICT(k) DO UPDATE SET v = CAST(COALESCE(CAST(meta.v AS INTEGER), 0) + 1 AS TEXT)`
              ).bind(keys[1]),
            ];
            if (!globalThis.__aio_dl_since) {
              globalThis.__aio_dl_since = true;
              stmts.push(
                env.DB.prepare(`INSERT OR IGNORE INTO meta (k, v) VALUES ('dl_aio_since', ?1)`).bind(new Date().toISOString())
              );
            }
            await env.DB.batch(stmts);
          } catch (e) { }
        };
        if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(bump());
        else await bump();
      }
      const hdrs = { ...corsHeaders, 'Content-Type': ctype, 'Cache-Control': 'no-store' };
      if (dlName) hdrs['Content-Disposition'] = `attachment; filename="${dlName}"`;
      return new Response(body, { headers: hdrs });
    } catch (e) {
      return new Response('Not Found', { status: 404, headers: corsHeaders });
    }
  },

  async _dir(env, idb, active, ver) {
    const g = globalThis.__aio_dir;
    if (g && g.active === active && g.ver === ver) return g.dir;
    const row = await idb.prepare(
      `SELECT blob FROM cat_packs WHERE pack_id = 0`).first();
    if (!row || !row.blob) throw new Error('catalog empty');
    const dir = JSON.parse(row.blob);
    globalThis.__aio_dir = { active, ver, dir };
    return dir;
  },

  async handleTorrent(url, env, corsHeaders) {
    const m = url.pathname.match(/^\/t\/(\d+)$/);
    const esc = s => String(s ?? '').replace(/[&<>"]/g,
      c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    if (!m) return new Response('Bad ID', { status: 400, headers: corsHeaders });
    const seq = parseInt(m[1], 10);
    try {
      const mm = await this._activeManifest(env);
      if (!mm) return new Response('catalog empty', { status: 503, headers: corsHeaders });
      const docs = (mm.mf && mm.mf.docs) || 0;
      if (!Number.isFinite(seq) || seq < 0 || seq >= docs) {
        return new Response('Not found', { status: 404, headers: corsHeaders });
      }
      const idb = mm.idb, pack = Math.floor(seq / 100), slot = seq % 100;
      const one = async (sql, ...params) => {
        const r = await idb.prepare(sql).bind(...params).first();
        return r || null;
      };
      const [bRow, mRow] = await Promise.all([
        one(`SELECT blob FROM pack_bin WHERE pack_id = ?1`, pack),
        one(`SELECT blob FROM meta_packs WHERE pack_id = ?1`, pack),
      ]);
      const t = (() => {
        const bytes = bRow && bRow.blob ? this.packBytes(bRow.blob) : null;
        if (bytes) {
          const r = this.packWalk(bytes, slot);
          return (r && r.h) ? r : null;
        }
        return null;
      })();
      if (!t) return new Response('Not found', { status: 404, headers: corsHeaders });
      let rec = null, attrs = [];
      try {
        const metas = mRow && mRow.blob ? JSON.parse(mRow.blob) : [];
        const mt = (metas || []).find(x => x && x.h === t.h);
        const cid = mt ? String(mt.c) : null;
        if (cid) {
          const mfVer = (mm.mf && mm.mf.ver) || '';
          const dir = await this._dir(env, idb, mm.active, mfVer);
          const cp = dir.cat && dir.cat[cid];
          const ap = dir.cattr && dir.cattr[cid];
          const [cRow, aRow] = await Promise.all([
            cp !== undefined ? one(`SELECT blob FROM cat_packs WHERE pack_id = ?1`, cp) : null,
            ap !== undefined ? one(`SELECT blob FROM cattr_packs WHERE pack_id = ?1`, ap) : null,
          ]);
          if (cRow && cRow.blob) {
            rec = (JSON.parse(cRow.blob) || []).find(r => String(r.id) === cid) || null;
          }
          if (aRow && aRow.blob) {
            const found = (JSON.parse(aRow.blob) || []).find(r => String(r.id) === cid);
            if (found) attrs = found.a || [];
          }
        }
      } catch (e) { rec = null; attrs = []; }
      const poster = (attrs.find(a => a[1] === 'poster_path') || [])[2];
      const imdb = (attrs.find(a => a[0] === 'imdb' && a[1] === 'id') || [])[2];
      const magnet = `magnet:?xt=urn:btih:${t.h}&dn=${encodeURIComponent(t.n || '')}`;
      const hr = (b) => {
        if (!Number.isFinite(+b) || +b < 0) return '?';
        const u = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
        let v = +b, i = 0;
        while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
        return `${v.toFixed(v >= 100 ? 0 : 1)} ${u[i]}`;
      };
      return new Response(`<!DOCTYPE html>
<html lang="ru">
<head><meta charset="utf-8"><title>${esc(t.n || t.h)}</title>
<style>
  body { font-family: sans-serif; max-width: 800px; margin: 40px auto; padding: 0 20px; background: #1a1a2e; color: #e0e0e0; }
  h1 { color: #00d4ff; font-size: 1.4em; word-break: break-all; }
  a { color: #00d4ff; }
  table { border-collapse: collapse; width: 100%; margin: 10px 0 30px; }
  td, th { border: 1px solid #333; padding: 8px 12px; text-align: left; }
  th { background: #16213e; color: #aaa; width: 140px; }
  .meta { color: #aaa; }
  img.poster { float: right; max-width: 200px; margin: 0 0 20px 20px; border-radius: 4px; }
  .dl { display: inline-block; margin: 16px 0; padding: 12px 32px; background: #00d4ff; color: #000; border-radius: 6px; font-weight: bold; text-decoration: none; }
</style>
</head>
<body>
${poster ? `<img class="poster" src="https://image.tmdb.org/t/p/w500${esc(poster)}">` : ``}
<h1>${esc(t.n || t.h)}</h1>
<table>
<tr><th>Размер</th><td>${esc(hr(t.z))}</td></tr>
<tr><th>Сиды / пиры</th><td>${esc(t.s)} / ${esc(t.p)}</td></tr>
<tr><th>Хеш</th><td>${esc(t.h)}</td></tr>
</table>
<p><a class="dl" href="${esc(magnet)}">Скачать (magnet)</a></p>
${rec ? `<h2>${esc(rec.n || '')}</h2>
<p class="meta">${esc(rec.y || '')} · ${esc(rec.l || '')} · ${esc(rec.t || '')}`
+ `${rec.d ? ` · ${esc(rec.d)} мин` : ``}`
+ `${rec.v ? ` · ★ ${esc(rec.v)} (${esc(rec.vc || 0)})` : ``}</p>
${imdb ? `<p class="meta">IMDb: <a href="https://www.imdb.com/title/${esc(imdb)}/">${esc(imdb)}</a></p>` : ``}
<p>${esc(rec.o || '')}</p>` : ``}
</body>
</html>`, {
        headers: { 'Content-Type': 'text/html; charset=utf-8' }
      });
    } catch (e) {
      return new Response(JSON.stringify({ error: e.message }), {
        status: 500,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }
  },

  async signPayload(env, payload) {
    const rawKey = String(env.MSG_SIGN_KEY || '').replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    if (!rawKey) return '';
    try {
      const bin = atob(rawKey);
      const der = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) der[i] = bin.charCodeAt(i);
      const key = await crypto.subtle.importKey(
        'pkcs8',
        der,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['sign']
      );
      const sigBuf = await crypto.subtle.sign(
        'RSASSA-PKCS1-v1_5',
        key,
        new TextEncoder().encode(payload)
      );
      const sb = new Uint8Array(sigBuf);
      let s = '';
      for (let i = 0; i < sb.length; i++) s += String.fromCharCode(sb[i]);
      return btoa(s);
    } catch (e) { return ''; }
  },

  async handleKeySite(request, env, corsHeaders) {
    const u = String(env.KEY_SITE || (new URL(request.url).origin + '/key')).replace(/\/+$/, '');
    let ts = '';
    let sig = '';
    if (String(env.MSG_SIGN_KEY || '').trim()) {
      ts = String(Date.now());
      sig = await this.signPayload(env, `keysite\n${u}\n${ts}`);
    }
    if (!sig) {
      try {
        const rows = await env.DB.prepare(
          `SELECT k, v FROM meta WHERE k IN ('key_site_url','key_site_ts','key_site_sig')`).all();
        const m = Object.fromEntries(((rows && rows.results) || []).map(r => [r.k, r.v]));
        if (m.key_site_url === u && m.key_site_ts && m.key_site_sig) {
          ts = m.key_site_ts;
          sig = m.key_site_sig;
        }
      } catch (e) { }
    }
    return new Response(JSON.stringify({ url: u, ts, sig }), {
      headers: { ...corsHeaders, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
    });
  },

  async handleMessage(url, env, corsHeaders) {
    try {
      const rows = await env.DB.prepare(
        `SELECT k, v FROM meta WHERE k IN ('announce_text','announce_url','announce_ts','announce_sig')`).all();
      const m = Object.fromEntries(((rows && rows.results) || []).map(r => [r.k, r.v]));
      return new Response(JSON.stringify({
        text: m.announce_text || '',
        url: m.announce_url || '',
        ts: m.announce_ts || '',
        sig: m.announce_sig || '',
      }), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    } catch (e) {
      return new Response(JSON.stringify({ text: '', url: '', ts: '', sig: '' }), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }
  },


};
