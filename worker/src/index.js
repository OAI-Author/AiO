const RESOLVE_RL = new Map();
const RESOLVE_RL_WIN_MS = 60000;
const RESOLVE_RL_MAX = 180;
const RESOLVE_MAX_BODY = 32768;

function checkResolveRateLimit(request) {
  const ip = (request.headers.get('CF-Connecting-IP') || 'unknown').trim();
  const now = Date.now();
  if (RESOLVE_RL.size > 2000) {
    for (const [k, v] of RESOLVE_RL) {
      if (now - v.ts > RESOLVE_RL_WIN_MS) RESOLVE_RL.delete(k);
    }
    if (RESOLVE_RL.size > 2000) RESOLVE_RL.clear();
  }
  let rec = RESOLVE_RL.get(ip);
  if (!rec || now - rec.ts > RESOLVE_RL_WIN_MS) {
    rec = { ts: now, n: 1 };
    RESOLVE_RL.set(ip, rec);
    return true;
  }
  rec.n += 1;
  return rec.n <= RESOLVE_RL_MAX;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const debug = env.WORKER_ENV === 'development';
    
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    };
    
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }
    
    if (request.method === 'POST' && url.pathname === '/resolve') {
      return this.handleResolve(request, env, corsHeaders, debug);
    }
    
    if (request.method === 'GET' && url.pathname === '/health') {
      return new Response(
        JSON.stringify({ status: 'ok', timestamp: Date.now() }),
        { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    if (request.method === 'GET' && url.pathname === '/stats') {
      return this.handleStats(env, corsHeaders);
    }
    
    return new Response('Not Found', { status: 404, headers: corsHeaders });
  },
  
  async handleStats(env, corsHeaders) {
    try {
      const total = await env.DB.prepare('SELECT COUNT(*) as count FROM torrent_hashes').first();
      const recent = await env.DB.prepare('SELECT COUNT(*) as count FROM torrent_hashes WHERE last_update > unixepoch() - 86400').first();
      
      return new Response(
        JSON.stringify({
          total_hashes: total.count,
          added_today: recent.count,
          timestamp: Date.now()
        }),
        { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    } catch (e) {
      return new Response(
        JSON.stringify({ error: e.message }),
        { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }
  },
  
  async handleResolve(request, env, corsHeaders, debug) {
    const startTime = Date.now();
    
    try {
      if (!checkResolveRateLimit(request)) {
        return new Response(
          JSON.stringify({ error: 'Rate limit exceeded' }),
          { status: 429, headers: { ...corsHeaders, 'Content-Type': 'application/json', 'Retry-After': '60' } }
        );
      }

      const cl = Number(request.headers.get('content-length') || 0);
      if (Number.isFinite(cl) && cl > RESOLVE_MAX_BODY) {
        return new Response(
          JSON.stringify({ error: 'Payload too large' }),
          { status: 413, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
        );
      }

      const body = await request.text();
      if (body.length > RESOLVE_MAX_BODY) {
        return new Response(
          JSON.stringify({ error: 'Payload too large' }),
          { status: 413, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
        );
      }
      
      if (debug) {
        console.log(`[RESOLVE] Request body: ${body.substring(0, 200)}`);
      }
      
      let urls;
      try {
        urls = JSON.parse(body).urls;
      } catch (e) {
        return new Response(
          JSON.stringify({ error: 'Invalid JSON', details: e.message }),
          { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
        );
      }
      
      if (!Array.isArray(urls) || urls.length === 0) {
        return new Response(
          JSON.stringify({ error: 'urls array required', received: typeof urls }),
          { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
        );
      }
      
      const ALLOWED_HOSTS = ['acg.rip', 'mikanani.me', 'mikanime.tv', 'archive.org', 'dl.pornxlab.com', 'j.freejavtorrent.com'];
      const okUrls = urls.filter((u) => {
        try {
          const h = new URL(u).hostname.toLowerCase();
          return ALLOWED_HOSTS.some((d) => h === d || h.endsWith('.' + d));
        } catch (e) { return false; }
      });

      const limitedUrls = okUrls.slice(0, 30);
      
      if (debug) {
        console.log(`[RESOLVE] Processing ${limitedUrls.length} URLs`);
      }
      
      if (limitedUrls.length === 0) {
        return new Response(JSON.stringify({}), {
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      const results = {};
      const uncached = [];
      
      const placeholders = limitedUrls.map((_, i) => `?${i + 1}`).join(',');
      let cached;
      
      try {
        cached = await env.DB.prepare(
          `SELECT url, info_hash FROM torrent_hashes WHERE url IN (${placeholders})`
        ).bind(...limitedUrls).all();
      } catch (e) {
        console.error(`[RESOLVE] D1 query error: ${e.message}`);
        return new Response(
          JSON.stringify({ error: 'Database error', details: e.message }),
          { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
        );
      }
      
      const cacheMap = {};
      for (const row of cached.results) {
        cacheMap[row.url] = row.info_hash;
        results[row.url] = row.info_hash;
      }
      
      for (const url of limitedUrls) {
        if (!(url in cacheMap)) {
          uncached.push(url);
        }
      }
      
      if (debug) {
        console.log(`[RESOLVE] Cache hits: ${Object.keys(cacheMap).length}, misses: ${uncached.length}`);
      }
      
      const batchSize = 5;
      for (let i = 0; i < uncached.length; i += batchSize) {
        const batch = uncached.slice(i, i + batchSize);
        const promises = batch.map(async (url) => {
          try {
            if (debug) {
              console.log(`[RESOLVE] Fetching: ${url}`);
            }
            
            const infoHash = await this.fetchAndParseTorrent(url, debug);
            
            if (debug) {
              console.log(`[RESOLVE] Result for ${url}: ${infoHash || 'null'}`);
            }
            
            if (infoHash) {
              results[url] = infoHash;
              
              try {
                await env.DB.prepare(
                  `INSERT INTO torrent_hashes (url, info_hash, last_update, check_count, last_verified)
                   VALUES (?1, ?2, unixepoch(), 0, NULL)
                   ON CONFLICT(url) DO UPDATE SET
                     info_hash = excluded.info_hash,
                     last_update = unixepoch(),
                     check_count = CASE WHEN torrent_hashes.info_hash = excluded.info_hash THEN torrent_hashes.check_count ELSE 0 END,
                     last_verified = CASE WHEN torrent_hashes.info_hash = excluded.info_hash THEN torrent_hashes.last_verified ELSE NULL END`
                ).bind(url, infoHash).run();
              } catch (e) {
                console.error(`[RESOLVE] D1 insert error for ${url}: ${e.message}`);
              }
            } else {
              results[url] = null;
            }
          } catch (e) {
            console.error(`[RESOLVE] Error processing ${url}: ${e.message}`);
            results[url] = null;
          }
        });
        
        await Promise.all(promises);
      }
      
      const elapsed = Date.now() - startTime;
      if (debug) {
        console.log(`[RESOLVE] Completed in ${elapsed}ms`);
      }
      
      return new Response(
        JSON.stringify(results),
        { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
      
    } catch (e) {
      console.error(`[RESOLVE] Fatal error: ${e.message}`);
      return new Response(
        JSON.stringify({ error: e.message, stack: debug ? e.stack : undefined }),
        { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }
  },
  
  async fetchAndParseTorrent(url, debug = false, withStatus = false) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10000);
    
    try {
      const response = await fetch(url, {
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        },
        signal: controller.signal
      });
      
      if (!response.ok) {
        if (debug) {
          console.log(`[FETCH] HTTP ${response.status} for ${url}`);
        }
        if (withStatus && response.status >= 500) return undefined;
        return null;
      }
      
      const buffer = await response.arrayBuffer();
      const data = new Uint8Array(buffer);
      
      if (debug) {
        console.log(`[FETCH] Downloaded ${data.length} bytes from ${url}`);
      }
      
      if (data.length > 10 * 1024 * 1024) {
        if (debug) {
          console.log(`[FETCH] File too large: ${data.length} bytes`);
        }
        return null;
      }

      if (data.length < 10 || data[0] !== 100) {
        if (debug) {
          console.log(`[PARSE] Not a bencode dict (first byte ${data[0]}) in ${url}`);
        }
        return null;
      }
      
      const infoStart = this.findTopLevelInfo(data);
      if (infoStart === -1) {
        if (debug) {
          console.log(`[PARSE] No top-level info dict in ${url}`);
        }
        return null;
      }
      
      const infoDict = this.extractBencodeDict(data, infoStart);
      if (!infoDict) {
        if (debug) {
          console.log(`[PARSE] Could not extract info dict from ${url}`);
        }
        return null;
      }
      
      if (debug) {
        console.log(`[PARSE] Info dict size: ${infoDict.length} bytes`);
      }
      
      const hashBuffer = await crypto.subtle.digest('SHA-1', infoDict);
      const hashArray = new Uint8Array(hashBuffer);
      const hashHex = Array.from(hashArray)
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
      
      return hashHex;
    } catch (e) {
      if (debug) {
        console.error(`[FETCH] Error: ${e.message}`);
      }
      return withStatus ? undefined : null;
    } finally {
      clearTimeout(timeoutId);
    }
  },
  
  findTopLevelInfo(data) {
    if (data[0] !== 100) return -1;
    let pos = 1;
    while (pos < data.length) {
      if (data[pos] === 101) return -1;
      const keyRes = this.readBenString(data, pos);
      if (!keyRes) return -1;
      const [key, valPos] = keyRes;
      if (key === 'info') {
        return data[valPos] === 100 ? valPos : -1;
      }
      const endPos = this.skipBenValue(data, valPos);
      if (endPos === -1) return -1;
      pos = endPos;
    }
    return -1;
  },

  readBenString(data, pos) {
    let len = 0, p = pos;
    while (p < data.length && data[p] >= 48 && data[p] <= 57) {
      len = len * 10 + (data[p] - 48);
      p++;
    }
    if (p >= data.length || data[p] !== 58 || len > 1024 * 1024) return null;
    const start = p + 1;
    if (start + len > data.length) return null;
    let s = '';
    for (let i = start; i < start + len; i++) s += String.fromCharCode(data[i]);
    return [s, start + len];
  },

  skipBenValue(data, pos) {
    if (pos >= data.length) return -1;
    const b = data[pos];
    if (b === 105) {
      let p = pos + 1;
      if (p < data.length && data[p] === 45) p++;
      while (p < data.length && data[p] >= 48 && data[p] <= 57) p++;
      return (p < data.length && data[p] === 101) ? p + 1 : -1;
    }
    if (b >= 48 && b <= 57) {
      const r = this.readBenString(data, pos);
      return r ? r[1] : -1;
    }
    if (b === 100 || b === 108) {
      let p = pos + 1;
      while (p < data.length && data[p] !== 101) {
        p = this.skipBenValue(data, p);
        if (p === -1) return -1;
      }
      return p < data.length ? p + 1 : -1;
    }
    return -1;
  },

  extractBencodeDict(data, start) {
    if (data[start] !== 100) {
      return null;
    }
    const end = this.skipBenValue(data, start);
    if (end === -1) {
      return null;
    }
    return data.slice(start, end);
  },
  
  async scheduled(event, env) {
    const debug = env.WORKER_ENV === 'development';
    const CHECK_SCHEDULE = [1, 3, 6, 7, 8, 13, 14, 15, 21, 30, 60];
    
    if (debug) {
      console.log('[CRON] Starting daily verification');
    }
    
    let due;
    try {
      try {
        await env.DB.prepare(
          `DELETE FROM torrent_hashes WHERE last_update < unixepoch() - 90 * 86400`
        ).run();
      } catch (ce) {
        console.error(`[CRON] Retention cleanup error: ${ce.message}`);
      }
      const now = Math.floor(Date.now() / 1000);
      const cand = await env.DB.prepare(`
        SELECT url, info_hash, COALESCE(last_verified, last_update) AS last_check, check_count
        FROM torrent_hashes
        ORDER BY last_check ASC
        LIMIT 2000
      `).all();
      due = { results: cand.results.filter((row) => {
        const idx = Math.min(row.check_count + 1, CHECK_SCHEDULE.length - 1);
        return row.last_check + CHECK_SCHEDULE[idx] * 86400 <= now;
      }).slice(0, 200) };
    } catch (e) {
      console.error(`[CRON] D1 query error: ${e.message}`);
      return;
    }
    
    if (debug) {
      console.log(`[CRON] Found ${due.results.length} URLs to verify`);
    }
    
    let verified = 0;
    let updated = 0;
    let errors = 0;
    const dbStmts = [];

    for (let i = 0; i < due.results.length; i += 5) {
      const chunk = due.results.slice(i, i + 5);
      await Promise.all(chunk.map(async (row) => {
        try {
          const newHash = await this.fetchAndParseTorrent(row.url, debug, true);
          if (newHash === undefined) {
            errors++;
          } else if (newHash === row.info_hash) {
            const nextCount = Math.min(row.check_count + 1, CHECK_SCHEDULE.length - 1);
            dbStmts.push(env.DB.prepare(`
              UPDATE torrent_hashes 
              SET check_count = ?1, last_verified = unixepoch()
              WHERE url = ?2
            `).bind(nextCount, row.url));
            verified++;
          } else if (newHash) {
            dbStmts.push(env.DB.prepare(`
              UPDATE torrent_hashes 
              SET info_hash = ?1, last_update = unixepoch(), check_count = 0, last_verified = unixepoch()
              WHERE url = ?2
            `).bind(newHash, row.url));
            updated++;
            if (debug) {
              console.log(`[CRON] Hash changed for ${row.url}: ${row.info_hash} -> ${newHash}`);
            }
          } else {
            dbStmts.push(env.DB.prepare(
              `DELETE FROM torrent_hashes WHERE url = ?1`
            ).bind(row.url));
            errors++;
            if (debug) {
              console.log(`[CRON] Dropped unparseable ${row.url} (was ${row.info_hash})`);
            }
          }
        } catch (e) {
          errors++;
          console.error(`[CRON] Error verifying ${row.url}: ${e.message}`);
        }
      }));
    }

    for (let i = 0; i < dbStmts.length; i += 50) {
      try {
        await env.DB.batch(dbStmts.slice(i, i + 50));
      } catch (e) {
        console.error(`[CRON] D1 batch error: ${e.message}`);
      }
    }
    
    if (debug) {
      console.log(`[CRON] Completed: ${verified} verified, ${updated} updated, ${errors} errors`);
    }
  }
};
