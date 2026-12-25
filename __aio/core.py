import threading
import queue
import re
import json
import time
import sys
import os
import base64
import gzip
import hashlib
import hmac
import ipaddress
import random
import socket
import string
import uuid
import zlib
import http.client
import http.cookiejar
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from html import unescape
from urllib.parse import quote, unquote, parse_qs as _pqs, urlparse as _up
from datetime import datetime
from datetime import datetime as _dt
from datetime import timedelta as _td
from email.utils import parsedate_to_datetime

import signal
_sig_stop = threading.Event()

def _sigterm_handler(signum, frame):
	_sig_stop.set()
	sys.stdout.flush()
	sys.stderr.flush()

try:
	signal.signal(signal.SIGTERM, _sigterm_handler)
except Exception:
	pass

_AIO_DIR = globals().get('_AIO_DIR') or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PKG_DIR = os.path.dirname(os.path.abspath(__file__))
_INIT_PKG_URL = globals().get('_UAIO_PKG_URL', '')

_cs = threading.local()
_cst = {}
_clock = threading.Lock()
_dedup = True
_mag_mode = ''
_perfect = True
_ddl = None
_NLIMIT = 20

import urllib.request
import urllib.error
import ssl

_ssl_lock = threading.Lock()
_ssl_ctx_cache = [None, None]

def _ssl_ctx(insecure=False):
	idx = 1 if insecure else 0
	c = _ssl_ctx_cache[idx]
	if c is not None:
		return c
	with _ssl_lock:
		c = _ssl_ctx_cache[idx]
		if c is None:
			c = ssl.create_default_context()
			_sf = getattr(ssl, 'VERIFY_X509_STRICT', 0)
			if _sf:
				c.verify_flags &= ~_sf
			if insecure:
				c.check_hostname = False
				c.verify_mode = ssl.CERT_NONE
			_ssl_ctx_cache[idx] = c
		return c

_RSA_N = 0xbcbcc38311dad985f997f85e3923c7bef4180d0f9ae40d87bff27a598533b5bec7f0e7b5225acf29777a0dfebb410f33a39c8928ab99c718dfbfba92a52f447b157602ae998e274df2932d3fba9cdc49565fe223b38eeef99df7d34ef1a571c02f2aebdcd9538b068fd7fce7af882064bc6bdb57b474e3a391433f99cb7fe4350257c3881c41a9501bb19cdc790c16a7db757d026d2511dd36f119e6a1438505eaab3cda89ce819b181f19c087f20b20b320875eb585ce311eb3ff4c61047659e7fd9fbebb64d3e05ac351ce090e7f5d1743944f2d5cd6d2d3f5549ce8ecb4dd907b27658797b90daa27569f6877baa2d420d248d7258dd74a7b19effb95aa1b
_MSG_RSA_N = 0xb3cfe86e3c887d91527e29d302a6ec3b619a7a937cd92ac833a96f582fac29266d0659c2b351f2a47d8329615f43d04a7c859d855c589f017a786eaac33a51b55924d385bdb97737e68d7a38a9193750735c6dbead9b6792ac94ce4151d55e23e39016785d3f725705b71e73b23ad55d55b4e726b7efdababdff67c256f3142d06af613d7f74b5ba22cc408136bf41d5e959f2a7fbb6b053c15f77a017dc0d66ac5cedfb527938aa8ccded60a1bd492cc3f2ebdd4f32fd6d7c824d731ba6353c745e0593353c13cc4046ed313f3809c447f9d59f430bae1d8862b053a46da728cb11d05a1dbb2a65527c1e4c8f31d1c6a140d651d67cc8109a747d3f6fb87a9b
_RSA_E = 65537
_PKCS1_SHA256 = b'\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20'
_STRICT_HOSTS = ('workers.dev', 'github.com', 'githubusercontent.com', 'jsdelivr.net')
_MSG_HOSTS = ('dht.pp.ua', 'aio-worker2.workacc2026-oai.workers.dev', 'aio-worker3.workacc2026-oai.workers.dev', 'github.com')
_KEY_HOSTS = ('dht.pp.ua', 'aio-worker2.workacc2026-oai.workers.dev', 'aio-worker3.workacc2026-oai.workers.dev')
_HOST_CACHE = {}

def _canon_manifest(m, sig_key='sig'):
	obj = {k: v for k, v in m.items() if k != sig_key}
	return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf-8')

def _verify_sig(raw, sig_b64, mod_n=_RSA_N):
	if not raw or not sig_b64:
		return False
	try:
		sig = base64.b64decode(str(sig_b64).strip(), validate=True)
		if len(sig) != 256:
			return False
		em = pow(int.from_bytes(sig, 'big'), _RSA_E, mod_n).to_bytes(256, 'big')
		di = _PKCS1_SHA256 + hashlib.sha256(raw).digest()
		want = b'\x00\x01' + b'\xff' * (256 - 3 - len(di)) + b'\x00' + di
		return hmac.compare_digest(em, want)
	except Exception:
		return False

_CGNAT_NET = ipaddress.ip_network('100.64.0.0/10')
_ALI_META = ipaddress.ip_address('100.100.100.200')

def _is_bad_ip(ip_obj):
	mapped = getattr(ip_obj, 'ipv4_mapped', None)
	if mapped is not None:
		ip_obj = mapped
	if ip_obj.version == 4 and (ip_obj in _CGNAT_NET or ip_obj == _ALI_META):
		return True
	return bool(ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified)

def _host_match(h, allowed):
	for ah in allowed:
		if isinstance(ah, re.Pattern):
			try:
				if ah.fullmatch(h):
					return True
			except Exception:
				pass
			continue
		ah = str(ah or '').strip().lower()
		if not ah:
			continue
		if h == ah or h.endswith('.' + ah):
			return True
	return False

def _is_remote_proxy():
	for k in ('qbt_socks_proxy', 'ALL_PROXY', 'all_proxy', 'HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy'):
		v = os.environ.get(k, '').strip().lower()
		if v.startswith(('socks5h://', 'socks4a://')):
			return True
	return False

def _is_socks_socket():
	if os.environ.get('qbt_socks_proxy', '').strip():
		return True
	return getattr(socket.socket, '__name__', '') == 'socksocket'

def _safe_url(u, allow_hosts=None):
	try:
		p = _up(str(u or '').strip())
		if p.scheme.lower() not in ('http', 'https'):
			return False
		h = (p.hostname or '').strip().lower().rstrip('.')
		if not h or h == 'localhost' or h.endswith(('.local', '.localhost', '.internal')):
			return False
		if allow_hosts is not None and not _host_match(h, allow_hosts):
			return False
		try:
			return not _is_bad_ip(ipaddress.ip_address(h))
		except ValueError:
			pass
		if _is_remote_proxy():
			return True
		now = time.time()
		c = _HOST_CACHE.get(h)
		if c and c[0] > now:
			return c[1]
		ok = False
		try:
			infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
			if infos:
				ok = True
				for info in infos:
					addr = info[4][0].split('%')[0]
					if _is_bad_ip(ipaddress.ip_address(addr)):
						ok = False
						break
		except Exception:
			ok = False
		_HOST_CACHE[h] = (now + (60 if ok else 5), ok)
		return ok
	except Exception:
		return False

def _allow_insecure(url, tls_insecure):
	if not tls_insecure:
		return False
	try:
		h = (_up(url).hostname or '').strip().lower().rstrip('.')
		return bool(h) and not _host_match(h, _STRICT_HOSTS)
	except Exception:
		return False

class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
	def __init__(self, allow_hosts=None, on_redirect=None):
		self._allow_hosts = allow_hosts
		self._on_redirect = on_redirect
	def redirect_request(self, req, fp, code, msg, headers, newurl):
		if not _safe_url(newurl, allow_hosts=self._allow_hosts):
			raise urllib.error.HTTPError(newurl, 403, 'Blocked redirect', headers, None)
		if self._on_redirect is not None:
			try:
				self._on_redirect(newurl)
			except Exception:
				pass
		return super().redirect_request(req, fp, code, msg, headers, newurl)

def _safe_conn_wrap(conn):
	orig_cc = getattr(conn, '_create_connection', socket.create_connection)
	def _checked_cc(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
		sock = orig_cc(address, timeout, source_address)
		if _is_socks_socket():
			return sock
		try:
			ip_str = sock.getpeername()[0].split('%')[0]
			u = f'http://[{ip_str}]' if ':' in ip_str else f'http://{ip_str}'
			if not _safe_url(u):
				sock.close()
				raise urllib.error.URLError('Blocked unsafe peer IP')
		except urllib.error.URLError:
			raise
		except Exception:
			pass
		return sock
	conn._create_connection = _checked_cc
	return conn

class _SafeHTTPHandler(urllib.request.HTTPHandler):
	def http_open(self, req):
		return self.do_open(lambda host, **kw: _safe_conn_wrap(http.client.HTTPConnection(host, **kw)), req)

class _SafeHTTPSHandler(urllib.request.HTTPSHandler):
	def https_open(self, req):
		return self.do_open(lambda host, **kw: _safe_conn_wrap(http.client.HTTPSConnection(host, **kw)), req, context=self._context)

_MAX_RESP_BYTES = 4 * 1024 * 1024
_MAX_META_BYTES = 2 * 1024 * 1024

def _read_cap(resp, limit=_MAX_RESP_BYTES):
	chunks = []
	total = 0
	while True:
		chunk = resp.read(65536)
		if not chunk:
			break
		total += len(chunk)
		if total > limit:
			raise ValueError('response too large')
		chunks.append(chunk)
	return b''.join(chunks)

def _gunzip_cap(raw, limit=_MAX_RESP_BYTES):
	dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
	out = dec.decompress(raw, limit + 1)
	if len(out) > limit or dec.unconsumed_tail:
		raise ValueError('gzip too large')
	tail = dec.flush(limit - len(out) + 1)
	if len(out) + len(tail) > limit:
		raise ValueError('gzip too large')
	return out + tail

def _msg_parse(raw):
	try:
		d = json.loads(raw)
		if not isinstance(d, dict):
			return '', ''
		text = str(d.get('text') or '')
		if not text:
			return '', ''
		url = str(d.get('url') or '').strip()
		ts = str(d.get('ts') or '')
		sig = str(d.get('sig') or '')
		payload = f"{text}\n{url}\n{ts}".encode('utf-8')
		if not _verify_sig(payload, sig, _MSG_RSA_N):
			return '', ''
		try:
			ts_v = float(ts)
		except Exception:
			return '', ''
		ts_sec = ts_v / 1000.0 if ts_v > 1e12 else ts_v
		now_t = time.time()
		if ts_sec <= 0 or ts_sec > now_t + 300 or (now_t - ts_sec) > 180 * 86400:
			return '', ''
		if url:
			pu = _up(url)
			h = (pu.hostname or '').strip().lower().rstrip('.')
			if pu.scheme.lower() not in ('http', 'https') or not _host_match(h, _MSG_HOSTS) or (h == 'github.com' and not pu.path.startswith('/OAI-Author/')):
				url = ''
		return text, url
	except Exception:
		return '', ''

def retrieve_url(url, headers=None, timeout=15, retries=None, post=None, enc='utf-8', slack=10, tls_insecure=False, allow_hosts=None, final_out=None):
	global _ddl
	if not _safe_url(url, allow_hosts=allow_hosts):
		return ""
	try:
		left0 = (_ddl - time.time()) if _ddl else 7.0
	except Exception:
		left0 = 7.0
	if retries is None:
		retries = 2 if left0 > 12 else (1 if left0 > 6 else 0)
	ev = getattr(_cs, 'event', None)
	ev_set = ev.is_set() if ev else False

	if ev_set:
		return ""
	if any(ord(c) > 127 for c in url):
		url = quote(url, safe=':/?&=#%+@')
	insec = _allow_insecure(url, tls_insecure)
	for attempt in range(retries + 1):
		if ev and ev.is_set():
			return ""
		try:
			left = (_ddl - time.time()) if _ddl else 7.0
		except Exception:
			left = 7.0
		if left < 3:
			return ""
		box = {}
		def _do(box=box, url=url, headers=headers, timeout=timeout, left=left, insec=insec):
			try:
				ctx = _ssl_ctx(insec)
				req_headers = {'User-Agent': _UA}
				if headers:
					req_headers.update(headers)
				req = urllib.request.Request(url, data=post, headers=req_headers)
				op = urllib.request.build_opener(_SafeRedirectHandler(allow_hosts), _SafeHTTPHandler(), _SafeHTTPSHandler(context=ctx))
				response = op.open(req, timeout=min(timeout, left))
				if ev and ev.is_set():
					box['r'] = ""
					return
				raw = _read_cap(response, _MAX_RESP_BYTES)
				if response.headers.get('Content-Encoding', '').lower() == 'gzip' or raw[:2] == b'\x1f\x8b':
					raw = _gunzip_cap(raw, _MAX_RESP_BYTES)
				box['r'] = raw.decode(enc, errors='ignore')
				if isinstance(final_out, dict):
					try:
						final_out['url'] = response.geturl()
					except Exception:
						pass
			except Exception as e:
				box['e'] = e
		t = threading.Thread(target=_do, daemon=True)
		t.start()
		t.join(min(timeout + slack, left))
		if t.is_alive():
			pass

		elif 'e' in box:
			pass

		else:
			data = box.get('r', '')
			if data:
				return data

		if attempt < retries:
			time.sleep(1.0)
	return ""

_ORIG_RETRIEVE_URL = retrieve_url

WORKER_URL = 'https://aio-worker.workacc2026-oai.workers.dev/resolve'
WORKER_MESSAGE_URL = 'https://aio-worker2.workacc2026-oai.workers.dev/message'

def _fetch_message_fast():
	try:
		p = os.path.join(_PKG_DIR, 'msg.cache')
		if not os.path.isfile(p):
			return ''
		with open(p, encoding='utf-8') as f:
			return f.read()
	except Exception:
		return ''
MAX_URLS_PER_WORKER = 30
TRACKER_DELAY = 0.5
_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'

def _new_opener(tls_insecure=False, allow_hosts=None):
	ctx = _ssl_ctx(tls_insecure)
	return urllib.request.build_opener(
		_SafeRedirectHandler(allow_hosts),
		urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
		_SafeHTTPHandler(),
		_SafeHTTPSHandler(context=ctx))

def _sget(opener, url, referer=None, allow_hosts=None, final_out=None):
	global _ddl
	if not _safe_url(url, allow_hosts=allow_hosts):
		return ""
	ev = getattr(_cs, 'event', None)
	if ev and ev.is_set():
		return ""
	headers = {'User-Agent': _UA}
	if referer:
		headers['Referer'] = referer
	for attempt in range(2):
		if ev and ev.is_set():
			return ""
		try:
			left = (_ddl - time.time()) if _ddl else 18.0
		except Exception:
			left = 18.0
		if left < 3:
			return ""
		box = {}
		def _do(box=box, url=url, headers=headers, opener=opener):
			try:
				req = urllib.request.Request(url, headers=headers)
				resp = opener.open(req, timeout=10)
				raw = _read_cap(resp, _MAX_RESP_BYTES)
				if resp.headers.get('Content-Encoding', '').lower() == 'gzip' or raw[:2] == b'\x1f\x8b':
					raw = _gunzip_cap(raw, _MAX_RESP_BYTES)
				box['r'] = raw.decode('utf-8', errors='ignore')
				if isinstance(final_out, dict):
					try:
						final_out['url'] = resp.geturl()
					except Exception:
						pass
			except Exception as e:
				box['e'] = e
		t = threading.Thread(target=_do, daemon=True)
		t.start()
		t.join(min(18, left))
		if t.is_alive():
			pass

		elif 'e' in box:
			pass

		else:
			return box.get('r', '')
		time.sleep(1.0)
	return ""

_rq = queue.Queue()
_seen = set()
_slock = threading.Lock()
_est = {}
_elock = threading.Lock()
_te = threading.local()

def _clean_str(v, max_len=500):
	s = re.sub(r'[\x00-\x1f\x7f|]+', ' ', str(v if v is not None else ''))
	s = re.sub(r'\s+', ' ', s).strip()
	return s[:max_len] if len(s) > max_len else s

try:
	import novaprinter
	_novaprinter_original = novaprinter.prettyPrinter
except ImportError:
	def _novaprinter_original(dictionary):
		outtext = "|".join((
			_clean_str(dictionary.get("link", ""), 2000),
			_clean_str(dictionary.get("name", ""), 500),
			_clean_str(dictionary.get("size", -1), 64) or "-1",
			_clean_str(dictionary.get("seeds", "?"), 32) or "?",
			_clean_str(dictionary.get("leech", "?"), 32) or "?",
			_clean_str(dictionary.get("engine_url", ""), 200),
			_clean_str(dictionary.get("desc_link", ""), 1000),
			_clean_str(dictionary.get("pub_date", 0), 32) or "0"
		))
		try:
			print(outtext, flush=True)
		except UnicodeEncodeError:
			if hasattr(sys.stdout, 'buffer'):
				sys.stdout.buffer.write((outtext + '\n').encode('utf-8', errors='replace'))
				sys.stdout.buffer.flush()
			else:
				print(outtext.encode('ascii', 'replace').decode('ascii'), flush=True)

def _emit_sys(name, engine_url='! Info', desc_link='', pub_date=9999999999, seeds='0', leech='0', size='0'):
	try:
		pd = int(pub_date or 0)
	except Exception:
		pd = 0
	_novaprinter_original({
		'link': 'magnet:?xt=urn:btih:0000000000000000000000000000000000000000',
		'name': _clean_str(name, 500),
		'size': _clean_str(size, 64) or '0',
		'seeds': _clean_str(seeds, 32) or '0',
		'leech': _clean_str(leech, 32) or '0',
		'engine_url': _clean_str(engine_url, 200),
		'desc_link': _clean_str(desc_link, 1000),
		'pub_date': pd,
	})

_NOCAP = set()
_NOCAP.add('DHTEngine')

def _n_over():
	eng = getattr(_te, 'name', None)
	if not eng or eng in _NOCAP:
		return False
	with _clock:
		st = _cst.get(eng)
		return bool(st and st.get('raw', 0) >= _NLIMIT)

_SITE_BRACKET_TAGS = frozenset((
	'tgx', 'torrentgalaxy', 'eztv', 'eztvx', 'ettv', 'ethd', 'rutor',
	'nnmclub', 'nnm-club', 'rutracker', 'kinozal', '1337x', 'limetorrents',
	'torrenting', 'tamilmv', '1tamilblasters', 'tamilrockers', 'movierulz',
	'filmyzilla', 'vegamovies', 'katmoviehd', 'yts', 'yify', 'pirateiro',
	'glodls', 'knaben', 'uindex', 'therarbg', 'megapeer', 'selezen',
	'bitsearch', 'solidtorrents',
))

_SAFE_BRACKET_DOMAINS = frozenset(('asp.net', 'paint.net', 'vb.net', 'dot.net', 'mr.tv', 'dr.tv'))

_BRACKET_DOMAIN_RE = re.compile(
	r'^(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|org|net|info|to|me|io|ru|is|cc|tv|in|fit|fun|lol|pro|club|site|top|xyz|vip|biz|su|bz|sx|ws|pw|li|ch|de|fr|es|it|nl|pl|cz|se|uk|eu|gg|ly|mx|re|tf|wf|yt|la|fm|kg|onion)(?:/\S*)?$'
)

_DEAD_TR_HOSTS = (
	'openbittorrent.com', 'publicbt.com', 'istole.it', 'ccc.de', 'demonii.com',
	'coppersurfer.tk', 'leechers-paradise.org', 'pow7.com', '9.rarbg.to', '9.rarbg.me',
	'ilibr.org', 'prq.to', 'tiny-vps.com', 'internetwarriors.net', 'cyberia.is',
	'pirateparty.gr', 'zer0day.to', 'grepler.com', 'mgtracker.org', 'demonoid.ph',
	'demonoid.pw', 'harry.lu', 'h33t.com', 'shadowshq.yi.org',
)

_FAST_TR_HOSTS = (
	'tracker.opentrackr.org', 'open.stealth.si', 'tracker.torrent.eu.org',
	'tracker.dler.org', 'bandito.byterunner.io', 'tracker.moeking.me',
	'retracker.lanta.me', 'tracker.bittor.pw', 'tracker.qu.ax', 'explodie.org',
)

_SHORT_TR_HOSTS = frozenset(('bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'clck.ru', 'is.gd', 'ow.ly'))

def _clean_release_name(raw_name):
	orig = str(raw_name if raw_name is not None else '').strip()
	if not orig or orig.startswith('! '):
		return orig
	s = orig
	if '&' in s:
		s = unescape(s)
	for _ in range(2):
		if re.search(r'%(?:20|5[bBdD]|28|29|25|2[bBfF]|3[aA])', s, re.IGNORECASE):
			ns = unquote(s)
			if ns == s:
				break
			s = ns
		else:
			break
	s = re.sub(r'[\U0001F300-\U0001FAFF\u2600-\u27BF]+', ' ', s)
	def _clean_br(m):
		inner = m.group(2) if m.group(2) is not None else m.group(3)
		low = inner.strip().lower()
		if not low:
			return ''
		if re.match(r'^(?:https?://|www\.|t\.me/|magnet:|@)', low):
			return ''
		if re.search(r'\b(?:downloaded\s+from|uploaded\s+by|visit\s+|mirror:|join\s+us|subscribe)\b', low):
			return ''
		if low in _SITE_BRACKET_TAGS:
			return ''
		if low not in _SAFE_BRACKET_DOMAINS and _BRACKET_DOMAIN_RE.fullmatch(low):
			return ''
		return m.group(0)
	s = re.sub(r'(\[([^\[\]]{1,120})\]|\(([^()]{1,120})\))', _clean_br, s)
	s = re.sub(r'^(?:https?://\S+|www\.[a-z0-9.-]+\.[a-z]{2,10}(?:/\S*)?|t\.me/\S+|(?:downloaded|torrent)\s+from\s+\S+|visit\s+\S+)\s*(?:[-–—|:]+\s*)*', '', s, flags=re.IGNORECASE)
	s = re.sub(r'(?:\s*[-–—|:]+\s*)*(?:https?://\S+|www\.[a-z0-9.-]+\.[a-z]{2,10}(?:/\S*)?|t\.me/\S+|(?:downloaded|torrent)\s+from\s+\S+|visit\s+\S+)\s*$', '', s, flags=re.IGNORECASE)
	s = re.sub(r'(?:https?://\S+|www\.[a-z0-9.-]+\.[a-z]{2,10}(?:/\S*)?)', ' ', s, flags=re.IGNORECASE)
	s = re.sub(r'\[\s*\]|\(\s*\)', ' ', s)
	s = re.sub(r'^[\s\-–—|:•·]+|[\s\-–—|:•·]+$', '', s)
	s = re.sub(r'\s{2,}', ' ', s).strip()
	if len(s) < 3 and len(orig) >= 3:
		return orig
	return s

def _host_matches(host, domains):
	for d in domains:
		if host == d or host.endswith('.' + d):
			return True
	return False

def _filter_trackers(trs):
	kept = {}
	order = []
	for idx, raw_tr in enumerate(trs):
		tr = unquote(str(raw_tr or '').replace('+', ' ')).strip()
		if not tr:
			continue
		try:
			p = _up(tr)
		except Exception:
			continue
		sch = (p.scheme or '').lower()
		if sch not in ('udp', 'http', 'https'):
			continue
		try:
			port = p.port
		except Exception:
			continue
		if port is not None and not (1 <= port <= 65535):
			continue
		hn = (p.hostname or '').strip().lower().rstrip('.')
		if not hn or ' ' in hn or len(hn) > 253:
			continue
		if hn == 'localhost' or hn.endswith(('.i2p', '.onion', '.local', '.localhost', '.internal', '.lan', '.home', '.arpa')):
			continue
		try:
			ip = ipaddress.ip_address(hn)
			if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
				continue
		except ValueError:
			if '.' not in hn:
				continue
		if _host_matches(hn, _SHORT_TR_HOSTS) or _host_matches(hn, _DEAD_TR_HOSTS):
			continue
		if re.search(r'(?:^|[?&])(?:utm_|ref=|aff=|fbclid=|gclid=)', p.query or '', re.IGNORECASE):
			continue
		path = p.path or ''
		if path.endswith('/announce/'):
			path = path[:-1]
		norm_netloc = f'[{hn}]' if ':' in hn else hn
		if port is not None:
			norm_netloc += f':{port}'
		norm_url = urllib.parse.urlunsplit((sch, norm_netloc, path, p.query or '', ''))
		key = (norm_netloc, path, p.query or '')
		if key in kept:
			if kept[key][0] == 'http' and sch == 'https':
				kept[key] = (sch, hn, norm_url, kept[key][3])
			continue
		kept[key] = (sch, hn, norm_url, idx)
		order.append(key)
	cands = [kept[k] for k in order]
	def _rank(item):
		sch, hn, _, orig_idx = item
		if _host_matches(hn, _FAST_TR_HOSTS):
			grp = 0 if sch == 'udp' else 1
		elif sch == 'udp':
			grp = 2
		elif sch == 'https':
			grp = 3
		else:
			grp = 4
		return (grp, orig_idx)
	cands.sort(key=_rank)
	return [item[2] for item in cands[:8]]

def _build_safe_magnet(head_parts, dn_val, dn_raw_mode, tail_parts, max_len=2000):
	if not head_parts:
		return ''
	prefix = 'magnet:?' + '&'.join(head_parts)
	dn_part = ''
	if dn_val:
		dn_part = 'dn=' + (dn_val if dn_raw_mode else quote(dn_val, safe=''))
		if len(prefix) + 1 + len(dn_part) > max_len:
			avail = max_len - len(prefix) - 4
			if avail > 0:
				raw_txt = unquote(dn_val.replace('+', ' ')) if dn_raw_mode else dn_val
				while raw_txt:
					enc = quote(raw_txt, safe='')
					if len(enc) <= avail:
						dn_part = 'dn=' + enc
						break
					step = max(1, len(raw_txt) // 4) if len(enc) > avail * 2 else 1
					raw_txt = raw_txt[:-step]
				else:
					dn_part = ''
			else:
				dn_part = ''
	res = prefix + ('&' + dn_part if dn_part else '')
	for part in tail_parts:
		if len(res) + 1 + len(part) <= max_len:
			res += '&' + part
		else:
			break
	return res[:max_len]

def _process_magnet(link, mode='', clean_dn=True):
	s = str(link or '').strip()
	if not s.lower().startswith('magnet:?'):
		return _clean_str(s, 2000)
	query = s[8:]
	xts = []
	seen_xt = set()
	sos = []
	dn_raw = ''
	trs = []
	others = []
	for seg in query.split('&'):
		if not seg or '=' not in seg:
			continue
		k, v = seg.split('=', 1)
		kl = k.strip().lower()
		if not kl or not v:
			continue
		if kl == 'xt':
			vl = v.lower()
			if vl not in seen_xt:
				seen_xt.add(vl)
				xts.append('xt=' + v)
		elif kl == 'so':
			sos.append('so=' + v)
		elif kl == 'dn':
			if not dn_raw:
				dn_raw = v
		elif kl == 'tr':
			trs.append(v)
		elif kl in ('xl', 'ws', 'as', 'xs', 'kt', 'mt', 'pe'):
			others.append(kl + '=' + v)
		elif not re.match(r'^(?:utm_|fbclid|gclid|ref|from|src)$', kl):
			others.append(k + '=' + v)
	if not xts:
		parts = [seg for seg in query.split('&') if seg and '=' in seg]
		res = 'magnet:?'
		for idx, seg in enumerate(parts):
			cand = res + (seg if idx == 0 else '&' + seg)
			if len(cand) <= 2000:
				res = cand
			else:
				break
		return res if len(res) > 8 else _clean_str(s, 2000)
	head_parts = xts + sos
	dn_val = dn_raw
	dn_is_raw = True
	if dn_raw and clean_dn:
		dn_dec = unquote(dn_raw.replace('+', ' '))
		dn_cleaned = _clean_release_name(dn_dec)
		dn_val = dn_cleaned
		dn_is_raw = False
	if mode == 'c':
		tail_parts = []
	elif mode == 'm':
		tail_parts = ['tr=' + quote(t, safe='') for t in _filter_trackers(trs)]
	else:
		tail_parts = ['tr=' + t for t in trs] + others
	return _build_safe_magnet(head_parts, dn_val, dn_is_raw, tail_parts, 2000)

def prettyPrinter(dictionary):
	global _dedup, _mag_mode, _perfect
	raw_link = _clean_str(dictionary.get('link') or '', 16000)
	if not raw_link or not (raw_link.startswith('magnet:?') or raw_link.startswith('http://') or raw_link.startswith('https://')):
		return
	raw_name = _clean_str(dictionary.get('name') or '', 500)
	if _perfect:
		raw_name = _clean_str(_clean_release_name(raw_name), 500)
	if raw_link.startswith('magnet:?'):
		link = _process_magnet(raw_link, _mag_mode, _perfect)
	else:
		link = _clean_str(raw_link, 2000)
	if not link:
		return
	dictionary['link'] = link
	dictionary['name'] = raw_name
	dictionary['size'] = _clean_str(dictionary.get('size') or '-1', 64) or '-1'
	dictionary['seeds'] = _clean_str(dictionary.get('seeds') or '?', 32) or '?'
	dictionary['leech'] = _clean_str(dictionary.get('leech') or '?', 32) or '?'
	dictionary['engine_url'] = _clean_str(dictionary.get('engine_url') or '', 200)
	dl = _clean_str(dictionary.get('desc_link') or '', 1000)
	if dl:
		dlp = _up(dl)
		if dlp.scheme.lower() not in ('http', 'https'):
			dl = ''
	dictionary['desc_link'] = dl
	try:
		dictionary['pub_date'] = int(dictionary.get('pub_date', 0) or 0)
	except Exception:
		dictionary['pub_date'] = 0
	engine = getattr(_te, 'name', None)
	if engine:
		with _clock:
			if engine not in _cst:
				_cst[engine] = {'raw': 0, 'deduped': 0}
			if engine not in _NOCAP and _cst[engine]['raw'] >= _NLIMIT:
				return
			_cst[engine]['raw'] += 1
	link = dictionary.get('link', '')
	if _dedup and link.startswith('magnet:'):
		h = extract_hash_from_magnet(link)
		if h:
			with _slock:
				if h in _seen:
					return
				_seen.add(h)
	if engine:
		with _clock:
			_cst[engine]['deduped'] += 1
	_rq.put(dictionary)

def _drain_queue(result_q):
	count = 0
	while not result_q.empty():
		try:
			d = result_q.get_nowait()
			_novaprinter_original(d)
			count += 1
		except queue.Empty:
			break
	return count

def pp(l, n, s, se, le, u, d, p=0):
	try:
		s = str(s)
	except:
		s = '-1'
	try:
		se = str(se)
	except:
		se = '?'
	try:
		le = str(le)
	except:
		le = '?'
	try:
		p = int(p)
	except:
		p = 0
	prettyPrinter({'link': l, 'name': n, 'size': s, 'seeds': se,
				'leech': le, 'engine_url': u, 'desc_link': d, 'pub_date': p})

def _rd(items, fn, bs, dto, pause=0):
	st = {'ok': 0, 'empty': 0, 'no_magnet': 0, 'error': 0}
	bn = 0
	eng = getattr(_te, 'name', None)
	if eng and eng not in _NOCAP:
		with _clock:
			left = _NLIMIT - _cst.get(eng, {}).get('raw', 0)
		if left <= 0:
			return st
		items = items[:left]
	def _run(it, st, _eng=eng):
		if _eng:
			_te.name = _eng
		try:
			fn(it, st)
		finally:
			_te.name = None
	for i in range(0, len(items), bs):
		if bn > 0 and pause:
			time.sleep(pause)
		bn += 1
		b = items[i:i + bs]
		th = []
		for it in b:
			t = threading.Thread(target=_run, args=(it, st), daemon=True)
			t.start()
			th.append(t)
		for t in th:
			t.join(timeout=dto + 5)
		st['error'] += sum(1 for t in th if t.is_alive())
	return st

def extract_hash_from_magnet(magnet_link):
	match = re.search(r'urn:btih:([a-fA-F0-9]{40}|[a-fA-F0-9]{32})', magnet_link)
	if match:
		return match.group(1).lower()
	match = re.search(r'urn:btih:([A-Za-z2-7]{32})', magnet_link)
	if match:
		try:
			return base64.b32decode(match.group(1).upper()).hex()
		except Exception:
			return match.group(1).lower()
	return None

def worker_resolve(urls):
	global _ddl
	try:
		safe_urls = [u for u in urls[:MAX_URLS_PER_WORKER] if _safe_url(u)]
		if not safe_urls:
			return {url: None for url in urls}
		try:
			left = (_ddl - time.time()) if _ddl else 30.0
		except Exception:
			left = 30.0
		data = json.dumps({'urls': safe_urls}).encode('utf-8')
		req = urllib.request.Request(WORKER_URL, data=data, headers={
			'Content-Type': 'application/json',
			'User-Agent': _UA
		})
		ctx = _ssl_ctx(False)
		op = urllib.request.build_opener(_SafeRedirectHandler(), _SafeHTTPHandler(), _SafeHTTPSHandler(context=ctx))
		with op.open(req, timeout=min(30.0, max(5.0, left))) as response:
			raw = json.loads(_read_cap(response, _MAX_META_BYTES).decode('utf-8'))
		if not isinstance(raw, dict):
			return {url: None for url in urls}
		res = {}
		allowed_u = set(safe_urls)
		for u in allowed_u:
			hv = str(raw.get(u) or '').strip()
			if re.match(r'^([a-fA-F0-9]{40}|[A-Za-z2-7]{32})$', hv):
				res[u] = hv.lower() if len(hv) == 40 else hv
			else:
				res[u] = None

		return res
	except Exception as e:

		return {url: None for url in urls}

_AIO_BASE = 'https://aio-worker2.workacc2026-oai.workers.dev'

def _valid_dht_item(t):
	if not isinstance(t, dict):
		return None
	mag = _clean_str(t.get('magnet') or '', 2000)
	if not mag.startswith('magnet:?') or not extract_hash_from_magnet(mag):
		return None
	desc = _clean_str(t.get('desc_link') or '', 1000)
	if desc:
		dp = _up(desc)
		bh = (_up(_AIO_BASE).hostname or '').strip().lower()
		ah = tuple(x for x in (bh, *_KEY_HOSTS) if x)
		if dp.scheme.lower() not in ('http', 'https') or not _safe_url(desc, allow_hosts=ah):
			desc = ''
	eng = _clean_str(t.get('engine_url') or '', 200) or '! Built-in DHT search.'
	return (mag, _clean_str(t.get('name', ''), 500), t.get('size') or -1, t.get('seeds', '?'), t.get('peers', '?'), eng, desc)

_dht_code = None
_dht_key_err = False

def _dht_msg(j):
	u = _valid_key_site(j.get('url')) or _key_site_fast()
	msg = _clean_str(j.get('msg') or '', 400) or f'Search is unavailable ({u})'
	pp('magnet:?xt=urn:btih:0000000000000000000000000000000000000000',
		msg, '0', '0', '0',
		'! !AiO! key', u, 9999999998)

class DHTEngine:
	url = '! Built-in DHT search.'
	WORKER2_URL = _AIO_BASE

	def search(self, what, cat='all'):
		global _dht_code, _dht_key_err
		_dht_key_err = False
		try:
			_dht_code = uuid.uuid4().hex
			ok = False
			att = 0
			for att in (1, 2):
				data = retrieve_url(f"{self.WORKER2_URL}/prefetch", headers={'Content-Type': 'application/json'}, timeout=10, retries=0, post=json.dumps({'q': what, 'n': _NLIMIT, 'code': _dht_code, 'key': _api_key()}).encode('utf-8'))
				if data:
					try:
						j = json.loads(data)
					except Exception:
						j = None
					if isinstance(j, dict):
						if j.get('err'):
							if j.get('err') in ('nokey', 'badkey', 'empty', 'blocked'):
								_dht_key_err = True
							_dht_msg(j)
							_dht_code = None
							return
						if j.get('ok') == 1:
							ok = True
							break
			if not ok:
				_dht_code = None

		except Exception as e:
			_dht_code = None

_PT_COOKIE_HOSTS = {
	'ztracker': 'ztracker.cc',
	'deildu': 'deildu.net',
	'bootytape': 'ssl.bootytape.com',
	'bluetorrents': 'bluetorrents.com',
	'majomparade': 'majomparade.eu',
	'redangel': 'red-angel.net',
}

def _pt_guide_url():
	base = _key_site_fast().rstrip('/')
	if base.lower().endswith('/key'):
		base = base[:-4].rstrip('/')
	return f"{base}/pt7"

def _pt_check_key():
	k = _api_key()
	site = _key_site_fast()
	if not k:
		return False, f'! Private search (/S) is paid. Buy a key at {site}, then save it: /K=YOUR-KEY', site
	try:
		j = _pt_post_json('/pt/search', {'key': k, 'q': '', 'skip_codes': [], 'limit': 1}, timeout=10)
		if isinstance(j, dict) and j.get('err') in ('nokey', 'badkey', 'empty', 'blocked'):
			u = _valid_key_site(j.get('url')) or site
			msg = _clean_str(j.get('msg') or '', 400) or f'! Search is unavailable ({u})'
			return False, (msg if msg.startswith('!') else f'! {msg}'), u
	except Exception:
		pass
	return True, '', site

def _pt_post_json(path, payload, timeout=15):
	raw = retrieve_url(
		f"{_AIO_BASE}{path}",
		headers={'Content-Type': 'application/json'},
		timeout=timeout,
		retries=0,
		post=json.dumps(payload).encode('utf-8'),
	)
	if not raw:
		return None
	try:
		j = json.loads(raw)
		return j if isinstance(j, dict) else None
	except Exception:
		return None

def _pt_parse_size(txt):
	m = re.search(r'(\d+(?:[.,]\d+)?)\s*(B|KB|KiB|MB|MiB|GB|GiB|TB|TiB)', str(txt or '').replace(',', '.'), re.I)
	if not m:
		return -1
	try:
		val = float(m.group(1))
	except Exception:
		return -1
	u = m.group(2).upper()
	mult = 1099511627776 if u.startswith('T') else (1073741824 if u.startswith('G') else (1048576 if u.startswith('M') else (1024 if u.startswith('K') else 1)))
	return int(round(val * mult))

def _pt_unesc(s):
	import html as _html
	return _html.unescape(str(s or '')).strip()

def _pt_opener():
	return urllib.request.build_opener(
		urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
		_SafeHTTPHandler(),
		_SafeHTTPSHandler(context=_ssl_ctx(False)),
	)

def _pt_req(opener, url, data=None, referer=None, origin=None, encoding='utf-8', timeout=12):
	hdrs = {
		'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36',
		'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
		'Accept-Language': 'en-US,en;q=0.9',
	}
	if referer:
		hdrs['Referer'] = referer
	if origin:
		hdrs['Origin'] = origin
	body = None
	if data is not None:
		hdrs['Content-Type'] = 'application/x-www-form-urlencoded'
		body = urllib.parse.urlencode(data).encode('utf-8')
	req = urllib.request.Request(url, data=body, headers=hdrs)
	resp = opener.open(req, timeout=timeout)
	raw = _read_cap(resp, _MAX_RESP_BYTES)
	if resp.headers.get('Content-Encoding', '').lower() == 'gzip' or raw[:2] == b'\x1f\x8b':
		raw = _gunzip_cap(raw, _MAX_RESP_BYTES)
	try:
		txt = raw.decode(encoding, errors='replace')
	except Exception:
		txt = raw.decode('utf-8', errors='replace')
	return resp.geturl(), getattr(resp, 'status', 200), txt

def _pt_cf_blocked(status, html_txt):
	low = str(html_txt or '')[:6000].lower()
	if 'just a moment' in low or '/cdn-cgi/challenge-platform/' in low or 'cf-turnstile' in low:
		return True
	if status in (403, 503) and 'cloudflare' in low:
		return True
	return False

def _pt_cookie_names(opener):
	out = set()
	for h in getattr(opener, 'handlers', ()):
		jar = getattr(h, 'cookiejar', None)
		if jar is not None:
			for c in jar:
				out.add(c.name)
	return out

def _pt_make_dl_link(code, raw_url):
	return f"aio-pt://{int(code)}/{base64.urlsafe_b64encode(raw_url.encode('utf-8')).decode('ascii').rstrip('=')}"

def _pt_valid_item(t):
	if not isinstance(t, dict):
		return None
	link = _clean_str(t.get('magnet') or '', 2000)
	if not (link.startswith('magnet:?') or link.startswith('http://') or link.startswith('https://') or link.startswith('aio-pt://')):
		return None
	eng = _clean_str(t.get('engine_url') or '', 200)
	if not eng:
		return None
	desc = _clean_str(t.get('desc_link') or '', 1000)
	return (link, _clean_str(t.get('name') or '', 500), t.get('size') if isinstance(t.get('size'), int) else -1, t.get('seeds', 0), t.get('peers', 0), eng, desc)

def _pt_run_user_tracker(item, query, limit=15):
	code = int(item.get('code') or 0)
	slug = str(item.get('slug') or '')
	name = str(item.get('name') or slug)
	base = str(item.get('url') or '').rstrip('/')
	login = str(item.get('login') or '')
	secret = str(item.get('secret') or '')
	if not base or not secret:
		return False, 'missing_creds', []
	opener = _pt_opener()
	q_enc = urllib.parse.quote_plus(query)
	try:
		if slug == 'dreamingtree':
			furl, st, html = _pt_req(opener, f"{base}/login.php", {'username': login, 'password': secret, 'keeplogged': '1', 'login': 'Log in'}, referer=f"{base}/login.php")
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if 'login.php' in furl or 'session' not in _pt_cookie_names(opener):
				return False, 'login_failed', []
			furl, st, html = _pt_req(opener, f"{base}/torrents.php?searchstr={q_enc}&action=advanced&group_results=0&searchsubmit=1")
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if st != 200 or 'login.php' in furl:
				return False, f'http_{st}', []
			out = []
			for m in re.finditer(r'<tr class="torrent">[\s\S]*?href="(torrents\.php\?action=download&amp;id=\d+[^"]*)"[^>]*>DL</a>[\s\S]*?<a href="(torrents\.php\?id=\d+[^"]*)"[^>]*>([^<]+)</a>[\s\S]*?<td class="number_column nobr">([^<]+)</td>\s*<td class="number_column">\d+</td>\s*<td class="number_column">(\d+)</td>\s*<td class="number_column">(\d+)</td>', html, re.I):
				out.append({
					'name': _pt_unesc(m.group(3)),
					'magnet': urllib.parse.urljoin(base + '/', _pt_unesc(m.group(1))),
					'size': _pt_parse_size(_pt_unesc(m.group(4))),
					'seeds': int(m.group(5)),
					'peers': int(m.group(6)),
					'desc_link': urllib.parse.urljoin(base + '/', _pt_unesc(m.group(2))),
					'engine_url': base,
				})
				if len(out) >= limit:
					break
			return True, '', out

		if slug == 'draupnirr':
			passkey = ''
			if re.fullmatch(r'[a-fA-F0-9]{24,64}', secret.strip()) and (not login or re.fullmatch(r'(?:api|apikey|key|passkey)', login.strip(), re.I)):
				passkey = secret.strip()
			else:
				_, st, lh = _pt_req(opener, f"{base}/login")
				if _pt_cf_blocked(st, lh):
					return False, 'cloudflare', []
				tm = re.search(r'name="_token"\s+value="([^"]+)"', lh)
				if not tm:
					return False, 'no_csrf_token', []
				furl, st, ph = _pt_req(opener, f"{base}/login", {'_token': tm.group(1), 'email': login, 'password': secret}, referer=f"{base}/login", origin=base)
				if _pt_cf_blocked(st, ph):
					return False, 'cloudflare', []
				if '/login' in furl:
					return False, 'login_failed', []
				_, _, prof = _pt_req(opener, f"{base}/profile")
				pm = re.search(r'id="passkey[^"]*"[^>]*value="([^"]+)"', prof, re.I) or re.search(r'value="([a-fA-F0-9]{32})"', prof) or re.search(r'apikey=([a-zA-Z0-9_-]{16,64})', prof)
				if not pm:
					return False, 'no_passkey', []
				passkey = pm.group(1)
			_, st, xml = _pt_req(opener, f"{base}/torznab/api?t=search&q={q_enc}&apikey={urllib.parse.quote(passkey)}&limit={limit}")
			if _pt_cf_blocked(st, xml):
				return False, 'cloudflare', []
			if st != 200 or '<rss' not in xml:
				return False, f'http_{st}', []
			out = []
			for bm in re.finditer(r'<item>([\s\S]*?)</item>', xml):
				b = bm.group(1)
				tm = re.search(r'<title>([\s\S]*?)</title>', b)
				em = re.search(r'<enclosure[^>]+url="([^"]+)"[^>]*length="(\d+)"', b) or re.search(r'<enclosure[^>]+url="([^"]+)"', b)
				if not em:
					continue
				lm = re.search(r'<comments>([\s\S]*?)</comments>', b) or re.search(r'<guid[^>]*>([\s\S]*?)</guid>', b)
				sm = re.search(r'name="seeders"\s+value="(\d+)"', b)
				pm = re.search(r'name="peers"\s+value="(\d+)"', b)
				title = re.sub(r'<!\[CDATA\[([\s\S]*?)\]\]>', r'\1', tm.group(1) if tm else '')
				desc = _pt_unesc(lm.group(1)) if lm else ''
				out.append({
					'name': _pt_unesc(title),
					'magnet': _pt_unesc(em.group(1)),
					'size': int(em.group(2)) if em.lastindex and em.lastindex >= 2 and em.group(2) else -1,
					'seeds': int(sm.group(1)) if sm else 0,
					'peers': int(pm.group(1)) if pm else 0,
					'desc_link': desc if desc.startswith('http') else '',
					'engine_url': base,
				})
				if len(out) >= limit:
					break
			return True, '', out

		if slug == 'ztracker':
			_pt_req(opener, f"{base}/login.php", encoding='iso-8859-2')
			_, st, html = _pt_req(opener, f"{base}/takelogin.php", {'username': login, 'password': secret, 'logintype': 'yes'}, referer=f"{base}/login.php", encoding='iso-8859-2')
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			cn = _pt_cookie_names(opener)
			if 'c_secure_uid' not in cn and 'c_secure_pass' not in cn:
				return False, 'login_failed', []
			furl, st, html = _pt_req(opener, f"{base}/browse_old.php?keywords={q_enc}&search_type=t_name&ts_type=1", encoding='iso-8859-2')
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if st != 200 or 'login.php' in furl:
				return False, f'http_{st}', []
			out = []
			for m in re.finditer(r"onmouseover=\"[^\"]*smalltext\\'>([^<]+)</font>[^\"]*\"[^>]*href=\"(https?://ztracker\.cc/details\.php\?id=(\d+))\"[\s\S]*?rowseeders#\d+\">(\d+)</span>[\s\S]*?rowleechers#\d+\">(\d+)</span>[\s\S]*?<td align='center'>[^<]*</td>\s*<td align=\"center\">([^<]+)<br>", html, re.I):
				dl_raw = f"{base}/download.php?id={m.group(3)}"
				out.append({
					'name': _pt_unesc(m.group(1)),
					'magnet': _pt_make_dl_link(code, dl_raw),
					'size': _pt_parse_size(_pt_unesc(m.group(6))),
					'seeds': int(m.group(4)),
					'peers': int(m.group(5)),
					'desc_link': m.group(2),
					'engine_url': base,
				})
				if len(out) >= limit:
					break
			return True, '', out

		if slug == 'deildu':
			_, st, lh = _pt_req(opener, f"{base}/login.php")
			if _pt_cf_blocked(st, lh):
				return False, 'cloudflare', []
			tm = re.search(r'name="form_token"\s+value="([^"]+)"', lh)
			_, st, html = _pt_req(opener, f"{base}/takelogin.php", {'form_token': tm.group(1) if tm else '', 'returnto': '', 'username': login, 'password': secret}, referer=f"{base}/login.php", origin=base)
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			cn = _pt_cookie_names(opener)
			if 'uid' not in cn and 'pass' not in cn:
				return False, 'login_failed', []
			furl, st, html = _pt_req(opener, f"{base}/browse.php?search={q_enc}&incldead=1")
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if st != 200 or 'login.php' in furl:
				return False, f'http_{st}', []
			out = []
			for m in re.finditer(r'<tr class="br-item"[^>]*>[\s\S]*?<a class="br-title" href="(details\.php\?id=\d+)"[^>]*>([^<]+)</a>[\s\S]*?<td class="br-size br-num">([^<]+)</td>[\s\S]*?<td class="br-num br-seed">[\s\S]*?<span class="br-swarm-num">(\d+)</span>[\s\S]*?<td class="br-num br-leech[^"]*">[\s\S]*?<span class="br-swarm-num">(\d+)</span>[\s\S]*?href="(download\.php/\d+/\d+\.torrent)"', html, re.I):
				dl_raw = urllib.parse.urljoin(base + '/', m.group(6))
				out.append({
					'name': _pt_unesc(m.group(2)),
					'magnet': _pt_make_dl_link(code, dl_raw),
					'size': _pt_parse_size(_pt_unesc(m.group(3))),
					'seeds': int(m.group(4)),
					'peers': int(m.group(5)),
					'desc_link': urllib.parse.urljoin(base + '/', m.group(1)),
					'engine_url': base,
				})
				if len(out) >= limit:
					break
			return True, '', out

		if slug == 'bootytape':
			_pt_req(opener, f"{base}/login.php")
			_, st, html = _pt_req(opener, f"{base}/login.php", {'take_login': '1', 'username': login, 'password': secret}, referer=f"{base}/login.php")
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			cn = _pt_cookie_names(opener)
			if 'uid' not in cn and 'pass' not in cn:
				return False, 'login_failed', []
			furl, st, html = _pt_req(opener, f"{base}/torrents.php?search={q_enc}&tagsearch=&cat=0&tags=1")
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if st != 200 or 'login.php' in furl or 'torrents-amateur-homemade.php' in furl:
				return False, f'http_{st}', []
			out = []
			for part in re.split(r'<a name="bk\d+"', html, flags=re.I)[1:]:
				if len(out) >= limit:
					break
				tr = re.split(r'</tr>', part, maxsplit=1, flags=re.I)[0]
				hm = re.search(r'href="(details\.php\?id=\d+[^"]*)"[^>]*>([^<]+)</a>', tr, re.I)
				dm = re.search(r'href="(download\.php\?id=\d+)"', tr, re.I)
				if not hm or not dm:
					continue
				sm = re.search(r'<td align="center"><strong>([^<]+)</strong></td>', tr, re.I)
				seed_m = re.search(r'toseeders=1">(\d+)</a>', tr, re.I)
				leech_m = re.search(r'todlers=1">(\d+)</a>', tr, re.I)
				dl_raw = urllib.parse.urljoin(base + '/', dm.group(1))
				out.append({
					'name': _pt_unesc(hm.group(2)),
					'magnet': _pt_make_dl_link(code, dl_raw),
					'size': _pt_parse_size(_pt_unesc(sm.group(1))) if sm else -1,
					'seeds': int(seed_m.group(1)) if seed_m else 0,
					'peers': int(leech_m.group(1)) if leech_m else 0,
					'desc_link': urllib.parse.urljoin(base + '/', hm.group(1)),
					'engine_url': base,
				})
			return True, '', out

		if slug == 'binarybay':
			_, st, html = _pt_req(opener, f"{base}/login.php", {'username': login, 'password': secret, 'keeplogged': '1', 'login': 'Log in'}, referer=f"{base}/login.php")
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if 'session' not in _pt_cookie_names(opener):
				return False, 'login_failed', []
			furl, st, html = _pt_req(opener, f"{base}/torrents.php?searchtext={q_enc}")
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if st != 200 or 'login.php' in furl:
				return False, f'http_{st}', []
			out = []
			for m in re.finditer(r'<tr[^>]*class="torrent[^"]*"[^>]*>([\s\S]*?)</tr>', html, re.I):
				row = m.group(1)
				dm = re.search(r'href="(torrents\.php\?action=download&amp;id=\d+[^"]*)"', row, re.I)
				nm = re.search(r'<a href="(torrents\.php\?id=\d+)"[^>]*>([^<]+)</a>', row, re.I)
				if not dm or not nm:
					continue
				tds = re.findall(r'<td[^>]*>([\s\S]*?)</td>', row, re.I)
				sz = _pt_parse_size(re.sub(r'<[^>]+>', ' ', tds[5])) if len(tds) > 5 else -1
				sd = re.search(r'(\d+)', re.sub(r'<[^>]+>', '', tds[7])) if len(tds) > 7 else None
				ld = re.search(r'(\d+)', re.sub(r'<[^>]+>', '', tds[8])) if len(tds) > 8 else None
				out.append({
					'name': _pt_unesc(nm.group(2)),
					'magnet': urllib.parse.urljoin(base + '/', _pt_unesc(dm.group(1))),
					'size': sz,
					'seeds': int(sd.group(1)) if sd else 0,
					'peers': int(ld.group(1)) if ld else 0,
					'desc_link': urllib.parse.urljoin(base + '/', _pt_unesc(nm.group(1))),
					'engine_url': base,
				})
				if len(out) >= limit:
					break
			return True, '', out

		if slug == 'bluetorrents':
			_pt_req(opener, f"{base}/login")
			furl, st, html = _pt_req(opener, f"{base}/login", {'username': login, 'password': secret, 'remember': 'on'}, referer=f"{base}/login", origin=base)
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if '/login' in furl:
				return False, 'login_failed', []
			furl, st, html = _pt_req(opener, f"{base}/torrents?q={q_enc}")
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if st != 200 or '/login' in furl:
				return False, f'http_{st}', []
			out = []
			for m in re.finditer(r'<tr\s+data-name="[^"]*"\s+data-size="(\d+)"\s+data-seeders="(\d+)"\s+data-leechers="(\d+)"[^>]*>[\s\S]*?<a\s+href="(/torrent/(\d+))"[^>]*title="([^"]*)"', html, re.I):
				dl_raw = f"{base}/torrent/download/{m.group(5)}"
				out.append({
					'name': _pt_unesc(m.group(6)),
					'magnet': _pt_make_dl_link(code, dl_raw),
					'size': int(m.group(1)),
					'seeds': int(m.group(2)),
					'peers': int(m.group(3)),
					'desc_link': f"{base}{m.group(4)}",
					'engine_url': base,
				})
				if len(out) >= limit:
					break
			return True, '', out

		if slug == 'majomparade':
			_pt_req(opener, f"{base}/login/")
			_, st, jtxt = _pt_req(opener, f"{base}/login/do", {'url': '', 'username': login, 'password': secret}, referer=f"{base}/login/", origin=base)
			if _pt_cf_blocked(st, jtxt):
				return False, 'cloudflare', []
			try:
				lj = json.loads(jtxt)
			except Exception:
				lj = {}
			if not lj.get('success'):
				return False, 'login_failed', []
			furl, st, html = _pt_req(opener, f"{base}/torrents/?action=search&search_text={q_enc}")
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if st != 200 or '/login' in furl:
				return False, f'http_{st}', []
			out = []
			for art in re.findall(r'<article class="torrent-card">([\s\S]*?)</article>', html, re.I):
				tm = re.search(r'href="(/torrent/\d+)"[^>]*data-id="(\d+)"[^>]*data-dl="([^"]+)"[^>]*data-name="([^"]+)"', art, re.I)
				if not tm:
					continue
				szm = re.search(r'class="torrent-meta-item fw-bold">([^<]+)<', art, re.I)
				sdm = re.search(r'torrent-stat--seed"[^>]*title="[^"]*?(\d+)"', art, re.I)
				ldm = re.search(r'torrent-stat--leech"[^>]*title="[^"]*?(\d+)"', art, re.I)
				dl_raw = urllib.parse.urljoin(base + '/', _pt_unesc(tm.group(3)))
				out.append({
					'name': _pt_unesc(tm.group(4)),
					'magnet': _pt_make_dl_link(code, dl_raw),
					'size': _pt_parse_size(_pt_unesc(szm.group(1))) if szm else -1,
					'seeds': int(sdm.group(1)) if sdm else 0,
					'peers': int(ldm.group(1)) if ldm else 0,
					'desc_link': f"{base}{tm.group(1)}",
					'engine_url': base,
				})
				if len(out) >= limit:
					break
			return True, '', out

		if slug == 'redangel':
			_, st, lh = _pt_req(opener, f"{base}/login.php")
			if _pt_cf_blocked(st, lh):
				return False, 'cloudflare', []
			toks = re.findall(r'name=["\']csrf_token["\'][^>]*value=["\']([^"\']+)["\']', lh, re.I)
			furl, st, html = _pt_req(opener, f"{base}/login.php", {'csrf_token': toks[-1] if toks else '', 'username': login, 'password': secret}, referer=f"{base}/login.php", origin=base)
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if 'login.php' in furl:
				return False, 'login_failed', []
			furl, st, html = _pt_req(opener, f"{base}/torrents.php?search={q_enc}")
			if _pt_cf_blocked(st, html):
				return False, 'cloudflare', []
			if st != 200 or 'login.php' in furl:
				return False, f'http_{st}', []
			out = []
			for row in re.findall(r'<tr[^>]*>([\s\S]*?)</tr>', html, re.I):
				dm = re.search(r'href="(download\.php\?id=\d+)"', row, re.I)
				nm = re.search(r'class="ra-torrent-title"\s+href="(torrent\.php\?id=\d+)"[^>]*>([^<]+)</a>', row, re.I)
				if not dm or not nm:
					continue
				tds = re.findall(r'<td[^>]*>([\s\S]*?)</td>', row, re.I)
				sz = _pt_parse_size(re.sub(r'<[^>]+>', ' ', tds[3])) if len(tds) > 3 else -1
				sd = re.search(r'(\d+)', re.sub(r'<[^>]+>', '', tds[4])) if len(tds) > 4 else None
				ld = re.search(r'(\d+)', re.sub(r'<[^>]+>', '', tds[5])) if len(tds) > 5 else None
				dl_raw = urllib.parse.urljoin(base + '/', _pt_unesc(dm.group(1)))
				out.append({
					'name': _pt_unesc(nm.group(2)),
					'magnet': _pt_make_dl_link(code, dl_raw),
					'size': sz,
					'seeds': int(sd.group(1)) if sd else 0,
					'peers': int(ld.group(1)) if ld else 0,
					'desc_link': urllib.parse.urljoin(base + '/', _pt_unesc(nm.group(1))),
					'engine_url': base,
				})
				if len(out) >= limit:
					break
			return True, '', out

		return False, 'unsupported_tracker', []
	except Exception as e:
		return False, str(e)[:64], []

def _pt_download_user(code, raw_url):
	key = _api_key()
	if not key:
		return None
	bundle = _pt_post_json('/creds/bundle', {'key': key}, timeout=10)
	if not bundle or not bundle.get('ok'):
		return None
	target = None
	for it in bundle.get('items', []):
		if int(it.get('code') or 0) == int(code):
			target = it
			break
	if not target:
		return None
	slug = str(target.get('slug') or '')
	base = str(target.get('url') or '').rstrip('/')
	try:
		th = (_up(raw_url).hostname or '').strip().lower()
		bh = (_up(base).hostname or '').strip().lower()
		if not th or th != bh:
			return None
	except Exception:
		return None
	login = str(target.get('login') or '')
	secret = str(target.get('secret') or '')
	opener = _pt_opener()
	if slug == 'ztracker':
		_pt_req(opener, f"{base}/login.php", encoding='iso-8859-2')
		_pt_req(opener, f"{base}/takelogin.php", {'username': login, 'password': secret, 'logintype': 'yes'}, referer=f"{base}/login.php", encoding='iso-8859-2')
	elif slug == 'deildu':
		_, _, lh = _pt_req(opener, f"{base}/login.php")
		tm = re.search(r'name="form_token"\s+value="([^"]+)"', lh)
		_pt_req(opener, f"{base}/takelogin.php", {'form_token': tm.group(1) if tm else '', 'returnto': '', 'username': login, 'password': secret}, referer=f"{base}/login.php", origin=base)
	elif slug == 'bootytape':
		_pt_req(opener, f"{base}/login.php")
		_pt_req(opener, f"{base}/login.php", {'take_login': '1', 'username': login, 'password': secret}, referer=f"{base}/login.php")
	elif slug == 'bluetorrents':
		_pt_req(opener, f"{base}/login")
		_pt_req(opener, f"{base}/login", {'username': login, 'password': secret, 'remember': 'on'}, referer=f"{base}/login", origin=base)
	elif slug == 'majomparade':
		_pt_req(opener, f"{base}/login/")
		_pt_req(opener, f"{base}/login/do", {'url': '', 'username': login, 'password': secret}, referer=f"{base}/login/", origin=base)
	elif slug == 'redangel':
		_, _, lh = _pt_req(opener, f"{base}/login.php")
		toks = re.findall(r'name=["\']csrf_token["\'][^>]*value=["\']([^"\']+)["\']', lh, re.I)
		_pt_req(opener, f"{base}/login.php", {'csrf_token': toks[-1] if toks else '', 'username': login, 'password': secret}, referer=f"{base}/login.php", origin=base)
	else:
		return None
	req = urllib.request.Request(raw_url, headers={'User-Agent': _UA, 'Referer': base + '/'})
	resp = opener.open(req, timeout=15)
	raw = _read_cap(resp, 5 * 1024 * 1024)
	if raw and len(raw) > 20 and raw[:1] == b'd':
		return raw
	return None

def _pt_count_cached():
	p = os.path.join(_PKG_DIR, 'pt.count')
	try:
		if os.path.isfile(p) and (time.time() - os.path.getmtime(p)) < 3600:
			with open(p, encoding='utf-8') as f:
				n = int(f.read().strip() or '0')
				if n >= 0:
					return n
	except Exception:
		pass
	try:
		raw = retrieve_url(f"{_AIO_BASE}/pt/meta", timeout=4, retries=0)
		j = json.loads(raw) if raw else None
		if isinstance(j, dict) and j.get('ok'):
			n = int(j.get('count') or 0)
			try:
				with open(p, 'w', encoding='utf-8') as f:
					f.write(str(n))
			except Exception:
				pass
			return n
	except Exception:
		pass
	return 0

def _pt_handle_command(cmd_arg):
	guide = _pt_guide_url()
	key = _api_key()
	arg = str(cmd_arg or '').strip()
	if not arg:
		j = _pt_post_json('/creds/list', {'key': key}, timeout=10)
		if not j or not j.get('ok'):
			_emit_sys(f'! Private trackers list unavailable. Guide: {guide}', engine_url='! Private', desc_link=guide, pub_date=9999999996)
			return
		guide = _clean_str(j.get('guide') or guide, 300) or guide
		items = j.get('trackers') or []
		_emit_sys(f'! Private trackers ({len(items)}) — use /L=CODE,login,password or /L=CODE,clear | Guide: {guide}', engine_url='! Private', desc_link=guide, pub_date=9999999997)
		if j.get('key_err'):
			_emit_sys(f'! {j.get("key_err")}', engine_url='! Key', desc_link=_key_site_fast(), pub_date=9999999996)
		for idx, tr in enumerate(items):
			mode = tr.get('mode') or 'none'
			if mode == 'personal':
				st = f"personal ({tr.get('user_login') or 'saved'})"
			elif mode == 'default':
				st = "default account"
			else:
				st = "no account (set /L=CODE,login,pass)"
			_emit_sys(f"! [{tr.get('code')}] {tr.get('name')} ({tr.get('url')}) — {st}", engine_url='! Private', desc_link=str(tr.get('url') or guide), pub_date=9999999995 - idx)
		return

	parts = arg.split(',', 2)
	code_s = parts[0].strip()
	if not code_s.isdigit():
		_emit_sys(f'! Format: /L=CODE,login,password or /L=CODE,clear | Guide: {guide}', engine_url='! Private', desc_link=guide, pub_date=9999999996)
		return
	if len(parts) == 2 and parts[1].strip().lower() == 'clear':
		payload = {'key': key, 'code': int(code_s), 'clear': True}
	elif len(parts) == 3:
		payload = {'key': key, 'code': int(code_s), 'login': parts[1].strip(), 'password': parts[2]}
	else:
		_emit_sys(f'! Format: /L=CODE,login,password or /L=CODE,clear | Guide: {guide}', engine_url='! Private', desc_link=guide, pub_date=9999999996)
		return
	j = _pt_post_json('/creds/set', payload, timeout=10)
	if not j:
		_emit_sys(f'! Server error while saving credentials. Guide: {guide}', engine_url='! Private', desc_link=guide, pub_date=9999999996)
		return
	msg = _clean_str(j.get('msg') or ('Saved.' if j.get('ok') else 'Failed.'), 400)
	lnk = _clean_str(j.get('guide') or j.get('url') or guide, 300) or guide
	_emit_sys(f'! {msg}', engine_url='! Private', desc_link=lnk, pub_date=9999999996)

def _pt_search_all(query, limit=15):
	guide = _pt_guide_url()
	key = _api_key()
	user_items = []
	if key:
		bundle = _pt_post_json('/creds/bundle', {'key': key}, timeout=10)
		if bundle and bundle.get('ok'):
			user_items = bundle.get('items') or []
	skip_codes = [int(it.get('code') or 0) for it in user_items if it.get('code')]
	got = 0
	errs = []

	if user_items:
		u_box = []
		u_lock = threading.Lock()
		def _run_one(it):
			ok, err, rows = _pt_run_user_tracker(it, query, limit)
			with u_lock:
				u_box.append((it, ok, err, rows))
		ts = [threading.Thread(target=_run_one, args=(it,), daemon=True) for it in user_items]
		for t in ts:
			t.start()
		dl = time.time() + 18
		for t in ts:
			left = dl - time.time()
			if left <= 0:
				break
			t.join(timeout=left)
		for it, ok, err, rows in u_box:
			if not ok:
				errs.append((it.get('code'), it.get('name'), it.get('url'), err or 'failed', True))
			else:
				for row in rows:
					vi = _pt_valid_item(row)
					if vi:
						pp(*vi)
						got += 1

	srv = _pt_post_json('/pt/search', {'key': key, 'q': query, 'skip_codes': skip_codes, 'limit': limit}, timeout=20)
	if srv and srv.get('ok'):
		guide = _clean_str(srv.get('guide') or guide, 300) or guide
		for row in srv.get('results') or []:
			vi = _pt_valid_item(row)
			if vi:
				pp(*vi)
				got += 1
		for er in srv.get('errors') or []:
			errs.append((er.get('code'), er.get('name'), er.get('url'), er.get('err') or 'failed', False))

	for idx, (code, name, url, err, is_user) in enumerate(errs):
		if is_user:
			msg = f'! Private [{code}] {name}: personal login error ({err}). Check /L={code},login,pass — {guide}'
		else:
			msg = f'! Private [{code}] {name}: server access error ({err}). Add your account: /L={code},login,pass — {guide}'
		_emit_sys(msg, engine_url=str(url or '! Private'), desc_link=guide, pub_date=9999999990 - idx)

_SITE_URLS = []

def _site_url_get(idx, fallback=''):
	for item in _SITE_URLS:
		if isinstance(item, tuple) and len(item) >= 2 and item[1] == idx:
			return item[0]
	return fallback

class UniversalEngine:
	url = ''
	def __init__(self, site, num):
		self.site = site
		self.num = num
		self.url = site.get('site', '')
		self._url_idx = num
		self._tls_insecure = bool(site.get('tls_insecure'))
		self._warn_tag = ''
		if str(self.url or '').lower().startswith('http://'):
			self._warn_tag = ' [HTTP]'
		elif self._tls_insecure or (isinstance(site.get('detail'), dict) and site['detail'].get('tls_insecure')):
			self._warn_tag = ' [no-TLS]'
		self.nick = 'U_' + site.get('key', f"u{num}")
		self.title = site.get('name', self.nick)
		self.slow = bool(site.get('slow'))
		ls = site.get('list')
		if not isinstance(ls, dict):
			ls = {}
		rows = ls.get('rows', r'(?!)')
		self._norows = 'rows' not in ls
		if not isinstance(rows, list):
			rows = [rows]
		self._res = []
		for r in rows:
			try:
				self._res.append(re.compile(r, re.S))
			except Exception as e:
				pass

		if not self._res:
			raise ValueError('no rows')
		self._re = self._res[0]
		try:
			self._lim = int(site.get('max_results', 0) or 0)
		except:
			self._lim = 0
		_SITE_URLS.append((self.url, num))
	def _emit(self, link, name, size, seeds, leech, desc_link='', pd=0):
		nm = str(name or '')
		if self._warn_tag and nm and not nm.endswith(self._warn_tag):
			nm += self._warn_tag
		pp(link, nm, size, seeds, leech, _site_url_get(self._url_idx, self.url), desc_link, pd)
	def _over(self):
		lim = self._lim if self._lim and self._lim < _NLIMIT else _NLIMIT
		with _clock:
			st = _cst.get(self.nick)
			return bool(st and st.get('raw', 0) >= lim)
	def search(self, what, cat='all'):
		_te.name = self.nick
		try:
			self._rseen = set()
			self._tls_insecure = bool(self.site.get('tls_insecure'))
			srcs = [self.site]
			if isinstance(self.site.get('second_source', ''), dict):
				srcs.append(self.site['second_source'])
			total = 0
			for src in srcs:
				if src is not self.site:
					if src.get('if_empty') and total > 0:
						break
					try:
						need = int(src.get('if_fewer_than', 0) or 0)
					except:
						need = 0
					if need > 0 and total >= need:
						break
				bases = src.get('mirrors', '')
				if not isinstance(bases, list) or not bases:
					bases = [self.url]
				st = 0
				for base in bases:
					st += self._run(what, base, src)
					if st > 0:
						break
				total += st
			if total == 0 and isinstance(self.site.get('fallback'), dict):
				total += self._run(what, self.url, self.site['fallback'])

		except Exception as e:
			pass

	def _site_hosts(self, spec, base):
		ahosts = []
		urls = [self.url, spec.get('site', ''), base]
		if isinstance(spec.get('mirrors'), list):
			urls.extend(spec['mirrors'])
		pg = spec.get('pages') if isinstance(spec.get('pages'), dict) else {}
		for u in (spec.get('search', ''), pg.get('first_page', ''), (spec.get('followup') or {}).get('url', '') if isinstance(spec.get('followup'), dict) else ''):
			if isinstance(u, str) and u.startswith('http'):
				urls.append(u)
		for hu in urls:
			try:
				hn = (_up(hu).hostname or '').strip().lower().rstrip('.')
				if not hn or '{' in hn or '}' in hn:
					continue
				if hn not in ahosts:
					ahosts.append(hn)
				if hn.startswith('www.') and '.' in hn[4:] and hn[4:] not in ahosts:
					ahosts.append(hn[4:])
			except Exception:
				pass
		hp = spec.get('host_pattern') or self.site.get('host_pattern')
		if isinstance(hp, str) and hp.strip():
			pats = [hp.strip()]
		elif isinstance(hp, list):
			pats = [str(x).strip() for x in hp if isinstance(x, str) and x.strip()]
		else:
			pats = []
		for pat in pats:
			try:
				ahosts.append(re.compile(pat, re.I))
			except Exception as e:
				pass

		return ahosts
	def _run(self, what, base, spec):
		site = spec
		ctx = {'mirror': base, 'site': spec.get('site', self.url)}
		pbase = spec.get('site', self.url)
		ahosts = self._site_hosts(site, base)
		try:
			q = quote(what)
			pg = site.get('pages', {})
			mode = pg.get('mode', 'none')
			try:
				page = int(pg.get('start', 1))
			except:
				page = 1
			start = page
			try:
				pstep = int(pg.get('step', 1) or 1)
			except:
				pstep = 1
			try:
				maxp = int(pg.get('max_pages', 50) or 50)
			except:
				maxp = 50
			try:
				stop_empty = int(pg.get('stop_after_empty', 1) or 1)
			except:
				stop_empty = 1
			try:
				min_found = int(pg.get('min_found', 1) or 1)
			except:
				min_found = 1
			try:
				tout = int(site.get('timeout', 15) or 15)
			except:
				tout = 15
			try:
				delay = float(site.get('delay', 0) or 0)
			except:
				delay = 0
			fspec = site.get('fields', {})
			dspec = fspec.get('date', {})
			lspec = site.get('list', {})
			kind = lspec.get('kind', 'table')
			need = lspec.get('must_contain', '')
			cellpat = lspec.get('cell', '')
			hdrs = site.get('headers', '')
			if not isinstance(hdrs, dict):
				hdrs = {}
			try:
				for ck, cv in (site.get('cookies', '') or {}).items():
					hdrs['Cookie'] = ((hdrs.get('Cookie', '') + '; ') if hdrs.get('Cookie', '') else '') + str(ck) + '=' + str(cv)
			except:
				pass
			if not hdrs:
				hdrs = None
			try:
				enc = site.get('encoding', '') or 'utf-8'
			except:
				enc = 'utf-8'
			post = None
			try:
				pj = site.get('post_json', '')
				pf = site.get('post', '')
				if isinstance(pj, dict) and pj:
					pj2 = {}
					for k, v in pj.items():
						try:
							pj2[k] = _uaio_url(str(v), q, page, ctx) if isinstance(v, str) else v
						except:
							pj2[k] = v
						if isinstance(v, str) and v.strip() in ('{page}', '{p}') and str(pj2[k]).isdigit():
							pj2[k] = int(pj2[k])
					post = json.dumps(pj2).encode('utf-8')
					hdrs = dict(hdrs) if isinstance(hdrs, dict) else {}
					hdrs.setdefault('Content-Type', 'application/json')
				elif isinstance(pf, dict) and pf:
					try:
						pf2 = {}
						for k, v in pf.items():
							try:
								pf2[k] = _uaio_url(str(v), q, page, ctx) if isinstance(v, str) else v
							except:
								pf2[k] = v
						post = '&'.join(quote(str(k), safe='') + '=' + quote(str(v), safe='') for k, v in pf2.items()).encode('utf-8')
					except:
						post = None
					if post is not None:
						hdrs = dict(hdrs) if isinstance(hdrs, dict) else {}
						hdrs.setdefault('Content-Type', 'application/x-www-form-urlencoded')
			except:
				post = None
			opener = None
			sess = site.get('session', '')
			insec = bool(site.get('tls_insecure') or getattr(self, '_tls_insecure', False))
			if sess or site.get('prepare'):
				try:
					opener = _new_opener(insec, allow_hosts=ahosts or None)
				except:
					opener = None
			if isinstance(site.get('prepare'), list):
				ph = ''
				for step in site['prepare']:
					if not isinstance(step, dict):
						continue
					if step.get('fetch'):
						try:
							ou = _uaio_url(step['fetch'], q, page, ctx)
							if ou.startswith('/'):
								ou = base + ou
							elif not ou.startswith('http'):
								ou = base + ou
							if not _safe_url(ou, allow_hosts=ahosts or None):
								ph = ''
								continue
							ph = _sget(opener, ou, allow_hosts=ahosts or None) or ''
						except:
							ph = ''
					tk = step.get('token')
					if isinstance(tk, dict):
						try:
							tm = re.search(tk.get('pattern', ''), ph or '')
						except:
							tm = None
						if tm:
							try:
								ctx[tk.get('save_as', 'token')] = tm.group('v')
							except:
								try:
									ctx[tk.get('save_as', 'token')] = tm.group(1)
								except:
									pass
			collecting = isinstance(site.get('detail'), dict) or isinstance(site.get('resolve'), dict) or isinstance(site.get('followup'), dict)
			submode = isinstance(site.get('followup'), dict)
			items = []
			idu = {}
			visited = set()
			next_url = ''
			prev_url = None
			n = 0
			idle = 0
			try:
				rseen = self._rseen
			except:
				rseen = set()
				self._rseen = rseen
			if site.get('seen_scope') == 'run':
				seen = rseen
			else:
				seen = set()
			while True:
				if _n_over() or self._over():
					break
				if collecting and len(items) >= _NLIMIT:
					break
				if next_url:
					u = next_url
					next_url = ''
				elif mode == 'counter' and page == start and pg.get('first_page'):
					u = _uaio_url(pg['first_page'], q, page, ctx)
				else:
					u = _uaio_url(site['search'], q, page, ctx)
				if u.startswith('/'):
					u = base + u
				elif not u.startswith('http'):
					u = base + u
				uk = u if post is None else (u, page, post)
				if uk in visited:
					break
				visited.add(uk)
				ref = None
				if sess == 'previous':
					ref = prev_url
				elif sess == 'site':
					ref = base
				try:
					fout = {}
					if opener is not None and post is None:
						html = _sget(opener, u, referer=ref, allow_hosts=ahosts or None, final_out=fout)
					elif retrieve_url is _ORIG_RETRIEVE_URL or 'final_out' in getattr(getattr(retrieve_url, '__code__', None), 'co_varnames', ()):
						html = retrieve_url(u, headers=hdrs, timeout=tout, post=post, enc=enc, tls_insecure=insec, allow_hosts=ahosts or None, final_out=fout)
					else:
						html = retrieve_url(u, headers=hdrs, timeout=tout, post=post, enc=enc, tls_insecure=insec, allow_hosts=ahosts or None)
				except:
					break
				fu_final = fout.get('url', '')
				if fu_final:
					try:
						pf = _up(fu_final)
						pu0 = _up(base)
						if pf.scheme.lower() in ('http', 'https') and pf.netloc and pf.netloc.lower() != pu0.netloc.lower():
							new_origin = f"{pf.scheme}://{pf.netloc}"
							new_base = (new_origin + '/') if str(base).endswith('/') else new_origin
							new_pbase = (new_origin + '/') if str(pbase).endswith('/') else new_origin
							hn = (pf.hostname or '').strip().lower().rstrip('.')
							if hn and hn not in ahosts:
								ahosts.append(hn)
							base = new_base
							pbase = new_pbase
							ctx['mirror'] = base
							ctx['site'] = pbase
					except Exception:
						pass
				prev_url = fu_final or u
				if not html:
					break
				if site.get('follow_frame') and len(html) < 8192 and '<frameset' in html.lower():
					fm = re.search(r'<frame\b[^>]*\bsrc=["\']([^"\']+)["\']', html, re.I)
					if fm:
						fu = unescape(fm.group(1)).strip()
						if fu.startswith('//'):
							fu = (_up(u).scheme or 'http') + ':' + fu
						elif fu.startswith('/'):
							fu = base.rstrip('/') + fu
						elif not fu.startswith('http'):
							fu = base + fu
						fahosts = list(ahosts)
						if isinstance(site.get('frame_hosts'), list) and site['frame_hosts']:
							for fh in site['frame_hosts']:
								fhs = str(fh or '').strip().lower().rstrip('.')
								if fhs and fhs not in fahosts:
									fahosts.append(fhs)
						else:
							fhs = (_up(fu).hostname or '').strip().lower().rstrip('.')
							if fhs and fhs not in fahosts:
								fahosts.append(fhs)
						if _safe_url(fu, allow_hosts=fahosts or None):
							try:
								html = retrieve_url(fu, headers=hdrs, timeout=tout, enc=enc, tls_insecure=insec, allow_hosts=fahosts or None)
								prev_url = fu
							except:
								html = ''
							if not html:
								break
				found = 0
				precount = len(items)
				if kind == 'cells':
					try:
						tm = re.search(lspec.get('table', ''), html, re.DOTALL)
					except:
						tm = None
					body = tm.group(1) if tm else ''
					try:
						rows = re.findall(lspec.get('row', '<tr[^>]*>(.*?)</tr>'), body, re.DOTALL)
					except:
						rows = []
					try:
						minc = int(lspec.get('min_cells', 0) or 0)
					except:
						minc = 0
					cpat = lspec.get('cell', '<td[^>]*>(.*?)</td>')
					for row in rows:
						if _n_over() or self._over():
							break
						cells = _uaio_cells(row, cpat)
						if len(cells) < minc:
							continue
						link = _uaio_field(None, fspec.get('link', ''), pbase, row, '', ctx)
						card0 = _uaio_field(None, fspec.get('details', ''), pbase, row, '', ctx)
						if not (link or card0):
							continue
						nm = _uaio_cell_val(cells, fspec.get('name', ''))
						if not nm and fspec.get('query_as_name'):
							nm = what
						pd = _uaio_pdates(lambda a: _uaio_cell_val(cells, a), dspec) if isinstance(dspec, dict) else 0
						card = card0
						if collecting:
							url = card or link
							skip = False
							for k in fspec.get('skip_if_empty', ''):
								if k == 'name' and not nm:
									skip = True
								elif k == 'url' and not url:
									skip = True
							if url and not skip and url not in idu:
								idu[url] = 1
								items.append({'url': url, 'name': nm,
									'size': _uaio_cell_val(cells, fspec.get('size', '')),
									'seeds': _uaio_cell_val(cells, fspec.get('seeds', '')),
									'leech': _uaio_cell_val(cells, fspec.get('leech', '')),
									'card': card, 'pd': pd})
								found += 1
						else:
							skip = False
							for k in fspec.get('skip_if_empty', ''):
								if k == 'name' and not nm:
									skip = True
								elif k == 'url' and not (link or card):
									skip = True
							if skip:
								continue
							self._emit(link, nm,
								_uaio_cell_val(cells, fspec.get('size', '')),
								_uaio_cell_val(cells, fspec.get('seeds', '')),
								_uaio_cell_val(cells, fspec.get('leech', '')),
								card, pd)
							found += 1
							n += 1
				elif kind == 'json':
					try:
						doc = json.loads(html)
					except:
						break
					for key, item in _uaio_jrows(doc, lspec):
						if _n_over() or self._over():
							break
						if not isinstance(item, dict):
							continue
						jctx = {'key': key, 'mirror': base, 'site': pbase}
						pas = lspec.get('parent_fields', '')
						if isinstance(pas, dict):
							for pk, pv in pas.items():
								try:
									jctx[pk] = _uaio_jval(item, pv, jctx, item, pbase)
								except:
									jctx[pk] = ''
						sub = lspec.get('nested', '')
						subs = _uaio_jpath(item, sub) if sub else [item]
						if not isinstance(subs, list):
							subs = []
						skeq = lspec.get('skip', '')
						for s in subs:
							if _n_over() or self._over():
								break
							if not isinstance(s, dict):
								continue
							if isinstance(skeq, dict) and skeq.get('eq', '') != '' and str(_uaio_jpath(s, skeq.get('path', ''))) == str(skeq.get('eq', '')):
								continue
							skipped = False
							for stpl in _uaio_aslist(lspec.get('skip_if_seen', '')):
								try:
									tpl = stpl.get('template', '') if isinstance(stpl, dict) else stpl
									sk = _uaio_tpl(tpl, jctx, s, item)
								except:
									sk = ''
								if sk and sk in rseen:
									skipped = True
									break
							if skipped:
								continue
							g = _uaio_jemit(fspec, dspec, item, s, jctx, pbase, not submode)
							if not g:
								continue
							for stpl in _uaio_aslist(lspec.get('remember_as', '')):
								try:
									tpl = stpl.get('template', '') if isinstance(stpl, dict) else stpl
									sk = _uaio_tpl(tpl, jctx, s, item)
								except:
									sk = ''
								if sk:
									rseen.add(sk)
									break
							if collecting:
								url = g['link'] or g['card']
								ikey = url or ('ref:' + str(key))
								if (url or submode) and ikey not in idu:
									idu[ikey] = 1
									it = {'url': url, 'name': g['name'], 'size': g['size'], 'seeds': g['seeds'], 'leech': g['leech'], 'card': g['card'], 'pd': g['pd']}
									if submode:
										it['_raw'] = s
									items.append(it)
									found += 1
							else:
								self._emit(g['link'], g['name'], g['size'], g['seeds'], g['leech'],
									g['card'], g['pd'])
								found += 1
								n += 1
				else:
					if kind == 'split':
						if lspec.get('table'):
							try:
								tm = re.search(lspec['table'], html, re.DOTALL)
							except:
								tm = None
							html = tm.group(1) if tm else ''
						try:
							parts = re.findall(lspec.get('split', ''), html, re.DOTALL)
						except:
							parts = []
						prows = [p if isinstance(p, str) else (p[0] if p else '') for p in parts]
					else:
						prows = [html]
					seenpat = lspec.get('seen_pattern', '')
					for part in prows:
						if not part:
							continue
						if need and need not in part:
							continue
						if seenpat:
							try:
								sm = re.search(seenpat, part)
							except:
								sm = None
							try:
								sk = sm.group(1) if sm else ''
							except:
								sk = ''
							if not sk or sk in seen:
								continue
							seen.add(sk)
						_lrows = lspec.get('rows', r'(?!)')
						_lnorows = 'rows' not in lspec
						if not isinstance(_lrows, list):
							_lrows = [_lrows]
						_lres = []
						for _r in _lrows:
							try:
								_lres.append(re.compile(_r, re.S))
							except:
								pass
						_lre = _lres[0] if _lres else re.compile(r'(?!)')
						if kind == 'split' and _lnorows:
							ms = [None]
						elif kind == 'split' or isinstance(lspec.get('rows', ''), list):
							ms = []
							for rx in _lres:
								try:
									ms = list(rx.finditer(part))
								except:
									ms = []
								if ms:
									break
						else:
							try:
								ms = list(_lre.finditer(part))
							except:
								ms = []
						for m in ms:
							if _n_over() or self._over():
								break
							link = _uaio_field(m, fspec.get('link', ''), pbase, part, cellpat, ctx)
							card0 = _uaio_field(m, fspec.get('details', ''), pbase, part, cellpat, ctx)
							if not (link or card0):
								continue
							nm = _uaio_field(m, fspec.get('name', ''), pbase, part, cellpat, ctx)
							if not nm and fspec.get('query_as_name'):
								nm = what
							if not nm and _uaio_allow_dn(fspec.get('name', '')) and link:
								nm = _uaio_dnn(link, False)
							pd = _uaio_pdates(lambda a: _uaio_field(m, a, pbase, part, cellpat, ctx), dspec) if isinstance(dspec, dict) else 0
							card = card0
							if collecting:
								url = link or card
								skip = False
								for k in fspec.get('skip_if_empty', ''):
									if k == 'name' and not nm:
										skip = True
									elif k == 'url' and not url:
										skip = True
								if url and not skip and url not in idu:
									idu[url] = 1
									items.append({'url': url, 'name': nm,
										'size': _uaio_field(m, fspec.get('size', ''), pbase, part, cellpat, ctx),
										'seeds': _uaio_field(m, fspec.get('seeds', ''), pbase, part, cellpat, ctx),
										'leech': _uaio_field(m, fspec.get('leech', ''), pbase, part, cellpat, ctx),
										'card': card, 'pd': pd})
									found += 1
							else:
								skip = False
								for k in fspec.get('skip_if_empty', ''):
									if k == 'name' and not nm:
										skip = True
									elif k == 'url' and not (link or card):
										skip = True
								if skip:
									continue
								self._emit(link, nm,
									_uaio_field(m, fspec.get('size', ''), pbase, part, cellpat, ctx),
									_uaio_field(m, fspec.get('seeds', ''), pbase, part, cellpat, ctx),
									_uaio_field(m, fspec.get('leech', ''), pbase, part, cellpat, ctx),
									card, pd)
								found += 1
								n += 1
				if found < min_found:
					idle += 1
				else:
					idle = 0
				if idle >= stop_empty:
					break
				if collecting and pg.get('stop_on_seen') and len(items) == precount:
					break
				if mode == 'none':
					break
				if mode == 'next':
					nx = pg.get('next', '')
					if not isinstance(nx, dict):
						nx = {'pattern': nx}
					try:
						nmx = re.search(nx.get('pattern', ''), html, re.DOTALL)
					except:
						nmx = None
					nu = ''
					if nmx:
						for gi in ('v', 1, 2, 3):
							try:
								nu = nmx.group(gi) or ''
							except:
								continue
							if nu:
								break
					if not nu:
						break
					nu = unescape(nu)
					if nu.startswith('/'):
						nu = base + nu
					if not _safe_url(nu, allow_hosts=ahosts or None):
						break
					next_url = nu
					if len(visited) >= maxp:
						break
				elif mode == 'counter':
					page += pstep
					if (page - start) // pstep >= maxp:
						break
				else:
					break
				if delay > 0:
					if not _uaio_sleep(delay):
						break
			if collecting:
				rs = site.get('resolve', '')
				if isinstance(rs, dict) and not site.get('detail'):
					n = self._resolve_emit(items, rs)
				elif isinstance(site.get('detail'), dict):
					n = self._details(items, site.get('detail', {}), pbase, ctx, ahosts)
				if isinstance(site.get('followup'), dict):
					n += self._subfetch(items, site.get('followup', {}), pbase, ctx, ahosts)
			return n
		except Exception as e:

			return 0

	def _resolve_emit(self, items, rs):
		try:
			pat = rs.get('url_pattern', '\\.torrent')
			hre = rs.get('hash_pattern', '')
			urls = []
			for it in items:
				u = it.get('url', '')
				try:
					hit = re.search(pat, u)
				except:
					hit = None
				if hit and u not in urls:
					urls.append(u)
			res = worker_resolve(urls) if urls else {}
			c = 0
			for it in items:
				if _n_over() or self._over():
					break
				u = it.get('url', '')
				h = ''
				if hre:
					try:
						hm = re.search(hre, u)
						h = hm.group(1).lower() if hm else ''
					except:
						h = ''
				if not h and isinstance(res, dict):
					h = res.get(u) or ''
				link = 'magnet:?xt=urn:btih:' + h + '&dn=' + quote(it.get('name', '')) if h else u
				self._emit(link, it.get('name', ''), it.get('size', '') or '-1', '?', '?',
					it.get('card', ''), it.get('pd', 0))
				c += 1
			return c
		except Exception as e:

			return 0
	def _subfetch(self, items, sub, pbase, ctx0, ahosts=None):
		try:
			dto = int(sub.get('timeout', 15) or 15)
		except:
			dto = 15
		seenf = sub.get('unique_on', '')
		sfs = sub.get('fields', {})
		sdd = sub.get('date', '')
		n = 0
		for it in items:
			if _n_over() or self._over():
				break
			c = dict(ctx0)
			raw = it.get('_raw', '')
			for src in (it, raw if isinstance(raw, dict) else {}):
				for k, v in src.items():
					if isinstance(v, (str, int)) and k not in c and not k.startswith('_'):
						c[k] = v
			tpl = sub.get('url', '')
			url = _uaio_rtpl(tpl, None, '', {}, c, raw if isinstance(raw, dict) else '')
			if url.startswith('/'):
				url = pbase + url
			if not _safe_url(url, allow_hosts=ahosts or None):
				continue
			try:
				body = retrieve_url(url, timeout=dto, tls_insecure=getattr(self, '_tls_insecure', False), allow_hosts=ahosts or None)
			except:
				continue
			if not body:
				continue
			try:
				doc = json.loads(body)
			except:
				continue
			das = sub.get('document_fields', '')
			if isinstance(das, dict):
				for dk, dv in das.items():
					try:
						c[dk] = _uaio_jval(doc, dv, c, doc, pbase)
					except:
						c[dk] = ''
			for key, s in _uaio_jrows(doc, sub):
				if _n_over() or self._over():
					break
				if not isinstance(s, dict):
					continue
				if seenf:
					try:
						hv = _uaio_jpath(s, seenf)
					except:
						hv = ''
					if hv and hv in self._rseen:
						continue
					if hv:
						self._rseen.add(hv)
				c['key'] = key
				g = _uaio_jemit(sfs, sdd, s, s, c, pbase)
				if not g:
					continue
				self._emit(g['link'], g['name'], g['size'], g['seeds'], g['leech'],
					g['card'], g['pd'])
				n += 1
		return n
	def _dmulti(self, it, stats, html, mr, pbase, ctx):
		try:
			mwin = int(mr.get('window', 2500) or 2500)
		except:
			mwin = 2500
		mfs = mr.get('fields', {})
		mdd = mr.get('date', '')
		try:
			mm = list(re.finditer(mr.get('rows', ''), html, re.DOTALL))
		except:
			mm = []
		for m in mm:
			if _n_over() or self._over():
				break
			seg = html[m.start():m.start() + mwin]
			c3 = dict(ctx)
			try:
				c3.update(m.groupdict())
			except:
				pass
			link = _uaio_field(m, mfs.get('link', ''), pbase, seg, '', c3)
			if not link:
				continue
			nm = _uaio_field(m, mfs.get('name', ''), pbase, seg, '', c3)
			if not nm:
				nm = it.get('name', '')
			sz = _uaio_field(m, mfs.get('size', ''), pbase, seg, '', c3) or '-1'
			se = _uaio_field(m, mfs.get('seeds', ''), pbase, seg, '', c3) or '?'
			le = _uaio_field(m, mfs.get('leech', ''), pbase, seg, '', c3) or '?'
			pd = _uaio_pdates(lambda a: _uaio_field(m, a, pbase, seg, '', c3), mdd) if isinstance(mdd, dict) else 0
			self._emit(link, nm, sz, se, le, it.get('url', ''), pd)
			stats['ok'] += 1
	def _details(self, items, ds, pbase, ctx, ahosts=None):
		if not items:
			return 0
		try:
			bs = int(ds.get('batch', 15) or 15)
		except:
			bs = 15
		try:
			dto = int(ds.get('timeout', 15) or 15)
		except:
			dto = 15
		try:
			dp = float(ds.get('batch_pause', 0) or 0)
		except:
			dp = 0
		self._ds = ds
		self._pb = pbase
		self._dctx = dict(ctx or {})
		self._dahosts = ahosts
		if ds.get('sequential'):
			stats = {'ok': 0, 'empty': 0, 'no_magnet': 0, 'error': 0}
			for it in items:
				if _n_over() or self._over():
					break
				self._ditem(it, stats)
		else:
			stats = _rd(items, self._ditem_cb, bs, dto, dp)

		with _clock:
			st = _cst.get(self.nick, {})
			return st.get('deduped', 0)
	def _ditem_cb(self, it, stats):
		self._ditem(it, stats)
	def _ditem(self, it, stats):
		ds = getattr(self, '_ds', {})
		pbase = getattr(self, '_pb', self.url)
		ctx = dict(getattr(self, '_dctx', {}))
		try:
			ctx['name'] = it.get('name', '')
			try:
				dto = int(ds.get('timeout', 15) or 15)
			except:
				dto = 15
			du = it.get('url', '')
			if not _safe_url(du, allow_hosts=getattr(self, '_dahosts', None) or None):
				stats['error'] += 1
				return
			html = retrieve_url(du, timeout=dto, tls_insecure=bool(ds.get('tls_insecure') or getattr(self, '_tls_insecure', False)), allow_hosts=getattr(self, '_dahosts', None) or None)
			if not html:
				stats['empty'] += 1
				return
			mr = ds.get('multi_rows', '')
			if isinstance(mr, dict):
				self._dmulti(it, stats, html, mr, pbase, ctx)
				return
			mg = ds.get('magnet', '')
			mags = []
			if isinstance(mg, dict):
				v = _uaio_field(None, mg, pbase, html, '', ctx)
				if v:
					mags = [v]
			else:
				if isinstance(mg, str):
					mg = [mg]
				for pat in mg:
					if not isinstance(pat, str) or not pat:
						continue
					try:
						for f in re.finditer(pat, html, re.DOTALL):
							try:
								g = f.group('v')
							except:
								try:
									g = f.group(1)
								except:
									g = f.group(0)
							if g and g not in mags:
								mags.append(g)
					except:
						pass
			if not mags:
				stats['no_magnet'] += 1
				return
			if not ds.get('multi'):
				mags = mags[:1]
			for mag in mags:
				if _n_over() or self._over():
					break
				magnet = unescape(mag)
				nm = _uaio_field(None, ds.get('name', ''), pbase, html, '', ctx)
				if not nm and _uaio_allow_dnn(ds.get('name', '')):
					nm = _uaio_dnn(magnet, True)
				if not nm and _uaio_allow_dn(ds.get('name', '')):
					nm = _uaio_dnn(magnet, False)
				if not nm:
					nm = it.get('name', '')
				sz = _uaio_field(None, ds.get('size', ''), pbase, html, '', ctx) or it.get('size', '') or '-1'
				se = _uaio_field(None, ds.get('seeds', ''), pbase, html, '', ctx) or it.get('seeds', '') or '?'
				le = _uaio_field(None, ds.get('leech', ''), pbase, html, '', ctx) or it.get('leech', '') or '?'
				dd = ds.get('date', '')
				pd = _uaio_pdates(lambda a: _uaio_field(None, a, pbase, html, '', ctx), dd) if isinstance(dd, dict) else 0
				if not pd:
					try:
						pd = int(it.get('pd', 0) or 0)
					except:
						pd = 0
				self._emit(magnet, nm, sz, se, le, it.get('url', ''), pd)
				stats['ok'] += 1
		except:
			stats['error'] += 1

_UAIO_FMT = 'aio/1'
_UAIO_ADC = 4
_UAIO_CFG_REV = 1798171344
_UAIO_CORE_REV = 1798204489
_UAIO_BLOB = 'Config.aio'
_UAIO_KEY = 'AiO_DHT.key'
_UAIO_PKG_URL = _INIT_PKG_URL or 'https://aio-worker2.workacc2026-oai.workers.dev'
_UAIO_GH_OWNER = 'OAI-Author'
_UAIO_GH_REPO = 'AiO'
_UAIO_GH_BRANCH = 'main'
_UAIO_GH_HOSTS = (
	'https://raw.githubusercontent.com/{o}/{r}/{b}',
	'https://cdn.jsdelivr.net/gh/{o}/{r}@{b}',
)

def _uaio_valid_cfg(raw):
	try:
		doc = json.loads(raw.decode('utf-8'))
	except Exception:
		return None
	if not isinstance(doc, dict) or doc.get('format') != _UAIO_FMT:
		return None
	try:
		dadc = int(doc.get('adc', 0) or 0)
	except Exception:
		dadc = 0
	sites = doc.get('sites')
	if dadc < 1 or dadc > _UAIO_ADC or not isinstance(sites, list) or not sites:
		return None
	return doc

def _uaio_cfg_sig_path():
	return os.path.join(_PKG_DIR, 'Config.aio.sig')

def _uaio_cfg_bak_path():
	return os.path.join(_PKG_DIR, 'Config.aio.bak')

def _uaio_cfg_bak_sig_path():
	return os.path.join(_PKG_DIR, 'Config.aio.bak.sig')

def _uaio_cfg_sig_read():
	try:
		with open(_uaio_cfg_sig_path(), encoding='utf-8') as f:
			return f.read().strip()
	except Exception:
		return ''

def _uaio_cfg_bak_sig_read():
	try:
		with open(_uaio_cfg_bak_sig_path(), encoding='utf-8') as f:
			return f.read().strip()
	except Exception:
		return ''

def _upd_off_path():
	return os.path.join(_PKG_DIR, 'upd.off')

def _perf_off_path():
	return os.path.join(_PKG_DIR, 'perfect.off')

def _perf_disabled():
	return os.path.isfile(_perf_off_path())

def _perf_set_off(off):
	p = _perf_off_path()
	try:
		if off:
			os.makedirs(_PKG_DIR, exist_ok=True)
			with open(p, 'w', encoding='utf-8') as f:
				f.write('1')
		elif os.path.isfile(p):
			os.remove(p)
		return True
	except Exception:
		return False

_PORNO_KEYS = frozenset((
	'd97', 'freejavtorrent', 'myporn', 'pornotorrent', 'pornrips',
	'pornxlab', 'rintor', 'sosulki', 'u3c3', 'xxxclub',
))
_ANIME_KEYS = frozenset((
	'acgrip', 'anibt', 'anidub', 'anilibria', 'animetosho', 'anirena',
	'bangumi', 'comicat', 'dmhy', 'ehentai', 'mikan', 'neko', 'nyaa',
	'shana', 'subs', 'sukebei', 'tokyotosho',
))

def _site_cat(site):
	c = str((site or {}).get('cat') or '').strip().lower()
	if c in ('porno', 'anime'):
		return c
	k = str((site or {}).get('key') or '').strip().lower()
	if k in _PORNO_KEYS:
		return 'porno'
	if k in _ANIME_KEYS:
		return 'anime'
	return ''

def _cat_off_path(cat):
	return os.path.join(_PKG_DIR, f'{cat}.off')

def _cat_disabled(cat):
	return os.path.isfile(_cat_off_path(cat))

def _cat_set_off(cat, off):
	p = _cat_off_path(cat)
	try:
		if off:
			os.makedirs(_PKG_DIR, exist_ok=True)
			with open(p, 'w', encoding='utf-8') as f:
				f.write('1')
		elif os.path.isfile(p):
			os.remove(p)
		return True
	except Exception:
		return False

def _upd_avail_path():
	return os.path.join(_PKG_DIR, 'upd.avail')

def _upd_skip_path():
	return os.path.join(_PKG_DIR, 'upd.skip')

def _upd_disabled():
	return os.path.isfile(_upd_off_path())

def _upd_avail():
	return _upd_avail_active() is not None

def _upd_skip_read():
	try:
		with open(_upd_skip_path(), encoding='utf-8') as f:
			d = json.load(f)
		return d if isinstance(d, dict) else {}
	except Exception:
		return {}

def _upd_skip_write(info):
	p = _upd_skip_path()
	tmp = p + '.new'
	try:
		os.makedirs(_PKG_DIR, exist_ok=True)
		with open(tmp, 'w', encoding='utf-8') as f:
			json.dump({
				'loader_rev': int((info or {}).get('loader_rev', 0) or 0),
				'core_rev': int((info or {}).get('core_rev', 0) or 0),
				'cfg_rev': int((info or {}).get('cfg_rev', 0) or 0),
			}, f)
		os.replace(tmp, p)
		_upd_avail_set(False)
	except Exception:
		try:
			os.remove(tmp)
		except Exception:
			pass

def _upd_skip_clear():
	try:
		p = _upd_skip_path()
		if os.path.isfile(p):
			os.remove(p)
	except Exception:
		pass

def _is_upd_skipped(info, skip=None):
	if not isinstance(info, dict):
		return False
	if skip is None:
		skip = _upd_skip_read()
	if not skip:
		return False
	try:
		il = int(info.get('loader_rev', 0) or 0)
		ic = int(info.get('core_rev', 0) or 0)
		ig = int(info.get('cfg_rev', 0) or 0)
		sl = int(skip.get('loader_rev', 0) or 0)
		sc = int(skip.get('core_rev', 0) or 0)
		sg = int(skip.get('cfg_rev', 0) or 0)
	except Exception:
		return False
	if il <= 0 and ic <= 0 and ig <= 0:
		return False
	return il <= sl and ic <= sc and ig <= sg

def _upd_avail_active():
	p = _upd_avail_path()
	try:
		if not os.path.isfile(p):
			return None
		with open(p, encoding='utf-8') as f:
			info = json.load(f)
		if not isinstance(info, dict):
			return None
	except Exception:
		return None
	try:
		rl = int(info.get('loader_rev', 0) or 0)
		rc = int(info.get('core_rev', 0) or 0)
		rg = int(info.get('cfg_rev', 0) or 0)
	except Exception:
		return None
	has_newer = (rl > _local_loader_rev()) or (rc > _local_core_rev()) or (rg > _local_cfg_rev())
	if not has_newer:
		_upd_avail_set(False)
		return None
	if _is_upd_skipped(info):
		_upd_avail_set(False)
		return None
	return info

def _upd_avail_set(has_upd, info=None):
	p = _upd_avail_path()
	tmp = p + '.new'
	try:
		if has_upd:
			if _is_upd_skipped(info):
				if os.path.isfile(p):
					os.remove(p)
				return
			os.makedirs(_PKG_DIR, exist_ok=True)
			with open(tmp, 'w', encoding='utf-8') as f:
				json.dump(info or {'avail': 1}, f)
			os.replace(tmp, p)
		elif os.path.isfile(p):
			os.remove(p)
	except Exception:
		try:
			os.remove(tmp)
		except Exception:
			pass

def _upd_set_off(off):
	p = _upd_off_path()
	try:
		if off:
			os.makedirs(_PKG_DIR, exist_ok=True)
			with open(p, 'w', encoding='utf-8') as f:
				f.write('1\n')
			_upd_avail_set(False)
		else:
			if os.path.isfile(p):
				os.remove(p)
			_upd_avail_set(False)
		return True
	except Exception:
		return False

def _local_loader_rev():
	lrev = 0
	try:
		lp = os.path.join(_AIO_DIR, 'aio.py')
		with open(lp, 'rb') as f:
			mrev = re.search(r'^_AIO_LOADER_REV\s*=\s*(\d+)', f.read().decode('utf-8', errors='ignore'), re.M)
			if mrev:
				lrev = int(mrev.group(1))
	except Exception:
		pass
	try:
		with open(os.path.join(_PKG_DIR, 'loader.meta'), encoding='utf-8') as f:
			lrev = max(lrev, int(json.load(f).get('rev', 0) or 0))
	except Exception:
		pass
	return lrev

def _local_core_rev():
	try:
		r = int(_core_meta_read().get('rev', 0) or 0)
	except Exception:
		r = 0
	return max(_UAIO_CORE_REV, r)

def _local_cfg_rev():
	try:
		with open(os.path.join(_AIO_DIR, _UAIO_BLOB), 'rb') as f:
			raw = f.read()
		if not _verify_sig(raw, _uaio_cfg_sig_read()):
			return 0
		return int(json.loads(raw.decode('utf-8')).get('rev', 0) or 0)
	except Exception:
		return 0

def _valid_manifest(m):
	if not isinstance(m, dict) or m.get('format') != 'aio-pkg/1':
		return False
	if not _verify_sig(_canon_manifest(m), m.get('sig', '')):
		return False
	try:
		if 'loader_rev' in m:
			rl = int(m.get('loader_rev', 0) or 0)
			ll = _local_loader_rev()
			if rl < 1 or (ll > 0 and rl < ll):
				return False
			lsha = str(m.get('loader_sha', '') or '').lower()
			lsig = str(m.get('loader_sig', '') or '').strip()
			if not re.fullmatch(r'[0-9a-f]{64}', lsha) or not lsig:
				return False
		rc = int(m.get('core_rev', 0) or 0)
		if rc < _local_core_rev():
			return False
		csha = str(m.get('core_sha', '') or '').lower()
		csig = str(m.get('core_sig', '') or '').strip()
		if not re.fullmatch(r'[0-9a-f]{64}', csha) or not csig:
			return False
		rcfg = int(m.get('cfg_rev', 0) or 0)
		lcfg = max(_UAIO_CFG_REV, _local_cfg_rev())
		if rcfg < lcfg:
			return False
		cfg_sha = str(m.get('cfg_sha', '') or '').lower()
		cfg_sig = str(m.get('cfg_sig', '') or '').strip()
		if not re.fullmatch(r'[0-9a-f]{64}', cfg_sha) or not cfg_sig:
			return False
	except Exception:
		return False
	return True

def _valid_version_meta(m):
	if not isinstance(m, dict) or m.get('format') != _UAIO_FMT:
		return False
	if not _verify_sig(_canon_manifest(m, 'msig'), m.get('msig', '')):
		return False
	try:
		rrev = int(m.get('rev', 0) or 0)
		lcfg = max(_UAIO_CFG_REV, _local_cfg_rev())
		if rrev < lcfg:
			return False
	except Exception:
		return False
	return True

def _uaio_atomic_write(path, data):
	tmp = path + '.new'
	try:
		parent = os.path.dirname(path)
		if parent:
			os.makedirs(parent, exist_ok=True)
		with open(tmp, 'wb') as f:
			f.write(data)
		os.replace(tmp, path)
		return True
	except Exception as e:

		try:
			os.remove(tmp)
		except Exception:
			pass
		return False

def _uaio_write_cfg(raw, sig=''):
	cfg_p = os.path.join(_AIO_DIR, _UAIO_BLOB)
	tmp = cfg_p + '.new'
	sig_p = _uaio_cfg_sig_path()
	sig_tmp = sig_p + '.new'
	bak_p = _uaio_cfg_bak_path()
	bak_tmp = bak_p + '.new'
	bak_sig_p = _uaio_cfg_bak_sig_path()
	bak_sig_tmp = bak_sig_p + '.new'
	try:
		os.makedirs(_PKG_DIR, exist_ok=True)
		if os.path.isfile(cfg_p):
			try:
				with open(cfg_p, 'rb') as sf:
					old_raw = sf.read()
				old_sig = _uaio_cfg_sig_read()
				if _verify_sig(old_raw, old_sig) and _uaio_valid_cfg(old_raw):
					with open(bak_tmp, 'wb') as bf:
						bf.write(old_raw)
					os.replace(bak_tmp, bak_p)
					with open(bak_sig_tmp, 'w', encoding='ascii') as bf:
						bf.write(old_sig + '\n')
					os.replace(bak_sig_tmp, bak_sig_p)
			except Exception:
				pass
		with open(tmp, 'wb') as f:
			f.write(raw)
		os.replace(tmp, cfg_p)
		if sig:
			with open(sig_tmp, 'w', encoding='ascii') as f:
				f.write(str(sig).strip() + '\n')
			os.replace(sig_tmp, sig_p)
		return True
	except Exception as e:

		for x in (tmp, sig_tmp, bak_tmp, bak_sig_tmp):
			try:
				os.remove(x)
			except Exception:
				pass
		return False

def _uaio_cfg_ok_bytes(craw, csig):
	try:
		if not _verify_sig(craw, csig):
			return False
		doc = json.loads(craw.decode('utf-8'))
		if not isinstance(doc, dict) or doc.get('format', '') != _UAIO_FMT:
			return False
		dadc = int(doc.get('adc', 0) or 0)
		sites = doc.get('sites')
		if dadc < 1 or dadc > _UAIO_ADC or not isinstance(sites, list) or not sites:
			return False
		rev = int(doc.get('rev', 0) or 0)
		return rev >= _UAIO_CFG_REV
	except Exception:
		return False

def _uaio_ensure():
	bp = os.path.join(_AIO_DIR, _UAIO_BLOB)
	try:
		if os.path.isfile(bp):
			with open(bp, 'rb') as f:
				craw = f.read()
			if _uaio_cfg_ok_bytes(craw, _uaio_cfg_sig_read()):
				return [_UAIO_BLOB]
	except Exception:
		pass
	bak_p = _uaio_cfg_bak_path()
	try:
		if os.path.isfile(bak_p):
			with open(bak_p, 'rb') as f:
				braw = f.read()
			bsig = _uaio_cfg_bak_sig_read()
			if _uaio_cfg_ok_bytes(braw, bsig) and _uaio_write_cfg(braw, bsig):
				return [_UAIO_BLOB]
	except Exception:
		pass
	return []

_gh_lock = threading.Lock()
_gh_hold = [0.0]

def _gh_path():
	try:
		return os.path.join(_AIO_DIR, _UAIO_BLOB + '.check')
	except:
		return ''

def _gh_read():
	p = _gh_path()
	if not p:
		return 0.0, ''
	try:
		with open(p, encoding='utf-8') as f:
			parts = f.read().split()
		return float(parts[0]), (parts[1] if len(parts) > 1 else '')
	except:
		return 0.0, ''

def _gh_net_set(ttl, v):
	now = time.time()
	exp = int(now + ttl)
	_gh_hold[0] = exp
	p = _gh_path()
	if not p:
		return
	try:
		with open(p, 'w', encoding='utf-8') as f:
			f.write('%d %s\n' % (exp, v or ''))
	except:
		pass

def _uaio_gh_base(host):
	return host.format(o=_UAIO_GH_OWNER, r=_UAIO_GH_REPO, b=_UAIO_GH_BRANCH)

def _uaio_http(url, payload=None, timeout=6):
	try:
		if not _safe_url(url):
			return b''
		ctx = _ssl_ctx(False)
		headers = {'User-Agent': _UA, 'Accept': '*/*'}
		data = None
		if payload is not None:
			headers['Content-Type'] = 'application/json'
			data = json.dumps(payload).encode('utf-8')
		req = urllib.request.Request(url, data=data, headers=headers)
		op = urllib.request.build_opener(_SafeRedirectHandler(), _SafeHTTPHandler(), _SafeHTTPSHandler(context=ctx))
		with op.open(req, timeout=timeout) as r:
			return _read_cap(r, _MAX_META_BYTES)
	except Exception as e:

		return b''

def _uaio_cfg_v(sites):
	try:
		canon = json.dumps(sites, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
		return hashlib.sha256(canon.encode('utf-8')).hexdigest()[:12]
	except Exception:
		return ''

def _key_norm(v):
	s = re.sub(r'[\s-]', '', str(v or '')).upper()
	if len(s) != 16 or not re.match(r'^[0-9A-Z]{16}$', s) or re.search(r'[ILOU]', s):
		return ''
	return '-'.join(s[i:i + 4] for i in range(0, 16, 4))

def _key_dpapi_crypt(data, encrypt=True):
	import ctypes
	import ctypes.wintypes as w
	class _BLOB(ctypes.Structure):
		_fields_ = [('cbData', w.DWORD), ('pbData', ctypes.POINTER(ctypes.c_ubyte))]
	crypt32 = ctypes.WinDLL('crypt32')
	kernel32 = ctypes.WinDLL('kernel32')
	crypt32.CryptProtectData.argtypes = [ctypes.POINTER(_BLOB), w.LPCWSTR, ctypes.POINTER(_BLOB), ctypes.c_void_p, ctypes.c_void_p, w.DWORD, ctypes.POINTER(_BLOB)]
	crypt32.CryptProtectData.restype = w.BOOL
	crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(_BLOB), ctypes.POINTER(w.LPWSTR), ctypes.POINTER(_BLOB), ctypes.c_void_p, ctypes.c_void_p, w.DWORD, ctypes.POINTER(_BLOB)]
	crypt32.CryptUnprotectData.restype = w.BOOL
	kernel32.LocalFree.argtypes = [ctypes.c_void_p]
	buf = (ctypes.c_ubyte * len(data))(*data)
	bin_in = _BLOB(len(data), buf)
	bin_out = _BLOB()
	fn = crypt32.CryptProtectData if encrypt else crypt32.CryptUnprotectData
	args = (ctypes.byref(bin_in), None, None, None, None, 1, ctypes.byref(bin_out)) if encrypt else (ctypes.byref(bin_in), None, None, None, None, 1, ctypes.byref(bin_out))
	if not fn(*args):
		raise OSError('DPAPI failed')
	try:
		return ctypes.string_at(bin_out.pbData, bin_out.cbData)
	finally:
		kernel32.LocalFree(bin_out.pbData)

def _key_obf_secret():
	import getpass
	try:
		u = getpass.getuser()
	except Exception:
		u = ''
	try:
		nd = str(uuid.getnode())
	except Exception:
		nd = ''
	return hashlib.sha256(f"aio-dht-key-v1|{u}|{nd}|{_AIO_DIR}".encode('utf-8')).digest()

def _key_obf_enc(plain_bytes):
	salt = os.urandom(16)
	sec = _key_obf_secret()
	stream = hashlib.sha256(sec + salt).digest()
	ct = bytes(b ^ stream[i % len(stream)] for i, b in enumerate(plain_bytes))
	tag = hmac.new(sec, salt + ct, hashlib.sha256).digest()[:16]
	return b'OBF1:' + base64.b64encode(salt + tag + ct)

def _key_obf_dec(raw_bytes):
	blob = base64.b64decode(raw_bytes[5:].strip(), validate=True)
	if len(blob) <= 32:
		return b''
	salt, tag, ct = blob[:16], blob[16:32], blob[32:]
	sec = _key_obf_secret()
	want = hmac.new(sec, salt + ct, hashlib.sha256).digest()[:16]
	if not hmac.compare_digest(tag, want):
		return b''
	stream = hashlib.sha256(sec + salt).digest()
	return bytes(b ^ stream[i % len(stream)] for i, b in enumerate(ct))

def _api_key():
	try:
		p = os.path.join(_AIO_DIR, _UAIO_KEY)
		with open(p, 'rb') as f:
			raw = f.read().strip()
		if not raw:
			return ''
		if raw.startswith(b'DPAPI1:'):
			if os.name != 'nt':
				return ''
			blob = base64.b64decode(raw[7:].strip(), validate=True)
			return _key_norm(_key_dpapi_crypt(blob, False).decode('utf-8', errors='ignore'))
		if raw.startswith(b'OBF1:'):
			return _key_norm(_key_obf_dec(raw).decode('utf-8', errors='ignore'))
		k = _key_norm(raw.decode('utf-8', errors='ignore'))
		if k:
			_api_key_set(k)
		return k
	except Exception:
		return ''

def _api_key_set(v):
	k = _key_norm(v)
	if not k:
		return False
	p = os.path.join(_AIO_DIR, _UAIO_KEY)
	tmp = p + '.new'
	try:
		kb = k.encode('utf-8')
		out = b''
		if os.name == 'nt':
			try:
				out = b'DPAPI1:' + base64.b64encode(_key_dpapi_crypt(kb, True))
			except Exception:
				out = b''
		if not out:
			out = _key_obf_enc(kb)
		with open(tmp, 'wb') as f:
			f.write(out + b'\n')
		os.replace(tmp, p)
		return True
	except Exception:
		try:
			os.remove(tmp)
		except Exception:
			pass
		return False

_KEY_SITE_DEF = 'https://dht.pp.ua'
_key_site_cache = ''

def _valid_key_site(u):
	try:
		s = str(u or '').strip()
		pu = _up(s)
		if pu.scheme.lower() not in ('http', 'https') or pu.username or pu.password:
			return ''
		h = (pu.hostname or '').strip().lower().rstrip('.')
		if h not in _KEY_HOSTS:
			return ''
		return s
	except Exception:
		return ''

def _verify_key_site_raw(raw):
	try:
		d = json.loads(raw.decode('utf-8') if isinstance(raw, (bytes, bytearray)) else str(raw))
		if not isinstance(d, dict):
			return ''
		u = _valid_key_site(d.get('url'))
		ts = str(d.get('ts') or '')
		sig = str(d.get('sig') or '')
		if not u or not ts or not sig:
			return ''
		if not _verify_sig(f"keysite\n{u}\n{ts}".encode('utf-8'), sig, _MSG_RSA_N):
			return ''
		ts_v = float(ts)
		ts_sec = ts_v / 1000.0 if ts_v > 1e12 else ts_v
		now_t = time.time()
		if ts_sec <= 0 or ts_sec > now_t + 300 or (now_t - ts_sec) > 180 * 86400:
			return ''
		return u
	except Exception:
		return ''

def _key_site_fast():
	global _key_site_cache
	if _key_site_cache:
		return _key_site_cache
	try:
		p = os.path.join(_PKG_DIR, 'key.site')
		if os.path.isfile(p):
			with open(p, 'rb') as f:
				v = _verify_key_site_raw(f.read())
			if v:
				_key_site_cache = v
				return v
	except Exception:
		pass
	return _KEY_SITE_DEF

def _key_site():
	return _key_site_fast()

def _core_meta_read():
	p = os.path.join(_PKG_DIR, 'core.meta')
	try:
		with open(p, encoding='utf-8') as f:
			m = json.load(f)
		if isinstance(m, dict):
			return m
	except Exception:
		pass
	return {}

def _core_sha_local():
	p = os.path.join(_PKG_DIR, 'core.py')
	try:
		with open(p, 'rb') as f:
			return hashlib.sha256(f.read()).hexdigest()
	except Exception:
		return ''

def _uaio_core_try(m, base, force=False):
	try:
		rrev = int(m.get('core_rev', 0) or 0)
	except Exception:
		rrev = 0
	rsha = str(m.get('core_sha', '') or '').lower()
	rsig = str(m.get('core_sig', '') or '')
	rpv = str(m.get('pv', '') or '')
	if rrev < 1 or len(rsha) != 64 or not rsig:
		return ''
	meta = _core_meta_read()
	try:
		lrev = max(_UAIO_CORE_REV, int(meta.get('rev', _UAIO_CORE_REV) or _UAIO_CORE_REV))
	except Exception:
		lrev = _UAIO_CORE_REV
	lsha = str(meta.get('sha', '') or '') or _core_sha_local()
	if rrev < lrev or (not force and rrev == lrev):
		return ''
	raw = _uaio_http(base + '/plugin/core.py', timeout=20)
	if not raw or hashlib.sha256(raw).hexdigest() != rsha or not _verify_sig(raw, rsig):
		return ''
	try:
		txt = raw.decode('utf-8')
		if 'class aio' not in txt:
			return ''
		compile(txt, 'core.py', 'exec')
	except Exception as e:

		return ''
	core_p = os.path.join(_PKG_DIR, 'core.py')
	core_sig_p = os.path.join(_PKG_DIR, 'core.py.sig')
	bak_p = os.path.join(_PKG_DIR, 'core.py.bak')
	bak_sig_p = os.path.join(_PKG_DIR, 'core.py.bak.sig')
	tmp_p = core_p + '.new'
	sig_tmp = core_sig_p + '.new'
	meta_p = os.path.join(_PKG_DIR, 'core.meta')
	meta_tmp = meta_p + '.new'
	try:
		if os.path.isfile(core_p):
			with open(core_p, 'rb') as sf, open(bak_p + '.new', 'wb') as bf:
				bf.write(sf.read())
			os.replace(bak_p + '.new', bak_p)
			if os.path.isfile(core_sig_p):
				with open(core_sig_p, 'rb') as sf, open(bak_sig_p + '.new', 'wb') as bf:
					bf.write(sf.read())
				os.replace(bak_sig_p + '.new', bak_sig_p)
		with open(tmp_p, 'wb') as f:
			f.write(raw)
		os.replace(tmp_p, core_p)
		with open(sig_tmp, 'wb') as f:
			f.write((rsig.strip() + '\n').encode('ascii'))
		os.replace(sig_tmp, core_sig_p)
		with open(meta_tmp, 'w', encoding='utf-8') as f:
			json.dump({'pv': rpv, 'rev': rrev, 'sha': rsha}, f)
		os.replace(meta_tmp, meta_p)
	except Exception as e:

		for x in (tmp_p, sig_tmp, meta_tmp, bak_p + '.new', bak_sig_p + '.new'):
			try:
				os.remove(x)
			except Exception:
				pass
		return ''

	return rsha[:12]

def _uaio_loader_try(m, base, force=False):
	try:
		rrev = int(m.get('loader_rev', 0) or 0)
	except Exception:
		rrev = 0
	rsha = str(m.get('loader_sha', '') or '').lower()
	rsig = str(m.get('loader_sig', '') or '')
	if rrev < 1 or len(rsha) != 64 or not rsig:
		return ''
	loader_p = os.path.join(_AIO_DIR, 'aio.py')
	if not os.path.isfile(loader_p):
		return ''
	try:
		with open(loader_p, 'rb') as f:
			cur_raw = f.read()
		lsha = hashlib.sha256(cur_raw).hexdigest()
		mrev = re.search(r'^_AIO_LOADER_REV\s*=\s*(\d+)', cur_raw.decode('utf-8', errors='ignore'), re.M)
		lrev = int(mrev.group(1)) if mrev else 0
	except Exception:
		return ''
	if rrev < lrev or (not force and rsha == lsha):
		return ''
	raw = _uaio_http(base + '/plugin/aio.py', timeout=15)
	if not raw or hashlib.sha256(raw).hexdigest() != rsha or not _verify_sig(raw, rsig):
		return ''
	try:
		txt = raw.decode('utf-8')
		if '#VERSION:' not in txt or 'class aio' not in txt:
			return ''
		compile(txt, 'aio.py', 'exec')
	except Exception as e:

		return ''
	bak_p = os.path.join(_PKG_DIR, 'aio.py.bak')
	tmp_p = loader_p + '.new'
	meta_p = os.path.join(_PKG_DIR, 'loader.meta')
	meta_tmp = meta_p + '.new'
	try:
		with open(bak_p + '.new', 'wb') as bf:
			bf.write(cur_raw)
		os.replace(bak_p + '.new', bak_p)
		with open(tmp_p, 'wb') as f:
			f.write(raw)
		os.replace(tmp_p, loader_p)
		with open(meta_tmp, 'w', encoding='utf-8') as f:
			json.dump({'rev': rrev, 'sha': rsha, 'at': time.time()}, f)
		os.replace(meta_tmp, meta_p)
	except Exception as e:

		for x in (tmp_p, meta_tmp, bak_p + '.new'):
			try:
				os.remove(x)
			except Exception:
				pass
		return ''

	return rsha[:12]

def _uaio_apply_cfg(raw, rv, rrev, rsha, rsig, lv, lrev, force=False):
	if not _verify_sig(raw, rsig):
		return ''
	doc = _uaio_valid_cfg(raw)
	if not doc:
		return ''
	if _uaio_cfg_v(doc['sites']) != rv:
		return ''
	if rsha and hashlib.sha256(raw).hexdigest() != rsha:
		return ''
	try:
		doc_rev = int(doc.get('rev', 0) or 0)
	except Exception:
		doc_rev = 0
	if doc_rev < 1 or doc_rev != rrev or (lrev > 0 and (doc_rev < lrev if force else doc_rev <= lrev)):
		return ''
	if not _uaio_write_cfg(raw, rsig):
		return ''

	return rv

def _uaio_gh_check(force=False, report=None):
	ok = False
	ver = ''
	try:
		ok, ver = _uaio_gh_try(force=force, report=report)
		return ver
	except Exception as e:

		return ''
	finally:
		_gh_net_set(900 if ok else 60, ver)

def _uaio_gh_try(force=False, report=None):
	if not force and _upd_disabled():
		if report is not None:
			report['ok'] = True
		return True, ''
	d = _AIO_DIR
	local = {}
	try:
		with open(os.path.join(d, _UAIO_BLOB), 'rb') as f:
			lraw = f.read()
		if _verify_sig(lraw, _uaio_cfg_sig_read()):
			local = json.loads(lraw.decode('utf-8'))
	except Exception:
		local = {}
	lv = str(local.get('v', '') or '')
	try:
		lrev = int(local.get('rev', 0) or 0)
	except:
		lrev = 0
	if _UAIO_PKG_URL:
		b = _UAIO_PKG_URL.rstrip('/')
		raw_m = _uaio_http(b + '/plugin/manifest.json', timeout=5)
		if raw_m:
			try:
				m = json.loads(raw_m.decode('utf-8', errors='ignore'))
			except Exception:
				m = None
			if _valid_manifest(m):
				try:
					r_lrev = int(m.get('loader_rev', 0) or 0)
				except Exception:
					r_lrev = 0
				r_lsha = str(m.get('loader_sha', '') or '').lower()
				l_lrev = _local_loader_rev()
				l_lsha = ''
				try:
					with open(os.path.join(_AIO_DIR, 'aio.py'), 'rb') as lf:
						l_lsha = hashlib.sha256(lf.read()).hexdigest()
				except Exception:
					pass
				need_loader = r_lrev > l_lrev or (r_lrev == l_lrev and bool(r_lsha) and bool(l_lsha) and r_lsha != l_lsha)
				try:
					r_crev = int(m.get('core_rev', 0) or 0)
				except Exception:
					r_crev = 0
				r_csha = str(m.get('core_sha', '') or '').lower()
				l_meta = _core_meta_read()
				try:
					l_crev = max(_UAIO_CORE_REV, int(l_meta.get('rev', _UAIO_CORE_REV) or _UAIO_CORE_REV))
				except Exception:
					l_crev = _UAIO_CORE_REV
				need_core = (r_crev > l_crev)
				rv = str(m.get('cfg_v', '') or '')
				try:
					rrev = int(m.get('cfg_rev', 0) or 0)
				except Exception:
					rrev = 0
				try:
					radc = int(m.get('cfg_adc', 0) or 0)
				except Exception:
					radc = 0
				rsha = str(m.get('cfg_sha', '') or '')
				rsig = str(m.get('cfg_sig', '') or '')
				need_cfg = len(rv) == 12 and 1 <= radc <= _UAIO_ADC and rrev > 0 and ((rrev >= lrev if lrev > 0 else rrev >= _UAIO_CFG_REV) if force else (rrev > lrev if lrev > 0 else rrev >= _UAIO_CFG_REV))
				info = {'pv': str(m.get('pv', '')), 'loader_rev': r_lrev, 'core_rev': r_crev, 'cfg_rev': rrev, 'at': time.time()}
				if not force and _is_upd_skipped(info):
					_upd_avail_set(False)
					if report is not None:
						report['ok'] = True
					return True, ''
				applied = []
				if _uaio_loader_try(m, b, force=force):
					applied.append('aio.py')
				if _uaio_core_try(m, b, force=force):
					applied.append('core.py')
				elif int(l_meta.get('rev', 0) or 0) < l_crev and os.path.isfile(os.path.join(_PKG_DIR, 'core.py')):
					try:
						_cmp = os.path.join(_PKG_DIR, 'core.meta')
						with open(_cmp + '.new', 'w', encoding='utf-8') as f:
							json.dump({'pv': str(m.get('pv', '')), 'rev': l_crev, 'sha': _core_sha_local()}, f)
						os.replace(_cmp + '.new', _cmp)
					except Exception:
						pass
				ico_p = os.path.join(_AIO_DIR, 'aio.ico')
				if force or not os.path.isfile(ico_p):
					try:
						iraw = _uaio_http(b + '/plugin/aio.ico', timeout=8)
						if iraw and len(iraw) <= 262144 and iraw[:4] == b'\x00\x00\x01\x00':
							_uaio_atomic_write(ico_p, iraw)
					except Exception as e:
						pass

				res = ''
				if need_cfg:
					craw = _uaio_http(b + '/plugin/' + _UAIO_BLOB, timeout=20)
					if craw:
						res = _uaio_apply_cfg(craw, rv, rrev, rsha, rsig, lv, lrev, force=force)
						if res:
							applied.append('Config.aio')
				_upd_avail_set(False)
				_upd_skip_clear()
				if report is not None:
					report['ok'] = True
					report['applied'] = applied
				return True, res
	meta = None
	base = ''
	for host in _UAIO_GH_HOSTS:
		b = _uaio_gh_base(host)
		raw = _uaio_http(b + '/version.json', timeout=5)
		if not raw:
			continue
		try:
			m = json.loads(raw.decode('utf-8', errors='ignore'))
		except Exception:
			continue
		if _valid_version_meta(m):
			meta = m
			base = b
			break
	if not meta:
		return False, ''
	rv = str(meta.get('v', '') or '')
	try:
		rrev = int(meta.get('rev', 0) or 0)
	except:
		rrev = 0
	try:
		radc = int(meta.get('adc', 0) or 0)
	except:
		radc = 0
	need_cfg = len(rv) == 12 and 1 <= radc <= _UAIO_ADC and rrev > 0 and ((rrev >= lrev if lrev > 0 else rrev >= _UAIO_CFG_REV) if force else (rrev > lrev if lrev > 0 else rrev >= _UAIO_CFG_REV))
	if not need_cfg:
		_upd_avail_set(False)
		_upd_skip_clear()
		if report is not None:
			report['ok'] = True
		return True, ''
	gh_info = {'pv': str(meta.get('pv', '')), 'loader_rev': 0, 'core_rev': 0, 'cfg_rev': rrev, 'at': time.time()}
	if not force and _is_upd_skipped(gh_info):
		_upd_avail_set(False)
		if report is not None:
			report['ok'] = True
		return True, ''
	raw = _uaio_http(base + '/' + _UAIO_BLOB, timeout=20)
	if not raw:
		return False, ''
	sha = str(meta.get('sha', '') or '')
	sig = str(meta.get('sig', '') or '')
	res = _uaio_apply_cfg(raw, rv, rrev, sha, sig, lv, lrev, force=force)
	if res:
		_upd_avail_set(False)
		_upd_skip_clear()
		if report is not None:
			report['ok'] = True
			report['applied'] = ['Config.aio']
	return True, res

def _uaio_pdate(s, dspec):
	try:
		s = str(s or '').strip()
	except:
		return 0
	if not s:
		return 0
	if not isinstance(dspec, dict):
		return 0
	for w, off in dspec.get('words', {}).items():
		if w and w in s:
			try:
				return int(time.time()) + int(off) * 86400
			except:
				pass
	ago = dspec.get('ago', '')
	if isinstance(ago, dict) and ago and s:
		for pat, mult in ago.items():
			try:
				am = re.search(pat, s)
			except:
				am = None
			if am:
				try:
					return int(time.time()) - int(am.group(1)) * int(mult)
				except:
					return 0
	if dspec.get('iso') and s:
		try:
			sv = s[:-1] + '+00:00' if s.endswith('Z') else s
			return int(_dt.fromisoformat(sv).timestamp())
		except:
			pass
	if dspec.get('rfc2822') and s:
		try:
			return int(parsedate_to_datetime(s).timestamp())
		except:
			return 0
	months = dspec.get('months', '')
	if isinstance(months, dict) and months and s:
		for nm_, num in months.items():
			try:
				hit = nm_.lower() in s.lower()
			except:
				hit = False
			if hit:
				try:
					s2 = re.sub(nm_, str(num), s, flags=re.IGNORECASE)
				except:
					s2 = s
				for fmt in dspec.get('formats', []):
					try:
						return int(_dt.strptime(s2, fmt).timestamp())
					except:
						pass
				break
	for fmt in dspec.get('formats', []):
		try:
			return int(_dt.strptime(s, fmt).timestamp())
		except:
			pass
	if dspec.get('ms'):
		try:
			return int(float(s) / 1000)
		except:
			return 0
	if dspec.get('div'):
		try:
			return int(float(s) / float(dspec['div']))
		except:
			return 0
	if dspec.get('unix'):
		try:
			return int(float(s))
		except:
			return 0
	if s.isdigit():
		try:
			return int(s)
		except:
			pass
	return 0

def _uaio_tx(v, spec, ctx):
	ctx = ctx or {}
	if not isinstance(v, str):
		try:
			v = str(v)
		except:
			return ''
	for pair in spec.get('replace', []):
		try:
			v = v.replace(pair[0], pair[1])
		except:
			pass
	if spec.get('base64') and v:
		try:
			v = base64.b64decode(v.strip()).decode('utf-8', errors='ignore')
		except:
			v = ''
	if spec.get('strip'):
		v = re.sub(r'<[^>]+>', '', v).strip()
	if spec.get('unescape'):
		v = unescape(v)
	if spec.get('no_comma'):
		v = v.replace(',', '')
	if spec.get('first_word'):
		bits = v.split()
		v = bits[0] if bits else ''
	if spec.get('first_line'):
		v = v.split('\n')[0].strip() if v else ''
	if spec.get('basename'):
		try:
			v = v.rsplit('/', 1)[-1]
		except:
			pass
	uw = spec.get('unwrap')
	if isinstance(uw, dict):
		pre = uw.get('prefix', '')
		par = uw.get('param', '')
		if pre and par and v.startswith(pre):
			bits = v.split(par + '=', 1)
			v = unquote(bits[1]) if len(bits) > 1 else v
	if 'default' in spec and v == '':
		v = spec['default']
	if spec.get('to_int_or') is not None:
		try:
			v = str(int(v))
		except:
			v = spec['to_int_or']
	px = spec.get('prefix', '')
	if px and v:
		if px == 'site':
			v = str(ctx.get('site', '')) + v
		elif px == 'mirror':
			v = str(ctx.get('mirror', '')) + v
	return v

def _uaio_rtpl(t, m, part, extract, ctx, scope=''):
	vals = dict(ctx or {})
	if m:
		try:
			vals.update(m.groupdict())
		except:
			pass
	if isinstance(extract, dict):
		for k, pat in extract.items():
			try:
				gm = re.search(pat, part, re.DOTALL)
			except:
				gm = None
			if gm:
				try:
					vals[k] = gm.group('v')
				except:
					try:
						vals[k] = gm.group(1)
					except:
						vals[k] = ''
			else:
				vals[k] = ''
	if isinstance(scope, dict):
		for k in re.findall(r'\{(\w+)\}', t):
			if k not in vals:
				v = _uaio_jpath(scope, k)
				if v not in ('', None):
					vals[k] = v
	def rep(mo):
		return str(vals.get(mo.group(1), ''))
	try:
		return re.sub(r'\{(\w+)\}', rep, t)
	except:
		return t

def _uaio_allow_dn(spec):
	if isinstance(spec, dict):
		return spec.get('magnet_name', '') in ('raw', 'clean')
	if isinstance(spec, list):
		return any(isinstance(s, dict) and s.get('magnet_name', '') in ('raw', 'clean') for s in spec)
	return False

def _uaio_field(m, spec, site_url, part='', cpat='', ctx=None):
	ctx = ctx or {}
	if isinstance(spec, list):
		for s in spec:
			v = _uaio_field(m, s, site_url, part, cpat, ctx)
			if v:
				return v
		return ''
	if isinstance(spec, str):
		try:
			return m.group(spec) or ''
		except:
			return ''
	if not isinstance(spec, dict):
		return ''
	if 'const' in spec:
		return str(spec['const'])
	if spec.get('cell', None) is not None:
		try:
			cells = _uaio_cells(part, cpat if cpat else '<td[^>]*>(.*?)</td>')
			idx = int(spec['cell'])
			v = cells[idx] if 0 <= idx < len(cells) else ''
		except:
			v = ''
		return _uaio_tx(v, spec, ctx)
	if 'template' in spec:
		return _uaio_tx(_uaio_rtpl(spec['template'], m, part, spec.get('extract', {}), ctx), spec, ctx)
	if 'from_base32' in spec:
		gv = spec['from_base32']
		try:
			bv = m.group(gv) if isinstance(gv, str) else ''
		except:
			bv = ''
		try:
			hx = base64.b32decode((bv or '').strip().upper()).hex()
		except:
			return ''
		if not hx:
			return ''
		return 'magnet:?xt=urn:btih:' + hx
	b = spec.get('magnet')
	if isinstance(b, dict):
		idr = b.get('hash', '')
		iv = ''
		if isinstance(idr, dict):
			iv = _uaio_field(m, idr, site_url, part, cpat, ctx)
		elif m is not None:
			try:
				iv = m.group(idr) or ''
			except:
				iv = ''
		if not iv:
			return ''
		dn = b.get('display_name', '')
		if isinstance(dn, dict):
			dn = _uaio_field(m, dn, site_url, part, cpat, ctx)
		elif dn:
			got = False
			if m is not None:
				try:
					dn = m.group(dn)
					got = True
				except:
					pass
			if not got:
				dn = _uaio_rtpl(dn, m, part, b.get('extract') or spec.get('extract', {}), ctx)
		v = 'magnet:?xt=urn:btih:' + str(iv)
		if dn:
			v += '&dn=' + quote(str(dn))
		for tr in b.get('trackers', []):
			v += '&tr=' + quote(str(tr), safe='')
		return v
	v = ''
	if 'pattern' in spec:
		try:
			rm = re.search(spec['pattern'], part, re.DOTALL)
		except:
			rm = None
		if not rm:
			return ''
		try:
			v = rm.group('v')
		except:
			try:
				v = rm.group(1)
			except:
				v = ''
	else:
		try:
			v = m.group(spec.get('group', '')) or ''
		except:
			v = ''
	return _uaio_tx(v, spec, ctx)

def _uaio_jpath(obj, path):
	if not path:
		return ''
	try:
		cur = obj
		for bit in str(path).split('.'):
			if isinstance(cur, dict):
				cur = cur.get(bit)
			elif isinstance(cur, list) and bit.isdigit() and int(bit) < len(cur):
				cur = cur[int(bit)]
			else:
				return ''
		return '' if cur is None else cur
	except:
		return ''

def _uaio_tpl(t, ctx, scope, item):
	if not isinstance(t, str):
		return ''
	def rep(m):
		k = m.group(1)
		if k in ctx and ctx[k] not in ('', None):
			return str(ctx[k])
		v = _uaio_jpath(scope, k)
		if v not in ('', None):
			return str(v)
		v = _uaio_jpath(item, k)
		return '' if v is None else str(v)
	try:
		return re.sub(r'\{(\w+)\}', rep, t)
	except:
		return t

def _uaio_jval(scope, spec, ctx, item, site_url):
	if isinstance(spec, list):
		for s in spec:
			try:
				v = _uaio_jval(scope, s, ctx, item, site_url)
			except:
				v = ''
			if v not in ('', None):
				return v
		return ''
	src = item if isinstance(spec, dict) and spec.get('from_parent') else scope
	if isinstance(spec, str):
		v = _uaio_jpath(src, spec)
		return '' if v is None else v
	if not isinstance(spec, dict):
		return ''
	if 'const' in spec:
		v = spec['const']
	elif 'path' in spec:
		v = _uaio_jpath(src, spec['path'])
		if v is None or v == '':
			for a in spec.get('alternatives', []):
				v = _uaio_jpath(src, a)
				if v is not None and v != '':
					break
	else:
		v = ''
	if isinstance(v, list):
		v = v[0] if v else ''
	if 'template' in spec and (v is None or v == ''):
		v = _uaio_tpl(spec['template'], ctx, scope, item)
	b = spec.get('magnet')
	if isinstance(b, dict) and (v is None or v == ''):
		h = _uaio_jpath(src, b.get('hash', ''))
		if isinstance(h, list):
			h = h[0] if h else ''
		if h:
			dn = _uaio_tpl(b.get('display_name', ''), ctx, scope, item)
			v = 'magnet:?xt=urn:btih:' + str(h)
			if dn:
				v += '&dn=' + quote(str(dn))
			for tr in b.get('trackers', []):
				v += '&tr=' + quote(str(tr), safe='')
	mpx = spec.get('magnet_param', '')
	if mpx and ctx.get('link'):
		try:
			v = _pqs(_up(ctx['link']).query).get(mpx if isinstance(mpx, str) else 'xl', [v])[0]
		except:
			pass
	if spec.get('ms') and v not in ('', None):
		try:
			v = int(float(v) / 1000)
		except:
			pass
	if spec.get('div') and v not in ('', None):
		try:
			v = int(float(v) / float(spec['div']))
		except:
			pass
	if spec.get('formats') and v:
		fmts = spec['formats'] if isinstance(spec['formats'], list) else [spec['formats']]
		vv = 0
		for fmt in fmts:
			try:
				vv = int(_dt.strptime(str(v).strip(), fmt).timestamp())
				break
			except:
				pass
		v = vv
	if spec.get('to_int') and v not in ('', None):
		try:
			v = int(v)
		except:
			pass
	if spec.get('unix') and v not in ('', None):
		try:
			v = int(float(v))
		except:
			pass
	if spec.get('iso') and v:
		try:
			sv = str(v)
			if sv.endswith('Z'):
				sv = sv[:-1] + '+00:00'
			v = int(_dt.fromisoformat(sv).timestamp())
		except:
			pass
	if spec.get('rfc2822') and v:
		try:
			v = int(parsedate_to_datetime(str(v)).timestamp())
		except:
			pass
	if spec.get('to_int_or') is not None and v not in ('', None):
		try:
			v = str(int(v))
		except:
			v = spec['to_int_or']
	if (v is None or v == '') and 'default' in spec:
		v = spec['default']
	if (v is None or v == '') and 'default_template' in spec:
		try:
			v = _uaio_tpl(spec['default_template'], ctx, scope, item)
		except:
			pass
	if spec.get('prefix') == 'site' and v:
		v = str(ctx.get('site', '')) + str(v)
	elif spec.get('prefix') == 'mirror' and v:
		v = str(ctx.get('mirror', '')) + str(v)
	return v

def _uaio_aslist(v):
	if isinstance(v, list):
		return v
	if isinstance(v, str) and v:
		return [v]
	return []

def _uaio_jrows(doc, lspec):
	rp = lspec.get('rows', '')
	cur = _uaio_jpath(doc, rp) if rp else doc
	if isinstance(cur, dict) and lspec.get('dict_values'):
		rows = list(cur.items())
	elif isinstance(cur, list):
		rows = [(str(i), v) for i, v in enumerate(cur)]
	else:
		return []
	try:
		head = int(lspec.get('max_rows', 0) or 0)
	except:
		head = 0
	if head > 0:
		rows = rows[:head]
	return rows

def _uaio_jemit(fspec, dspec, item, s, ctx, site_url, need_link=True):
	c = dict(ctx)
	nm = _uaio_jval(s, fspec.get('name', ''), c, item, site_url)
	c['name'] = nm
	link = _uaio_jval(s, fspec.get('link', ''), c, item, site_url)
	if not link and need_link:
		return None
	c['link'] = link
	return {'link': link, 'name': nm,
		'size': _uaio_jval(s, fspec.get('size', ''), c, item, site_url),
		'seeds': _uaio_jval(s, fspec.get('seeds', ''), c, item, site_url),
		'leech': _uaio_jval(s, fspec.get('leech', ''), c, item, site_url),
		'card': _uaio_jval(s, fspec.get('details', ''), c, item, site_url),
		'pd': _uaio_jval(s, dspec, c, item, site_url) if isinstance(dspec, dict) else 0}

def _uaio_pdates(getter, dspec):
	if isinstance(dspec, list) and dspec:
		for a in dspec:
			if not isinstance(a, dict):
				continue
			try:
				pd = _uaio_pdate(getter(a), a)
			except:
				pd = 0
			if pd:
				return pd
		return 0
	try:
		return _uaio_pdate(getter(dspec), dspec)
	except:
		return 0

def _uaio_url(tpl, q, page, ctx):
	def rep(mo):
		k = mo.group(1)
		if k == 'q':
			return q
		if k == 'page':
			return str(page)
		if k == 'rand8':
			try:
				return ''.join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))
			except:
				return ''
		if k == 'ms':
			try:
				return str(int(time.time() * 1000))
			except:
				return ''
		if ctx and k in ctx:
			return str(ctx[k])
		return mo.group(0)
	try:
		return re.sub(r'\{(\w+)\}', rep, tpl)
	except:
		return tpl

def _uaio_sleep(secs):
	try:
		ev = getattr(_cs, 'event', None)
		waited = 0.0
		while waited < secs:
			if ev and ev.is_set():
				return False
			time.sleep(0.5)
			waited += 0.5
		return True
	except:
		return True

def _uaio_dnn(magnet, clean):
	try:
		dm = re.search(r'[?&]dn=([^&]+)', magnet or '')
	except:
		return ''
	if not dm:
		return ''
	try:
		nm = unquote(dm.group(1))
	except:
		return ''
	if clean:
		nm = nm.replace('+', ' ').replace('.', ' ')
	return nm

def _uaio_allow_dnn(spec):
	if isinstance(spec, dict):
		return spec.get('magnet_name', '') == 'clean'
	if isinstance(spec, list):
		return any(isinstance(s, dict) and s.get('magnet_name', '') == 'clean' for s in spec)
	return False

def _uaio_cells(row, cpat):
	try:
		return re.findall(cpat, row, re.DOTALL)
	except:
		return []

def _uaio_cell_val(cells, spec):
	if not isinstance(spec, dict):
		return ''
	try:
		v = cells[int(spec.get('cell', 0))]
	except:
		return ''
	return _uaio_tx(v, spec, {})

def _uaio_merge(base, over):
	out = dict(base)
	for k, v in over.items():
		if k == 'extends':
			continue
		if isinstance(v, dict) and isinstance(out.get(k), dict):
			out[k] = _uaio_merge(out[k], v)
		else:
			out[k] = v
	return out

def _uaio_extend(sites):
	bykey = {}
	for s in sites:
		if isinstance(s, dict) and s.get('key'):
			bykey[s['key']] = s
	out = []
	for s in sites:
		if not isinstance(s, dict):
			continue
		base = s.get('extends', '')
		if not base:
			out.append(s)
			continue
		seen = {s.get('key', '')}
		chain = [s]
		cur = base
		ok = True
		while isinstance(cur, str) and cur:
			if cur in seen:
				ok = False
				break
			seen.add(cur)
			b = bykey.get(cur)
			if not isinstance(b, dict):
				ok = False
				break
			chain.append(b)
			cur = b.get('extends', '')
		if not ok:

			continue
		m = {}
		for b in reversed(chain):
			m = _uaio_merge(m, b)
		m['key'] = s.get('key', '')
		out.append(m)
	return out

def _uaio_sites():
	files = _uaio_ensure()
	if _UAIO_BLOB not in files:
		return []
	bp = os.path.join(_AIO_DIR, _UAIO_BLOB)
	sites = []
	try:
		with open(bp, 'rb') as f:
			raw_bytes = f.read()
		if not _verify_sig(raw_bytes, _uaio_cfg_sig_read()):

			return []
		doc = json.loads(raw_bytes.decode('utf-8'))
		if doc.get('format') != _UAIO_FMT:

			return []
		for s in doc.get('sites', []):
			if not isinstance(s, dict):
				continue
			if s.get('enabled') is False:
				continue
			ls = s.get('list', {})
			kind = ls.get('kind', 'table') if isinstance(ls, dict) else 'table'
			if kind == 'cells':
				ok = isinstance(ls.get('table', ''), str) and isinstance(ls.get('row', ''), str)
			elif kind == 'json':
				ok = True
			else:
				rr = ls.get('rows', '')
				ok = isinstance(rr, str) or (isinstance(rr, list) and all(isinstance(x, str) for x in rr))
			if re.match(r'^[A-Za-z0-9_]+$', s.get('key', '') or '') and s.get('site') and (s.get('search') or s.get('extends')) and ok:
				sites.append(s)
			else:
				pass

	except Exception as e:
		pass

	return _uaio_extend(sites)

_CYR_MAP = str.maketrans('йцукенгшщзхъфывапролджэячсмитьбюЙЦУКЕНГШЩЗХЪФЫВАПРОЛДЖЭЯЧСМИТЬБЮ', 'qwertyuiop[]asdfghjkl;\'zxcvbnm,.QWERTYUIOP{}ASDFGHJKL:"ZXCVBNM<>')

def _norm_cmd_cyr(q):
	def _sub(m):
		p0 = m.group(1)[0]
		tok = m.group(2)
		tr = tok.translate(_CYR_MAP)
		low = tr.lower()
		if low in ('skip', 'upd', 'h', 'i', 'd', 's', 'k', 'c') or re.fullmatch(r'(?:[oe]-?\d+|[tn]=-?\d+|k=[0-9a-z -]{1,30}|upd=(?:on|off))', low):
			return ('/' if p0 == '.' else p0) + tr
		return m.group(0)
	s = re.sub(r'(?:^|(?<=\s))([/\\]\s*|\.)([А-Яа-яЁё]+(?:=[0-9A-Za-zА-Яа-яЁё -]+|-?\d+)?)', _sub, q)
	s = re.sub(r'(?i)([/\\]\s*upd\s+)(щт|щаа)(?=\s|$)', lambda m: m.group(1) + m.group(2).translate(_CYR_MAP), s)
	return s

class aio(object):
	url = 'https://dht.pp.ua'
	name = '!AiO! Search'
	supported_categories = {'all': '0'}

	def download_torrent(self, info):
		s = str(info or '').strip()
		if s.startswith('aio-pt://'):
			try:
				rest = s[len('aio-pt://'):]
				code_s, b64_s = rest.split('/', 1)
				pad = '=' * ((4 - len(b64_s) % 4) % 4)
				raw_url = base64.urlsafe_b64decode((b64_s + pad).encode('ascii')).decode('utf-8')
				data = _pt_download_user(int(code_s), raw_url)
				if data:
					import tempfile
					fd, path = tempfile.mkstemp(suffix='.torrent', prefix='aio_pt_')
					with os.fdopen(fd, 'wb') as f:
						f.write(data)
					print(f"{path} {s}")
					return
			except Exception as e:
				pass

			return
		try:
			import helpers
			if s.startswith('http://') or s.startswith('https://'):
				raw_data = None
				req = urllib.request.Request(s, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})
				try:
					with urllib.request.urlopen(req, timeout=15) as resp:
						raw_data = _read_cap(resp, 5 * 1024 * 1024)
				except Exception:
					raw_data = None
				if raw_data and len(raw_data) > 20 and raw_data[:1] == b'd':
					import tempfile
					fd, path = tempfile.mkstemp(suffix='.torrent', prefix='aio_pt_')
					with os.fdopen(fd, 'wb') as f:
						f.write(raw_data)
					print(f"{path} {s}")
					return
				print(helpers.download_file(s))
				return
		except Exception:
			pass
		print(f"{s} {s}")

	def __init__(self):
		self.dht = DHTEngine()
		_SITE_URLS.clear()
		self.usites = []
		for s in _uaio_sites():
			try:
				self.usites.append(UniversalEngine(s, len(self.usites)))
			except Exception as e:
				pass

	def search(self, what, cat='all'):
		global _rq
		what_decoded = _norm_cmd_cyr(re.sub(r'\s+', ' ', unquote(str(what or ''))).strip())

		pt_set_m = re.search(r'(?:^|\s)[/\\]\s*L=(.*)', what_decoded, re.IGNORECASE)
		if pt_set_m:
			_pt_handle_command(pt_set_m.group(1))
			return
		if re.search(r'(?:^|\s)[/\\]\s*L(?=\s|$)', what_decoded, re.IGNORECASE):
			_pt_handle_command('')
			return

		key_m = re.search(r'(?:^|\s)[/\\]\s*K=(.*)', what_decoded, re.IGNORECASE)
		if key_m:
			site = _key_site()
			key_val = _key_norm(key_m.group(1).strip())
			if not key_val:
				msg = [f'! Key: 16 chars, A-Z 0-9, dashes between groups of 4 ({site})']
			elif _api_key_set(key_val):
				msg = [f'! Key saved: {key_val} ({site})']
			else:
				msg = [f'! Key not saved: AiO_DHT.key cannot be written ({site})']
			for line in msg:
				_emit_sys(line, engine_url='! Key', desc_link=site, pub_date=9999999996)
			return
		if re.search(r'(?:^|\s)[/\\]\s*K(?=\s|$)', what_decoded, re.IGNORECASE):
			cur = _api_key()
			site = _key_site()
			rows = []
			if cur:
				rows.append((f'! Key: {cur} ({site})', site))
				rows.append((f'! Balance and top-up: {site}', site))
			else:
				rows.append((f'! No key yet. Private search (/S) is paid: {site}', site))
				rows.append((f'! Buy a key at {site}, then save it: /K=YOUR-KEY', site))
			for nm, ln in rows:
				_emit_sys(nm, engine_url='! Key', desc_link=ln, pub_date=9999999996)
			return
		if re.search(r'(?:^|\s)[/\\]\s*skip(?=\s|$)', what_decoded, re.IGNORECASE):
			avail = _upd_avail_active()
			if avail:
				_upd_skip_write(avail)
				pv = str(avail.get('pv') or '').strip()
				ver = f'v{pv}' if pv else 'new version'
				lines = [
					f'! 1) Update skipped ({ver}).',
					'! 2) Notice hidden until next release.',
					'! 3) Type /upd in search box anytime to install.',
				]
			else:
				lines = ['! 1) No pending update to skip.']
			for idx, txt in enumerate(lines):
				_emit_sys(txt, engine_url='! Update', pub_date=9999999996 - idx)
			return
		upd_m = re.search(r'(?:^|\s)[/\\]\s*upd(?:\s*=\s*(on|off)|\s+(on|off))?(?=\s|$)', what_decoded, re.IGNORECASE)
		if upd_m:
			arg = (upd_m.group(1) or upd_m.group(2) or '').lower()
			if arg == 'off':
				_upd_set_off(True)
				ulines = [
					'! 1) Automatic updates: OFF.',
					'! 2) Trackers break over time and new sites/fixes require updates — type /upd=on to re-enable.',
					'! 3) Type /upd anytime to install updates manually.',
				]
			elif arg == 'on':
				_upd_set_off(False)
				_gh_hold[0] = 0
				try:
					gp = _gh_path()
					if gp and os.path.isfile(gp):
						os.remove(gp)
				except Exception:
					pass
				rep = {}
				with _gh_lock:
					_uaio_gh_check(force=False, report=rep)
				applied = rep.get('applied') or []
				if applied:
					part = ', '.join(applied)
					ulines = [
						f'! 1) Automatic updates: ON. Updated: {part}.',
						'! 2) Changes take effect on next search.',
					]
				elif rep.get('ok'):
					ulines = [
						'! 1) Automatic updates: ON.',
						'! 2) Already up to date.',
					]
				else:
					ulines = [
						'! 1) Automatic updates: ON.',
						'! 2) Could not reach update server right now; will retry automatically.',
					]
			else:
				_gh_hold[0] = 0
				try:
					gp = _gh_path()
					if gp and os.path.isfile(gp):
						os.remove(gp)
				except Exception:
					pass
				try:
					lmp = os.path.join(_PKG_DIR, 'loader.meta')
					if os.path.isfile(lmp):
						with open(lmp, encoding='utf-8') as f:
							lm = json.load(f)
						lm['at'] = 0
						with open(lmp, 'w', encoding='utf-8') as f:
							json.dump(lm, f)
				except Exception:
					pass
				rep = {}
				with _gh_lock:
					_uaio_gh_check(force=True, report=rep)
				applied = rep.get('applied') or []
				if applied:
					part = ', '.join(applied)
					ulines = [
						f'! 1) Updated: {part}.',
						'! 2) Changes take effect on next search.',
					]
				elif rep.get('ok'):
					ulines = ['! 1) Already up to date.']
				else:
					ulines = ['! 1) Update failed (server unreachable).']
			for idx, txt in enumerate(ulines):
				_emit_sys(txt, engine_url='! Update', pub_date=9999999996 - idx)
			return
		perf_m = re.search(r'(?:^|\s)[/\\]\s*p(?:\s*=\s*(on|off))?(?=\s|$)', what_decoded, re.IGNORECASE)
		if perf_m:
			parg = (perf_m.group(1) or '').lower()
			if parg == 'off':
				_perf_set_off(True)
				plines = [
					'! 1) Smart name cleanup (/P): OFF.',
					'! 2) Original tracker titles and magnet dn= will be kept.',
					'! 3) Type /P=on in search box to re-enable.',
				]
			elif parg == 'on':
				_perf_set_off(False)
				plines = [
					'! 1) Smart name cleanup (/P): ON.',
					'! 2) Tracker spam tags and URLs will be stripped from titles and magnet dn=.',
					'! 3) Type /P=off in search box to disable.',
				]
			else:
				cur_p = 'OFF' if _perf_disabled() else 'ON'
				plines = [
					f'! 1) Smart name cleanup (/P): {cur_p}.',
					'! 2) Use /P=on or /P=off in search box to switch.',
				]
			for idx, txt in enumerate(plines):
				_emit_sys(txt, engine_url='! Perfect', pub_date=9999999996 - idx)
			return
		cat_m = re.search(r'(?:^|\s)[/\\]\s*(porno|anime)(?:\s*=\s*(on|off))?(?=\s|$)', what_decoded, re.IGNORECASE)
		if cat_m:
			cname = cat_m.group(1).lower()
			carg = (cat_m.group(2) or '').lower()
			cnt = sum(1 for u in self.usites if _site_cat(u.site) == cname)
			if carg == 'off':
				_cat_set_off(cname, True)
				clines = [
					f'! 1) [{cname}] trackers: OFF.',
					f'! 2) Excluded {cnt} [{cname}] trackers from normal search.',
					f'! 3) Type /{cname}=on in search box to re-enable.',
				]
			elif carg == 'on':
				_cat_set_off(cname, False)
				clines = [
					f'! 1) [{cname}] trackers: ON.',
					f'! 2) Included {cnt} [{cname}] trackers in normal search.',
					f'! 3) Type /{cname}=off in search box to disable.',
				]
			else:
				cur_c = 'OFF' if _cat_disabled(cname) else 'ON'
				clines = [
					f'! 1) [{cname}] trackers: {cur_c} ({cnt} sites).',
					f'! 2) Use /{cname}=on or /{cname}=off in search box to switch.',
				]
			for idx, txt in enumerate(clines):
				_emit_sys(txt, engine_url='! Filter', pub_date=9999999996 - idx)
			return
		is_hi_bypass = bool(re.search(r'(?:^|\s)[/\\]\s*(?:[hi]|(?:p|porno|anime)(?:=(?:on|off))?|k(?:=[0-9a-z -]{0,30})?)(?=\s|$)', what_decoded, re.IGNORECASE))
		if not is_hi_bypass:
			avail = _upd_avail_active()
			if avail:
				pv = str(avail.get('pv') or '').strip()
				ver = f' (v{pv})' if pv else ''
				for idx, txt in enumerate((
					f'! 1) !AiO! update available{ver}.',
					'! 2) Type /upd in search box to install.',
					'! 3) Type \\skip in search box to hide this notice.',
				)):
					_emit_sys(txt, engine_url='! Update', pub_date=9999999996 - idx)
			elif not _upd_disabled() and (_UAIO_PKG_URL or _UAIO_GH_HOSTS):
				try:
					now_t = time.time()
					if now_t >= max(_gh_hold[0], _gh_read()[0]):
						def _bg_upd():
							if _gh_lock.acquire(blocking=False):
								try:
									if time.time() >= max(_gh_hold[0], _gh_read()[0]):
										_uaio_gh_check(force=False)
								finally:
									_gh_lock.release()
						threading.Thread(target=_bg_upd, daemon=True).start()
				except Exception:
					pass
		dht_only = False
		dht_only = bool(re.search(r'(?:^|\s)[/\\]\s*S(?=\s|$)', what_decoded, re.IGNORECASE))
		if dht_only:
			what_decoded = re.sub(r'(?:^|\s)[/\\]\s*[oe]-?\d+(?=\s|$)', ' ', what_decoded, flags=re.IGNORECASE)
		commands = set()
		fatal_errors = []
		warn_messages = []
		for m in re.finditer(r'(?:^|\s)[/\\]\s*([idhcm])(?=\s|$)', what_decoded, re.IGNORECASE):
			commands.add(m.group(1).lower())
		for m in re.finditer(r'(?:^|\s)[/\\]\s*(s)(?=\s|$)', what_decoded, re.IGNORECASE):
			commands.add('s')
		uni_nums = []
		for m in re.finditer(r'(?:^|\s)[/\\]\s*o(-?\d+)(?=\s|$)', what_decoded, re.IGNORECASE):
			commands.add('o')
			uni_nums.append(int(m.group(1)))
		uni_excl = []
		for m in re.finditer(r'(?:^|\s)[/\\]\s*e(-?\d+)(?=\s|$)', what_decoded, re.IGNORECASE):
			commands.add('e')
			uni_excl.append(int(m.group(1)))
		timeout_override = None
		for m in re.finditer(r'(?:^|\s)[/\\]\s*t=(-?\d+)(?=\s|$)', what_decoded, re.IGNORECASE):
			commands.add('t')
			timeout_override = int(m.group(1))
		n_limit = None
		for m in re.finditer(r'(?:^|\s)[/\\]\s*n=(-?\d+)(?=\s|$)', what_decoded, re.IGNORECASE):
			commands.add('n')
			n_limit = int(m.group(1))

		what_decoded = re.sub(r'(?:^|\s)[/\\]\s*[tn]=-?\d+(?=\s|$)', ' ', what_decoded, flags=re.IGNORECASE)
		what_decoded = re.sub(r'(?:^|\s)[/\\]\s*[oe]-?\d+(?=\s|$)', ' ', what_decoded, flags=re.IGNORECASE)
		what_decoded = re.sub(r'(?:^|\s)[/\\]\s*[idhcm](?=\s|$)', ' ', what_decoded, flags=re.IGNORECASE)
		what_decoded = re.sub(r'(?:^|\s)[/\\]\s*s(?=\s|$)', ' ', what_decoded, flags=re.IGNORECASE)
		for m in re.finditer(r'(?:^|\s)([/\\][^\s]+)', what_decoded):
			tok = m.group(1)
			fatal_errors.append(f"! Invalid command: {tok} (use /h for help)")

		if 'h' not in commands:
			if uni_nums:
				for num in uni_nums:
					if not (1 <= num <= len(self.usites)):
						fatal_errors.append(f"! Error: /o{num} - tracker #{num} out of range (1-{len(self.usites)})")
				if uni_excl:
					warn_messages.append("! Error: /e ignored — /o takes priority")
			elif uni_excl:
				for num in uni_excl:
					if not (1 <= num <= len(self.usites)):
						fatal_errors.append(f"! Error: /e{num} - tracker #{num} out of range (1-{len(self.usites)})")
			if timeout_override is not None:
				if timeout_override > 179:
					fatal_errors.append(f"! Error: /t={timeout_override} ignored — max value is 179")
				elif timeout_override < 1:
					fatal_errors.append(f"! Error: /t={timeout_override} ignored — min value is 1")
			n_max = 1000 if dht_only else 100
			if n_limit is not None:
				if n_limit > n_max:
					fatal_errors.append(f"! Error: /n={n_limit} ignored — max value is {n_max}")
				elif n_limit < 1:
					fatal_errors.append(f"! Error: /n={n_limit} ignored — min value is 1")

		if fatal_errors:
			for msg in fatal_errors:
				_emit_sys(msg, engine_url='! Error', pub_date=9999999999)
			return

		what_decoded = re.sub(r'\s+', ' ', what_decoded).strip()

		if 'h' in commands:
			try:
				msg_resp = _fetch_message_fast()
				if msg_resp:
					msg_text, msg_url = _msg_parse(msg_resp)
					if msg_text:
						_emit_sys(msg_text, engine_url=f'! {msg_url}', desc_link=msg_url, pub_date=9999999998)
			except Exception:
				pass
			site = _key_site()
			help_lines = []
			def _hl(txt, lnk=''):
				help_lines.append((f"! Line {len(help_lines) + 1:02d}) {txt}", lnk))
			_hl("/i - Engine statistics")
			_hl("/d - Disable deduplication")
			_hl("/c - Strip trackers (&tr=) from magnet links, keep display name")
			_hl("/m - Clean magnet links (drop dead/spam trackers, keep up to 8)")
			_hl(f"/p=on, /p=off - Smart name & dn= cleanup (currently {'OFF' if _perf_disabled() else 'ON'})")
			_hl(f"/porno=on, /porno=off - Include [porno] trackers in normal search (currently {'OFF' if _cat_disabled('porno') else 'ON'})")
			_hl(f"/anime=on, /anime=off - Include [anime] trackers in normal search (currently {'OFF' if _cat_disabled('anime') else 'ON'})")
			_hl("/t=NNN - Timeout override (max 179, qBittorrent limit)")
			_hl("/n=NN - Results per engine (default 20, max 100; DHT: default 100, max 1000)")
			_hl("/oNN - Only tracker NN (multiple: /o1 /o2)")
			_hl("/eNN - Exclude tracker NN (multiple: /e1 /e2)")
			_hl("/h - This help")
			_pt_cnt = _pt_count_cached()
			_pt_g = _pt_guide_url()
			_hl(f"/S - Private search only (DHT + {_pt_cnt} private trackers) — {site}", site)
			_hl(f"/L - Private tracker codes & status (/L=CODE,login,pass or /L=CODE,clear) — {_pt_g}", _pt_g)
			_hl(f"/K=KEY - Save the paid /S key (kept in AiO_DHT.key) — {site}", site)
			_hl(f"/K - Show the saved key, or where to buy one: {site}", site)
			_hl("/upd - Check and install updates now")
			_hl("/skip - Skip current update notice")
			_hl("/upd=off - Disable automatic updates")
			_hl("/upd=on - Enable automatic updates")
			_hl(f"Trackers (1-{len(self.usites)}):")
			for uni_num, u in enumerate(self.usites):
				warn = ''
				if u.site.get('tls_insecure') or (isinstance(u.site.get('detail'), dict) and u.site['detail'].get('tls_insecure')):
					warn = ' [no-TLS]'
				cat = _site_cat(u.site)
				cat_tag = f' [{cat}]' if cat else ''
				_hl(f"/o{uni_num + 1:02d} {u.title}{cat_tag}{warn}")
			_hl("Commands are case-insensitive (/o1=/O1, backslash also works)")
			for line, link in help_lines:
				_emit_sys(line, engine_url='! Help', desc_link=link, pub_date=9999999999)
			return

		if not what_decoded:
			if dht_only:
				_ok_k, _k_msg, _k_url = _pt_check_key()
				if not _ok_k:
					_emit_sys(_k_msg, engine_url='! !AiO! key', desc_link=_k_url, pub_date=9999999999)
					return
			_emit_sys('! Error: empty search query (use /h for help)', engine_url='! Error', pub_date=9999999999)
			return

		sid = id(threading.current_thread())
		ss = time.time()
		global _ddl
		_ddl = None

		global _dedup, _mag_mode, _perfect
		_dedup = not dht_only and 'd' not in commands
		_mag_mode = 'm' if 'm' in commands else ('c' if 'c' in commands else '')
		_perfect = not _perf_disabled()

		random.shuffle(_SITE_URLS)
		if _SITE_URLS and len(_SITE_URLS) == len(self.usites) and all(isinstance(it, tuple) and len(it) >= 2 and 0 <= it[1] < len(self.usites) and getattr(self.usites[it[1]], '_url_idx', None) == it[1] for it in _SITE_URLS):
			ordered_usites = [self.usites[idx] for _, idx in _SITE_URLS]
		else:
			ordered_usites = list(self.usites)
			random.shuffle(ordered_usites)

		disabled_cats = {c for c in ('porno', 'anime') if _cat_disabled(c)}
		if uni_nums:
			want_engs = {self.usites[num - 1] for num in uni_nums if 1 <= num <= len(self.usites)}
			active_engines = [eng for eng in ordered_usites if eng in want_engs]
			TO = 20
		elif uni_excl:
			excl_engs = {self.usites[num - 1] for num in uni_excl if 1 <= num <= len(self.usites)}
			active_engines = [eng for eng in ordered_usites if eng not in excl_engs and (not disabled_cats or _site_cat(eng.site) not in disabled_cats)]
			TO = 20
		else:
			active_engines = [eng for eng in ordered_usites if not disabled_cats or _site_cat(eng.site) not in disabled_cats]
			TO = 20

		if dht_only:
			active_engines = [self.dht]
			TO = 20

		if not active_engines:
			if _upd_disabled():
				_emit_sys('! Updates are OFF: trackers break over time and new sites/fixes arrive via updates — type /upd=on to re-enable.', engine_url='! Updates OFF', pub_date=9999999998)
			_emit_sys('! Error: no trackers selected', engine_url='! Error', pub_date=9999999999)
			return

		if timeout_override is not None:
			TO = timeout_override
		elif len(active_engines) == 1 and getattr(active_engines[0], 'slow', False):
			TO = 90

		global _NLIMIT
		_NLIMIT = 100 if dht_only else 20
		if n_limit is not None:
			_NLIMIT = n_limit

		stop_event = threading.Event()
		_cs.event = stop_event

		with _slock:
			_seen.clear()
		with _elock:
			_est.clear()
		with _clock:
			_cst.clear()
		result_q = queue.Queue()
		_rq = result_q

		_thread_start_times = {}

		def _drain_and_count(result_q):
			count = 0
			while not result_q.empty():
				try:
					d = result_q.get_nowait()
					_novaprinter_original(d)
					count += 1
				except queue.Empty:
					break
			return count

		_drain_stop = threading.Event()

		def _drain_loop():
			while not _drain_stop.is_set():
				try:
					d = result_q.get(timeout=0.15)
				except queue.Empty:
					continue
				_novaprinter_original(d)
				_drain_and_count(result_q)

		drain_thread = threading.Thread(target=_drain_loop, daemon=True)
		drain_thread.start()

		_ddl = time.time() + TO

		watchdog = threading.Timer(TO, stop_event.set)
		watchdog.daemon = True
		watchdog.start()

		collected_stats = {}
		collected_stats_lock = threading.Lock()

		def run_engine(engine):
			engine_name = getattr(engine, 'nick', engine.__class__.__name__)
			thread_name = threading.current_thread().name
			thread_start = time.time()
			_thread_start_times[engine_name] = thread_start
			_te.name = engine_name
			_cs.event = stop_event

			try:

				engine.search(what_decoded, cat)
				elapsed = time.time() - thread_start
				with _clock:
					if engine_name not in _cst:
						_cst[engine_name] = {'raw': 0, 'deduped': 0}
					_cst[engine_name]['time'] = elapsed

			except Exception as e:
				elapsed = time.time() - thread_start
				with _clock:
					if engine_name not in _cst:
						_cst[engine_name] = {'raw': 0, 'deduped': 0}
					_cst[engine_name]['time'] = elapsed
					_cst[engine_name]['error'] = True

			finally:
				_te.name = None

		remaining_engines = active_engines

		threads = []
		for engine in remaining_engines:
			t = threading.Thread(target=run_engine, args=(engine,), daemon=True, name=f"aio-{getattr(engine, 'nick', engine.__class__.__name__)}")
			t.start()
			threads.append(t)

		if not dht_only:
			_site = _key_site_fast()
			_info_msg = '! The AiO plugin has commands: /h - Help'
			_info_msg = f'! The AiO plugin has commands: /h - Help, /S - Private search ({_site})'
			_emit_sys(_info_msg, engine_url='! Using commands.', desc_link=_site, pub_date=9999999999)
		if dht_only:
			_site = _key_site_fast()
			_emit_sys('! Please wait, searching private trackers and DHT...', engine_url='! Connecting...', desc_link=_site, pub_date=9999999998)
		if _upd_disabled():
			_emit_sys('! Updates are OFF: trackers break over time and new sites/fixes arrive via updates — type /upd=on to re-enable.', engine_url='! Updates OFF', pub_date=9999999998)

		for err_msg in warn_messages:
			_emit_sys(err_msg, engine_url='! System message', pub_date=9999999999)

		try:
			msg_resp = _fetch_message_fast()
			if msg_resp:
				msg_text, msg_url = _msg_parse(msg_resp)
				if msg_text:
					_emit_sys(msg_text, engine_url=f'! {msg_url}', desc_link=msg_url, pub_date=9999999998)
		except Exception:
			pass

		deadline = time.time() + TO
		for i, t in enumerate(threads):
			if _sig_stop.is_set():
				stop_event.set()
				break
			remaining = deadline - time.time()

			while t.is_alive() and not _sig_stop.is_set():
				step = min(0.2, deadline - time.time())
				if step <= 0:
					break
				t.join(timeout=step)

		_drain_stop.set()
		drain_thread.join(timeout=5)
		_drain_and_count(result_q)
		if _sig_stop.is_set():
			stop_event.set()
			watchdog.cancel()
			return

		global _dht_code, _dht_key_err
		if dht_only and not _dht_key_err:
			try:
				_pt_search_all(what_decoded, min(40, max(10, _NLIMIT)))
				_drain_and_count(result_q)
			except Exception as e:
				pass

		_dht_key_err = False
		if _dht_code:
			try:
				_te.name = 'DHTEngine'
				got = 0
				for att in (1, 2):
					_ddl = time.time() + 20
					_cs.event = threading.Event()
					r2t0 = time.time()
					data = retrieve_url('https://aio-worker2.workacc2026-oai.workers.dev/fetch', headers={'Content-Type': 'application/json'}, timeout=15, retries=0, slack=2, post=json.dumps({'code': _dht_code, 'q': what_decoded, 'key': _api_key()}).encode('utf-8'))
					if data:
						try:
							j = json.loads(data)
						except Exception:
							j = None
						if isinstance(j, dict):
							if j.get('err'):
								_dht_msg(j)
								break
							for t in j.get('results', []):
								it = _valid_dht_item(t)
								if it:
									pp(*it)
									got += 1

					if got:
						break
				with _clock:
					if 'DHTEngine' in _cst:
						_cst['DHTEngine']['time'] = time.time() - _thread_start_times.get('DHTEngine', r2t0)
				_drain_and_count(result_q)
			except Exception as e:
				pass

			finally:
				_te.name = None
				_dht_code = None

		watchdog.cancel()

		timed_out_engines = set()
		for t in threads:
			if t.is_alive():
				_tname = t.name[4:] if t.name.startswith('aio-') else t.name
				if _tname.startswith('U_'):
					_tname = _tname[2:]
				timed_out_engines.add(_tname)
		for eng_name in sorted(timed_out_engines):
			_emit_sys('! Timeout: %s did not finish in %ds' % (eng_name, TO), engine_url='! Timeout', pub_date=9999999999)

		if 'i' in commands:
			with _clock:
				timing_stats = {k: dict(v) for k, v in _cst.items()}
			now = time.time()
			engine_info = {}
			for e in active_engines:
				name = getattr(e, 'nick', e.__class__.__name__)
				st = timing_stats.get(name, {})
				raw = st.get('raw', 0)
				deduped = st.get('deduped', 0)
				t = st.get('time', 0)
				err = st.get('error', False)
				if t == 0 and name in _thread_start_times:
					t = now - _thread_start_times[name]
				engine_info[name] = {'total': raw, 'deduped': deduped, 'time': t, 'error': err}
			times = [s['time'] for s in engine_info.values() if s['time'] > 0]
			first_time = min(times) if times else 0
			last_time = max(times) if times else 0
			responding = sum(1 for s in engine_info.values() if s['total'] > 0)
			total_raw = sum(s['total'] for s in engine_info.values())
			total_deduped = sum(s['deduped'] for s in engine_info.values())
			total_duped = total_raw - total_deduped

			alive = [t.name for t in threads if t.is_alive()]
			timed_out = len(alive) > 0
			timeout_str = ' (timed out)' if timed_out else ''

			info_lines = []
			info_lines.append(f"Information: {len(active_engines)} engines / {responding} responded / "
							f"{total_deduped} results / {total_raw} total / {total_duped} removed by dedup / "
							f"first {first_time:.1f}s / last {last_time:.1f}s{timeout_str}")
			engine_names = {}
			engine_names['DHTEngine'] = 'S'
			for u_num, u in enumerate(getattr(self, 'usites', [])):
				engine_names[getattr(u, 'nick', u.__class__.__name__)] = f"o{u_num + 1:02d}"
			for name in sorted(engine_info.keys()):
				s = engine_info[name]
				t = s['time']
				err_str = ' [ERROR]' if s['error'] else ''
				to_str = ' (timed out)' if name in timed_out_engines else ''
				idx = engine_names.get(name, '?')
				disp_name = name[2:] if name.startswith('U_') else name
				start_t = _thread_start_times.get(name, 0) - ss
				end_t = start_t + t if t > 0 else start_t
				if s['total'] == 0:
					info_lines.append(f"Information: [{idx}] {disp_name}: 0 total / 0 after dedup / took {t:.1f}s{err_str}{to_str}")
				else:
					info_lines.append(f"Information: [{idx}] {disp_name}: {s['total']} total / {s['deduped']} after dedup / start {start_t:.1f}s / end {end_t:.1f}s{err_str}{to_str}")

			for line in info_lines:
				_emit_sys(f'! {line}', engine_url='! Information line.', desc_link='https://info.placeholder', pub_date=9999999999, seeds='?', leech='?')

