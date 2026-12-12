# Site descriptions — `aio/1` format

Plain JSON. At the top — the format version and the description set version, then the list of sites. Example values below come from live descriptions (`Config.aio` — 68 trackers; sorted alphabetically).

```json
{"format": "aio/1", "adc": 4, "v": "648c1c97691a", "sites": [...]}
```

`format` — the format version. A foreign version = the whole file is skipped. `adc` — the description set version. Grows with releases. `v` — a fingerprint of the set (service field).
`sites` — the description list. Order sets the numbering (alphabetical order).

## Distribution and Security

Descriptions are supplied in the single signed file `Config.aio` along with the plugin. For security reasons, third-party `*.aio` files are not loaded. On plugin update, `Config.aio` is verified with an RSA-2048 signature and automatically maintained up to date.

A broken site is skipped one by one, `enabled: false` — silently.

## How to check

Check with a regular search through `nova2.py`. The test query is `Home`.
Your site's number comes from `/h` help or the `/i` summary (form `[oNN]`) — re-check it first, numbers shift when sites are added or sorted.

```powershell
$nova2 = "$env:LOCALAPPDATA\qBittorrent\nova3\nova2.py"
python $nova2 aio "all" "/o07 /i /t=20 Home"
```

- `/oNN` — search only site number NN (several separated by space);
- `/eNN` — exclude site number NN;
- `/i` — summary at the end (what each site gave);
- `/t=20` — timeout, `/n=20` — answers per site.

## Operator reference

Field rule: a string = a group name (`"seeds"` = group `seeds`); a dictionary = an exact description; a list of dictionaries = first non-empty wins. Date rule for lists: first successful wins. Names and values are case-sensitive — write them lowercase as in the examples.

### Site frame

- `key` — the site's short key. Example: `"rutor"`.
- `name` — the human name, shown in `/i`. Example: `"Rutor"`.
- `site` — the site root, `prefix: site` is glued to it. Example: `"https://rutor.info/"`.
- `search` — the search address addition with `{q}`/`{page}`. Example: `"search/{page}/0/000/0/{q}"` (rutor); `"{mirror}/search/{q}/{page}/99/0"` (tpb).
- `extends` — inheritance: take everything from another key, your own wins. Example: `"nyaa"` (sukebei inherits nyaa whole, changes only the address).
- `enabled` — `false` = skip the site silently.
- `slow` — marks a slow site, it gets a 90 s solo timeout. Example: `true` (elite, apache, rede, linuxtracker, tdd).
- `timeout` — page read timeout, seconds. Default 15. Example: `120` (sluggish sites).
- `max_results` — per-site result cap. Default is the common one (20).
- `headers` — custom request headers. Example: `{"Cookie": "check=please_dont_scrape_the_site"}` (academic); `{"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}` (yts).
- `cookies` — cookies as a dictionary, glued into the Cookie header. Example: `{"uid": "12345"}`.
- `encoding` — response decoding instead of UTF-8. Example: `"windows-1251"` (trackers with a legacy encoding).
- `post` — POST form body (`{q}` inside values is substituted). Example: `{"term": "{q}"}`.
- `post_json` — POST body as JSON. Example: `{"query": "{q}"}`.
- `mirrors` — mirror list to try in turn. Example: tpb's 7 addresses (`"https://tpb.party"`, …).
- `delay` — pause between pages, seconds. Example: `0.5` (sktorrent, nyaa); `1` (elite).
- `session` — session mode: `"previous"` = Referer from the previous address, `"site"` = Referer from the site root.
- `prepare` — a chain of pre-requests before searching. Example: `[{"fetch": "/"}, {"token": {...}}]` (apache, rede, snowfl).
- `fetch` — a chain step: download an address. Example: `"/"` (apache); `"{script}"` (snowfl as second step).
- `token` — cut a piece out of a page and keep it: `{pattern, save_as}`. Example: `{"pattern": "name=\"token\" value=\"([^\"]+)\"", "save_as": "token"}` (apache).

### Pages `pages`

- `pages.mode` — paging style: `counter` (counter), `none` (single page), `next` (follow the link). Example: `"counter"` (rutor); `"none"` (neko, kickass); `"next"` (apache, rede).
- `pages.start` — which page to start the counter from. Example: `1` (rutor); `0` (tpb, subs).
- `pages.first_page` — a special first-page address (no number). Example: `"?s={q}"` (elite).
- `pages.max_pages` — page ceiling. Example: `10` (sktorrent, yts); `3` (torrenttip).
- `pages.stop_after_empty` — stop after N empty pages in a row. Example: `2` (tpb).
- `pages.stop_on_seen` — stop when already-seen links start coming. Example: `1` (elite, linuxtracker).
- `pages.min_found` — a page counts as short when it has fewer rows. Example: `75` (nyaa).
- `pages.next` — how to find the “next” link: `{pattern}`. Example: `"href=\"((?:https://apachetorrents\\.com)?/pesquisa/[^\"]*?/pagina/(\\d+)/[^\"]*)\""` (apache, rede).

### List `list`

- `list.kind` — parse style: `table` (regex over the page), `split` (cut into pieces + regex per piece), `cells` (table by cells), `json` (path to the list). Example: `"table"` (rutor, elite, torrenttip); `"split"` (kickass, nyaa, tpb); `"cells"` (dmhy); `"json"` (neko, yts, anilibria).
- `list.rows` — row regex with named groups, or a dotted path (empty = the whole document). Example: path `"data.results"` (neko); `"data.movies"` (yts); `""` (animetosho, subs); a list of two regexes (sktorrent).
- `list.split` — cutting into pieces before `rows`. Example: `"<tr[^>]*>(.*?)</tr>"` (nyaa, kickass).
- `list.must_contain` — keep only pieces with this substring. Example: `"/torrent/"` (tpb).
- `list.table` — cut the table out first: in `split` form (example: `"<table id=\"searchResult\"[^>]*>(.*?)</table>"` at tpb) and in `cells` form (example: the `topic_list` table at dmhy).
- `list.row` — row cutting in `cells` form. Example: `"<tr[^>]*>(.*?)</tr>"` (dmhy).
- `list.cell` — the cell pattern: in tpb's `split` form (`"<td align=\"right\">([^<]+)</td>"` — fields `{cell: N}` take size/seeds from it), in `cells` form — cell cutting (`"<td[^>]*>(.*?)</td>"`, dmhy).
- `list.min_cells` — minimum cells per row (`cells` form). Example: `7` (dmhy).
- `list.seen_pattern` — the already-seen marker (page dedup and stop). Example: `"/torrent/(\\d+)/"` (tpb); `"torrent([^\"]*)"` (apache, rede).
- `list.dict_values` — the list is a dictionary's values, not an array. Example: `true` (subs).
- `list.nested` — inside each record go down into a sub-list. Example: `"torrents"` (yts); `"downloads"` (subs).
- `list.parent_fields` — remember parent fields for each sub-row. Example: `{"ptitle": {"path": "title_long", ...}, "purl": "url", "pyear": "year"}` (yts).
- `list.remember_as` — what counts as seen (templates). Example: `[{"template": "{purl}"}, {"template": "{ptitle}|{pyear}"}]` (yts).
- `list.skip_if_seen` — skip a sub-row if already seen. Example: `[{"template": "{u}"}, {"template": "{title}|{year}"}]` (yts, second source).
- `list.max_rows` — row ceiling. Example: `10` (yts, second source).
- `list.skip` — skip a whole JSON response: `{path, eq}`. Example: `{"path": "name", "eq": "No results returned"}` (tpb, apibay).

### Fields `fields` and their tricks

Result fields: `link` (magnet, `.torrent` or detail address), `name`, `size`, `seeds`, `leech`, `details` (the release page), `date`. An empty string = “nothing to take, it comes from detailing”. Example: `"link": "mag_link"` (rutor); `"link": "", "size": ""` (elite, apache — magnet and size only from the detail page).

- `group` — take a named group from `rows`. Example: `{"group": "name", "unescape": 1}` (rutor, kickass, nyaa).
- `path` — take a JSON field by name. Example: `{"path": "title"}` (neko, animetosho).
- `cell` — take a cell by number. Example: `{"cell": 0, ...}` — size, `{"cell": 1, ...}` — seeds (tpb).
- `pattern` — search the row text, not the groups. Example: `{"pattern": "<nobr>(\\d{4}-\\d{2}-\\d{2})</nobr>", ...}` (academic, date); `{"pattern": "href=\"(magnet:[^\"]+)\""...}` (nyaa, first of two).
- `template` — build a string from context fields. Example: `{"template": "torrents/{id}", "prefix": "site"}` (neko, details); `{"template": "{ptitle} [{quality}] [{video_codec}] [YTS]"}` (yts, name).
- `const` — a constant stub. Example: `{"const": "?"}` — seeds with no data (mikan, acgrip, subs); `{"const": "-1"}` — unknown size (elite, tdd).
- `strip` — drop tags and edge whitespace. Example: `1` (kickass, sktorrent, nyaa).
- `unescape` — expand entities (`&amp;` and the like). Example: `1` (rutor name, academic name).
- `replace` — plain replacements in the string. Example: `[["&nbsp;", " "]]` (rutor size, tpb size/date).
- `prefix` — glue the site root on. Example: `"site"` (rutor details from `desc_link`; neko details; nyaa details).
- `alternatives` — alternative JSON paths. Example: `["auto_title"]` (neko name); `["created_at"]` (neko date); `["title"]` (yts `ptitle`).
- `default` — value when empty. Example: `"Unknown"` (neko name); `0` (neko size/seeds); `"?"` (seeds); `"-1"` (size).
- `default_template` — a template stub. Example: `"{dname}"` (anilibria, follow-up: name from document fields).
- `to_int` — cast to integer. Example: `1` (neko `filesize`/`seeders`; animetosho `total_size`).
- `to_int_or` — to integer, else the stub. Example: `"?"` (tpb/nyaa seeds with commas).
- `no_comma` — drop commas from a number. Example: `1` (tpb, nyaa seeds like `1,234`).
- `first_word` — a cell's first word. Example: `{"cell": 0, "strip": 1, "first_word": 1}` (dmhy date).
- `first_line` — a cell's first line. Example: `{"cell": 2, "strip": 1, "first_line": 1}` (dmhy name).
- `basename` — a path's tail (the address's last piece). Example: a name from a `/torrent/123/title.html` link.
- `skip_if_empty` — skip a row missing these fields. Example: `["name"]` (acgrip).
- `query_as_name` — when the name is empty, substitute the query. Example: `1` (linuxtracker).
- `unwrap` — strip a wrapper off a link: `{prefix, param}`. Example: `{"prefix": "https://mylink.cloud/", "param": "url"}` (kickass).
- `magnet_name` — take the name from the magnet: `raw` as is, `clean` cleaned up. Example: `"raw"` (kickass name, tpb second branch, elite second branch); `"clean"` (apache/rede name from detailing).
- `from_base32` — build a magnet from a base32 hash group. Example: `"b32"` (animetosho, second source, group `b32` of form `[A-Z2-7]{32}`).
- `magnet_param` — pull a value out of the magnet (parameter name). Example: `"xl"` (subs size from the magnet's parameter).

### Magnet building `magnet`

- `magnet.hash` — the hash: a group, a path or a template. Example: `"hid"` (academic, group from a `/details/<40 hex>` link); `"lh"` (sktorrent); `"hash"` (yts) + `"display_name": "{ptitle}"`.
- `magnet.display_name` — the name for the magnet, often a template. Example: `"name"` (sktorrent); `"{name}"` (neko); `"{ptitle}"` (yts); `"slug"` (lime).
- `magnet.trackers` — add trackers. Example: `["udp://tracker.opentrackr.org:1337"]` (sktorrent); academic's three trackers.
- `magnet.hash.pattern` — cut the hash out of a piece with a regex. Example: `"magnet:\\?xt=urn:btih:([a-fA-F0-9]{40})"` (yts, `multi_rows` detailing).

### Address substitutions

- `{q}` — the query; `{page}` — the page number. Example — almost everywhere (`"search/{page}/.../{q}"`).
- `{token}` — a piece taken in `prepare`. Example: `"/index.php?hp_bot_check=&token={token}&busca={q}"` (apache, rede).
- `{rand8}`/`{ms}` — a random string and milliseconds (against caching). Example: `"{token}/{q}/{rand8}/0/SEED/NONE/1?_={ms}"` (snowfl).
- `{mirror}` — a mirror from `mirrors`. Example: `"{mirror}/search/{q}/{page}/99/0"` (tpb).
- Context fields — any group/`parent_fields`/token inside `{...}`. Example: `"{card}"` (torrenttip details); `"{purl}"` (yts details); `"{alias}"` in `followup.url` (anilibria).

### Dates `date`

- `from_parent` — take the date from the parent (with `nested`). Example: `1` + `"path": "release_date"` (subs); `1` + `"path": "date_uploaded_unix"` (yts).
- `formats` — explicit date masks. Example: `["%d.%m.%Y", "%d-%b-%y", "%d-%m-%Y"]` (rutor); `["%Y-%m-%d"]` (academic).
- `unix` — seconds since the epoch. Example: `1` for `"ts"` (nyaa); `"timestamp"` (animetosho); `"added"` (tpb); `"date_uploaded_unix"` from the parent (yts).
- `ms` — milliseconds since the epoch. Example: `1` for `"uploaded_at"` (neko).
- `div` — divide a number by a divisor (general case; `ms` is a special one). Example: `1024`.
- `iso` — an ISO date as is. Example: `1` (apache `article:published_time`, rede, anilibria `created_at`).
- `rfc2822` — a feed date. Example: `1` (mikan, acgrip `pubDate`).
- `months` — month names + `formats`. Example: Portuguese 12 months (apache: `janeiro…dezembro` + `"%d %m %Y"`).
- `words` — day shifts from words. Example: `{"Today": 0, "Y-day": -1}` (tpb); `{"Today": 0, "Yesterday": -1, "Y-day": -1}` (lime, tdd).
- `ago` — “N minutes/hours/days ago”: `{regex: seconds per unit}`. Example: lime/tdd's six rules (`"(\\d+)\\s+minutes?\\s+ago": 60`, `hours`: 3600, `days`: 86400, `weeks`: 604800, `months`: 2592000, `years`: 31536000).
- A date as a list — first non-zero wins. Example: apache (ISO date, else the Portuguese one).

### Detailing `detail`

First links are gathered from the list, then card pages go in batches. Detail fields use the same tricks (`magnet/size/name/date/...`); empty in the list + filled in detailing = normal. Frame example: elite/apache/rede/linuxtracker/tdd.

- `detail.batch` — batch width. Example: `15` (elite, linuxtracker, tdd); `8` (byrut); `30` (apache); `20` (rede).
- `detail.batch_pause` — pause between batches. Example: `1` (torrenttip).
- `detail.timeout` — card timeout. Example: `15` (all detailing sites).
- `detail.sequential` — go strictly one by one, no parallelism. Example: `1` (yts, second-source detailing).
- `detail.multi` — take several magnets from a page, not one. Example: `1` (rede).
- `detail.magnet/size/name/date` — what to take from a detail page. Example: `magnet: "href=\"(magnet:\\?xt=urn:btih:[^\"]+)\""` (worldtor, tdd); elite: `size: [{"pattern": "xl=(\\d+)"}, {"const": "-1"}]`, `name: [{"pattern": "<h1[^>]*>([^<]+)</h1>"}, {"magnet_name": "raw"}]`; apache: `name: [{"magnet_name": "clean"}]`, `date` as a list (iso + Portuguese).
- `detail.multi_rows` — several results from one detail page: `{rows, window, fields}`. Example: `"rows": "modal-quality-(?P<q>720p|1080p|2160p|480p|3D)", "window": 2500`, inside `link.magnet.hash.pattern` + `name.template "{name} [{q}] [YTS]"` + `size.pattern "File size..."` (yts).

### Second source, fallback, follow-ups, resolve

- `second_source` — a second address on the same site: `{search, pages, list, fields}` (+ its own `detail`). Always runs; with `if_empty` (only when the first is empty) and `if_fewer_than: N` (only when the first gave fewer than N). Example without conditions: animetosho's HTML top-up (`"https://animetosho.org/search?q={q}"`, 4 pages, `from_base32`); yts's AJAX top-up (`"https://yts.gg/ajax/search?query={q}"` + its own `detail.sequential` with `multi_rows`).
- `fallback` — a backup source for when the main and second results are empty. Example: tpb's apibay (`"https://apibay.org/q.php?q={q}&cat=0"`, `list.kind: json`, `skip`, magnet built from `info_hash`, `unix` date from `added`).
- `followup` — a follow-up request per row: `{url, rows, unique_on, document_fields, fields}`. Example: anilibria (`"url": "https://anilibria.top/api/v1/anime/releases/{alias}"`, `"rows": "torrents"`, `"unique_on": "hash"`, `"document_fields": {"dname": {"path": "name.english", ...}}`, inside `name.path: label` + `default_template: {dname}`, `iso` date from `created_at`).
- `resolve` — run a `.torrent` link through the resolver into a hash: `{url_pattern, hash_pattern}`. Example: `{"url_pattern": "\\.torrent"}` (acgrip); `{"url_pattern": "_archive\\.torrent"}` (internetarchive); `{"url_pattern": "\\.torrent", "hash_pattern": "/([a-fA-F0-9]{40})\\.torrent"}` (mikan).
