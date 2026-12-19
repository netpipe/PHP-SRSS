<?php
/*
 * carss.php — single-file encrypted Tiny Tiny RSS–style reader
 *
 * Stack:    PHP 8.1+ (pdo_sqlite, openssl, curl, simplexml, dom)
 * Storage:  SQLite (WAL), article bodies encrypted with AES-256-GCM
 * Auth:     session login, bcrypt password hashes
 * API:      tt-rss compatible JSON API at ?op=api  (login, getFeeds,
 *           getCategories, getHeadlines, getArticle, updateArticle,
 *           subscribeToFeed, unsubscribeFeed, getUnread, ...)
 * Web UI:   built-in, no external assets
 *
 * Cron:     GET/POST ?op=cron&key=<CRON_KEY>   (lazy updates also run
 *           automatically from the web UI)
 * Also:     OPML import/export, refresh interval (site default + per feed),
 *           user accounts (registration on/off, admin page), themes + own CSS,
 *           drag & drop ordering of feeds and categories
 */

/* ---------------------------- configuration ---------------------------- */
const DATA_DIR            = __DIR__ . '/data';
const ACCESS_KEY          = '';                     // master key; '' = auto-generate DATA_DIR/.key
const CRON_KEY            = 'change-me-cron';       // '' disables ?op=cron
const SESSION_LIFETIME    = 604800;                 // 7 days
const FETCH_TIMEOUT       = 12;                     // seconds per feed (dead feeds don't hold a refresh for long)
const MAX_FETCH_BYTES     = 2 * 1024 * 1024;
const MAX_ARTICLES_PER_FEED = 500;
const PURGE_DAYS          = 60;                     // purge READ articles older than this (0 = keep)
const USER_AGENT          = 'Mozilla/5.0 (compatible; carss/1.0)';
const APP_VERSION         = '1.0';
const API_LEVEL           = 14;
const REFRESH_FLOOR       = 900;                    // min seconds between auto-refreshes per feed
const RSS_KEY             = 'change-me-rss';        // old shared key for ?op=rss&key=...&uid=  - ignored while it is the default;
                                                    // every user now has their own starred-RSS link (Settings)
const BLOCK_PRIVATE_FEEDS = true;                   // only admins may subscribe to feeds on local / private network addresses
const UPDATE_BUDGET       = 25;                     // seconds of fetching per refresh request (the rest continues in the next one)
const FORCE_REFRESH_GAP   = 60;                     // the Refresh button re-fetches a feed at most once a minute
/* ------------------------------- bootstrap ------------------------------ */
error_reporting(E_ALL);
ini_set('display_errors', '0');
if (!function_exists('openssl_encrypt')) exit('openssl extension is required.');
if (!extension_loaded('pdo_sqlite'))     exit('pdo_sqlite extension is required.');

function ensure_data_dir(): void {
    if (!is_dir(DATA_DIR)) {
        mkdir(DATA_DIR, 0700, true);
        file_put_contents(DATA_DIR . '/.htaccess', "Require all denied\n");
        file_put_contents(DATA_DIR . '/index.html', '');
    }
}

function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        ensure_data_dir();
        $pdo = new PDO('sqlite:' . DATA_DIR . '/tinytt.sqlite');
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        $pdo->exec('PRAGMA journal_mode=WAL');
        $pdo->exec('PRAGMA synchronous=NORMAL');
        $pdo->exec('PRAGMA busy_timeout=5000');
        $pdo->exec('PRAGMA foreign_keys=ON');
    }
    return $pdo;
}

function init_schema(): void {
    db()->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  login TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pwd_hash TEXT NOT NULL,
  access_level INTEGER NOT NULL DEFAULT 0,
  created TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS categories(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_uid INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  UNIQUE(owner_uid,title));
CREATE TABLE IF NOT EXISTS feeds(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_uid INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  category_id INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  site_url TEXT NOT NULL DEFAULT '',
  feed_url TEXT NOT NULL,
  last_updated INTEGER NOT NULL DEFAULT 0,
  update_interval INTEGER NOT NULL DEFAULT 0,
  UNIQUE(owner_uid,feed_url));
CREATE TABLE IF NOT EXISTS articles(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
  guid TEXT NOT NULL,
  updated INTEGER NOT NULL,
  unread INTEGER NOT NULL DEFAULT 1,
  starred INTEGER NOT NULL DEFAULT 0,
  data TEXT NOT NULL,
  UNIQUE(feed_id,guid));
CREATE INDEX IF NOT EXISTS ix_articles_feed   ON articles(feed_id,updated);
CREATE INDEX IF NOT EXISTS ix_articles_unread ON articles(unread);
CREATE INDEX IF NOT EXISTS ix_feeds_owner     ON feeds(owner_uid);
SQL);
}

/* ------------------------------ encryption ------------------------------ */
function master_key(): string {
    static $k = null;
    if ($k !== null) return $k;
    if (ACCESS_KEY !== '') {
        $k = hash('sha256', 'tinytt/v1|' . ACCESS_KEY, true);
        return $k;
    }
    $f = DATA_DIR . '/.key';
    if (!is_file($f)) { file_put_contents($f, bin2hex(random_bytes(32))); chmod($f, 0600); }
    $k = hash('sha256', 'tinytt/v1|' . trim((string)file_get_contents($f)), true);
    return $k;
}

function encrypt(string $plain): string {
    $iv = random_bytes(12); $tag = '';
    $ct = openssl_encrypt($plain, 'aes-256-gcm', master_key(), OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ct === false) throw new RuntimeException('encryption failed');
    return base64_encode($iv . $tag . $ct);
}

function decrypt(string $b64): string {
    $raw = base64_decode($b64, true);
    if ($raw === false || strlen($raw) < 29) return '';
    $iv = substr($raw, 0, 12); $tag = substr($raw, 12, 16); $ct = substr($raw, 28);
    $pt = openssl_decrypt($ct, 'aes-256-gcm', master_key(), OPENSSL_RAW_DATA, $iv, $tag);
    return $pt === false ? '' : $pt;
}

/* -------------------------------- helpers ------------------------------- */
function user_count(): int { return (int)db()->query('SELECT COUNT(*) FROM users')->fetchColumn(); }

function find_user(string $login): ?array {
    $st = db()->prepare('SELECT * FROM users WHERE login = ?');
    $st->execute([$login]);
    $r = $st->fetch();
    return $r ?: null;
}

function user_row(int $uid): ?array {
    $st = db()->prepare('SELECT * FROM users WHERE id = ?');
    $st->execute([$uid]);
    $r = $st->fetch();
    return $r ?: null;
}

function user_level(int $uid): int {
    $st = db()->prepare('SELECT access_level FROM users WHERE id = ?');
    $st->execute([$uid]);
    return (int)($st->fetchColumn() ?: 0);
}

function sess_uid(): int { return (int)($_SESSION['uid'] ?? 0); }

function ensure_csrf(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));
    return $_SESSION['csrf'];
}

function count_unread(int $uid): int {
    $st = db()->prepare('SELECT COUNT(*) FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE f.owner_uid=? AND a.unread=1');
    $st->execute([$uid]); return (int)$st->fetchColumn();
}
function count_starred(int $uid): int {
    $st = db()->prepare('SELECT COUNT(*) FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE f.owner_uid=? AND a.starred=1');
    $st->execute([$uid]); return (int)$st->fetchColumn();
}
function count_fresh(int $uid): int {
    $st = db()->prepare('SELECT COUNT(*) FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE f.owner_uid=? AND a.updated>=?');
    $st->execute([$uid, time() - 86400]); return (int)$st->fetchColumn();
}
function count_feeds(int $uid): int {
    $st = db()->prepare('SELECT COUNT(*) FROM feeds WHERE owner_uid=?');
    $st->execute([$uid]); return (int)$st->fetchColumn();
}
function count_due(int $uid): int {
    $st = db()->prepare('SELECT COUNT(*) FROM feeds f WHERE owner_uid=? AND ' . due_sql());
    $st->execute(array_merge([$uid], due_params())); return (int)$st->fetchColumn();
}
function cat_unread(int $uid, int $cat): int {
    $st = db()->prepare('SELECT COUNT(*) FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE f.owner_uid=? AND f.category_id=? AND a.unread=1');
    $st->execute([$uid, $cat]); return (int)$st->fetchColumn();
}
function feed_exists(int $uid, string $url): bool {
    $st = db()->prepare('SELECT id FROM feeds WHERE owner_uid=? AND feed_url=?');
    $st->execute([$uid, $url]); return (bool)$st->fetch();
}
function owner_cat(int $uid, int $cat): int {
    if ($cat <= 0) return 0;
    $st = db()->prepare('SELECT id FROM categories WHERE id=? AND owner_uid=?');
    $st->execute([$cat, $uid]);
    return $st->fetch() ? $cat : 0;
}
function feed_title(int $fid): string {
    $st = db()->prepare('SELECT title, feed_url FROM feeds WHERE id=?');
    $st->execute([$fid]);
    $r = $st->fetch();
    return $r ? ($r['title'] !== '' ? $r['title'] : $r['feed_url']) : '';
}
function csv_ids(string $s): array {
    return array_values(array_filter(array_map('intval', explode(',', $s)), fn($v) => $v > 0));
}

/* --------------------------- article querying --------------------------- */
function scope_where(int $uid, int $fid): array {
    $w = ['f.owner_uid = ?']; $p = [$uid];
    if ($fid > 0)            { $w[] = 'a.feed_id = ?'; $p[] = $fid; }
    elseif ($fid === -1)       $w[] = 'a.starred = 1';
    elseif ($fid === -3)     { $w[] = 'a.updated >= ?'; $p[] = time() - 86400; }
    elseif ($fid === -4)     { /* all */ }
    else throw new RuntimeException('bad feed id');
    return [implode(' AND ', $w), $p];
}

function headlines_query(int $uid, int $fid, string $view, int $limit, int $since = 0): array {
    [$w, $p] = scope_where($uid, $fid);
    if ($since > 0) { $w .= ' AND a.id > ?'; $p[] = $since; }
    $unread_only = ($view === 'unread');
    if ($view === 'adaptive' && $fid > 0) {
        $c = db()->prepare('SELECT COUNT(*) FROM articles WHERE feed_id=? AND unread=1');
        $c->execute([$fid]);
        $unread_only = ((int)$c->fetchColumn()) > 0;
    }
    if ($unread_only) $w .= ' AND a.unread = 1';
    $sql = "SELECT a.id,a.feed_id,a.guid,a.updated,a.unread,a.starred,a.data,f.title AS ftitle
            FROM articles a JOIN feeds f ON f.id = a.feed_id
            WHERE $w ORDER BY a.updated DESC, a.id DESC LIMIT " . (int)$limit;
    $st = db()->prepare($sql);
    $st->execute($p);
    return $st->fetchAll();
}

function blob_decode(string $b64): array {
    $j = json_decode(decrypt($b64), true);
    return is_array($j) ? ($j + ['t'=>'','l'=>'','a'=>'','c'=>'']) : ['t'=>'','l'=>'','a'=>'','c'=>''];
}

function headline_obj(array $r, bool $excerpt = false, bool $content = false): array {
    $p = blob_decode((string)$r['data']);
    $o = [
        'id' => (int)$r['id'], 'guid' => (string)$r['guid'],
        'title' => $p['t'], 'link' => $p['l'], 'author' => $p['a'],
        'unread' => (bool)$r['unread'], 'marked' => (bool)$r['starred'], 'starred' => (bool)$r['starred'],
        'published' => false, 'score' => 0, 'updated' => (int)$r['updated'], 'is_updated' => false,
        'feed_id' => (int)$r['feed_id'], 'feed_title' => (string)$r['ftitle'],
        'labels' => [], 'tags' => '',
    ];
    if ($excerpt) $o['excerpt'] = text_excerpt($p['c']);
    if ($content) $o['content'] = $p['c'];
    return $o;
}

function text_excerpt(string $html, int $len = 200): string {
    $t = trim((string)preg_replace('/\s+/u', ' ', html_entity_decode(strip_tags($html), ENT_QUOTES, 'UTF-8')));
    return mb_strlen($t) > $len ? mb_substr($t, 0, $len) . '…' : $t;
}

/* ------------------------- fetching & sanitising ------------------------ */
function fetch_url(string $url, bool $allowPrivate = true): array { // [ok, body|null, error]
    for ($hop = 0; $hop <= 5; $hop++) {
        if (filter_var($url, FILTER_VALIDATE_URL) === false || !preg_match('#^https?://#i', $url))
            return [false, null, 'invalid URL'];
        $parts = parse_url($url);
        $host = (string)($parts['host'] ?? '');
        $port = (int)($parts['port'] ?? (strtolower((string)$parts['scheme']) === 'https' ? 443 : 80));
        $pin = null;
        if (!$allowPrivate) {                       // every address the name points to must be public; then use exactly that one
            $ips = host_ips($host);
            if (!$ips) return [false, null, 'host not found'];
            foreach ($ips as $ip) if (!ip_is_public($ip)) return [false, null, 'local / private network addresses are not allowed'];
            $pin = $ips[0];
        }
        if (!function_exists('curl_init')) {
            if (!$allowPrivate) return [false, null, 'the curl extension is needed to fetch this feed safely'];
            $ctx = stream_context_create(['http' => ['timeout' => FETCH_TIMEOUT, 'user_agent' => USER_AGENT, 'follow_location' => 1, 'max_redirects' => 5]]);
            $body = @file_get_contents($url, false, $ctx, 0, MAX_FETCH_BYTES);
            return $body === false ? [false, null, 'fetch failed'] : [true, $body, ''];
        }
        $ch = curl_init($url);
        $opts = [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT => FETCH_TIMEOUT, CURLOPT_CONNECTTIMEOUT => 6,
            CURLOPT_USERAGENT => USER_AGENT, CURLOPT_ACCEPT_ENCODING => '',
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_MAXFILESIZE => MAX_FETCH_BYTES,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        ];
        if ($pin !== null && !filter_var(trim($host, '[]'), FILTER_VALIDATE_IP))
            $opts[CURLOPT_RESOLVE] = [$host . ':' . $port . ':' . (str_contains($pin, ':') ? '[' . $pin . ']' : $pin)];
        curl_setopt_array($ch, $opts);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $loc  = (string)curl_getinfo($ch, CURLINFO_REDIRECT_URL);
        $err  = curl_error($ch);
        curl_close($ch);
        if ($body === false) return [false, null, $err ?: 'fetch failed'];
        if ($code >= 300 && $code < 400 && $code !== 304 && $loc !== '') { $url = $loc; continue; }   // follow it, checked again
        if ($code === 304)   return [true, null, 'not modified'];
        if ($code < 200 || $code >= 300) return [false, null, "HTTP $code"];
        if (strlen($body) > MAX_FETCH_BYTES) return [false, null, 'feed too big'];
        return [true, $body, ''];
    }
    return [false, null, 'too many redirects'];
}

function parse_feed(string $body): ?array {
    $body = preg_replace('/^\xEF\xBB\xBF/', '', $body) ?? $body;
    $body = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '', $body) ?? $body;
    $body = str_replace('&nbsp;', '&#160;', $body);
    $prev = libxml_use_internal_errors(true);
    $xml = simplexml_load_string($body);
    if (!$xml) $xml = simplexml_load_string((string)preg_replace('/<!DOCTYPE[^>]*>/i', '', $body));
    libxml_clear_errors(); libxml_use_internal_errors($prev);
    if (!$xml) return null;

    $out = ['title' => '', 'site_url' => '', 'items' => []];

    // Bulletproof title and link extraction ignoring namespaces
    $t_nodes = $xml->xpath('//*[local-name()="channel" or local-name()="feed"]/*[local-name()="title"]') ?: $xml->xpath('//*[local-name()="title"]');
    if ($t_nodes) $out['title'] = trim((string)$t_nodes[0]);

    $l_nodes = $xml->xpath('//*[local-name()="channel" or local-name()="feed"]/*[local-name()="link"]') ?: $xml->xpath('//*[local-name()="link"]');
    if ($l_nodes) {
        $l = $l_nodes[0];
        $href = trim((string)($l['href'] ?? ''));
        $out['site_url'] = $href !== '' ? $href : trim((string)$l);
    }

    // Find all items or entries regardless of namespace
    $entries = $xml->xpath('//*[local-name()="item" or local-name()="entry"]');
    if (!$entries) return $out;

    foreach ($entries as $e) {
        $title = ''; $link = ''; $guid = ''; $author = ''; $ts = 0; $content = '';

        $n = $e->xpath('./*[local-name()="title"]');
        if ($n) $title = trim((string)$n[0]);

        $n = $e->xpath('./*[local-name()="link"]');
        if ($n) {
            $href = trim((string)($n[0]['href'] ?? ''));
            $link = $href !== '' ? $href : trim((string)$n[0]);
        }

        $n = $e->xpath('./*[local-name()="guid" or local-name()="id"]');
        if ($n) $guid = trim((string)$n[0]);

        // Handle both <dc:creator> and Atom <author><name>
        $n = $e->xpath('./*[local-name()="creator"]');
        if (!$n) {
            $n = $e->xpath('./*[local-name()="author"]/*[local-name()="name"]');
            if (!$n) $n = $e->xpath('./*[local-name()="author"]');
        }
        if ($n) $author = trim((string)$n[0]);

        $n = $e->xpath('./*[local-name()="pubDate" or local-name()="date" or local-name()="published" or local-name()="updated"]');
        if ($n) $ts = strtotime((string)$n[0]) ?: 0;

        $n = $e->xpath('./*[local-name()="encoded"]');
        if ($n) $content = (string)$n[0];
        if ($content === '') {
            $n = $e->xpath('./*[local-name()="content" or local-name()="summary" or local-name()="description"]');
            if ($n) $content = (string)$n[0];
        }

        $out['items'][] = [
            'title' => $title, 'link' => $link, 'guid' => $guid,
            'author' => $author, 'ts' => $ts ?: time(), 'content' => $content,
        ];
    }
    return $out;
}

function sanitize_html(string $html): string {
    if (trim($html) === '') return '';
    $html = (string)preg_replace('#<\s*(script|style|object|embed|form|input|button|textarea|select|link|meta|iframe)[^>]*>.*?<\s*/\s*\1\s*>#is', ' ', $html);
    $html = (string)preg_replace('#<\s*(script|style|object|embed|form|input|button|textarea|select|link|meta|iframe)[^>]*/?\s*>#i', ' ', $html);
    $allowed = '<a><b><blockquote><br><code><dd><div><dl><dt><em><figcaption><figure><h1><h2><h3><h4><h5><h6><hr><i><img><li><ol><p><pre><s><small><span><strong><sub><sup><table><tbody><td><tfoot><th><thead><tr><u><ul><video><source><audio>';
    $html = strip_tags($html, $allowed);
    $doc = new DOMDocument('1.0', 'UTF-8');
    $wrapped = '<meta http-equiv="Content-Type" content="text/html; charset=utf-8"><div id="__wrap__">' . $html . '</div>';
    if (!@$doc->loadHTML($wrapped, LIBXML_NOERROR | LIBXML_NOWARNING)) return htmlspecialchars($html, ENT_QUOTES, 'UTF-8');
    $xp = new DOMXPath($doc);
    foreach ($xp->query('//*[@*[starts-with(name(),"on")]]') as $el) {
        foreach (iterator_to_array($el->attributes) as $attr)
            if (stripos($attr->name, 'on') === 0) $el->removeAttribute($attr->name);
    }
    foreach ($xp->query('//*[@href or @src]') as $el) {
        foreach (['href', 'src'] as $k) {
            if ($el->hasAttribute($k)) {
                $v = trim($el->getAttribute($k));
                if (preg_match('/^\s*(javascript|data|vbscript)\s*:/i', $v)) $el->removeAttribute($k);
            }
        }
    }
    foreach ($xp->query('//a') as $a) { $a->setAttribute('target', '_blank'); $a->setAttribute('rel', 'noopener noreferrer'); }
    $wrap = $xp->query('//div[@id="__wrap__"]')->item(0);
    $out = '';
    if ($wrap) foreach ($wrap->childNodes as $n) $out .= $doc->saveHTML($n);
    return $out;
}

function store_items(int $feed_id, array $items): int {
    $db = db(); $now = time(); $added = 0;
    
    // FIXED: Removed unread and starred from the column list so the 4 parameters match perfectly
    $st = $db->prepare('INSERT OR IGNORE INTO articles(feed_id,guid,updated,data) VALUES(?,?,?,?)');
    
    $db->beginTransaction();
    foreach ($items as $it) {
        if ($it['title'] === '' && $it['content'] === '') continue;
        
        // Generate a unique identifier based on guid, link, or title
        $raw = $it['guid'] !== '' ? $it['guid'] : ($it['link'] !== '' ? $it['link'] : $it['title']);
        $guid = hash('sha256', $raw);
        
        $ts = (int)$it['ts']; 
        if ($ts <= 0 || $ts > $now) $ts = $now;
        
        // JSON encode and encrypt the payload
        $payload = json_encode([
            't' => mb_substr($it['title'], 0, 500),
            'l' => mb_substr($it['link'], 0, 2000),
            'a' => mb_substr($it['author'], 0, 200),
            'c' => sanitize_html(mb_substr($it['content'], 0, 300000)),
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        
        $st->execute([$feed_id, $guid, $ts, encrypt($payload)]);
        $added += $st->rowCount();
    }
    $db->commit();
    return $added;
}

function update_feed_row(int $fid): int { // returns new article count
    $st = db()->prepare('SELECT * FROM feeds WHERE id = ?');
    $st->execute([$fid]);
    $f = $st->fetch();
    if (!$f) return 0;
    [$ok, $body, $err] = fetch_url($f['feed_url'], feed_owner_may_use_private($fid));
    if ($ok && $body === null) { db()->prepare("UPDATE feeds SET last_updated=?, last_error='' WHERE id=?")->execute([time(), $fid]); return 0; }
    if ($ok && $body !== null) {
        $p = parse_feed($body);
        if ($p) {
            $title = $p['title'] !== '' ? $p['title'] : ($f['title'] !== '' ? $f['title'] : $f['feed_url']);
            db()->prepare("UPDATE feeds SET title=?, site_url=?, last_updated=?, last_error='' WHERE id=?")
                ->execute([mb_substr($title, 0, 300), $p['site_url'], time(), $fid]);
            return store_items($fid, $p['items']);
        }
        $err = 'not an RSS / Atom feed';
    }
    db()->prepare('UPDATE feeds SET last_updated=?, last_error=? WHERE id=?')->execute([time(), mb_substr((string)$err, 0, 200), $fid]);
    return 0;
}

function update_due_feeds(?int $uid = null): array {
    $sql = 'SELECT id FROM feeds f WHERE ' . due_sql();
    $p = due_params();
    if ($uid !== null) { $sql .= ' AND owner_uid = ?'; $p[] = $uid; }
    $st = db()->prepare($sql); $st->execute($p);
    $feeds = 0; $articles = 0;
    foreach ($st->fetchAll(PDO::FETCH_COLUMN) as $fid) { $articles += update_feed_row((int)$fid); $feeds++; }
    purge_old();
    return ['feeds' => $feeds, 'articles' => $articles];
}

function purge_old(): void {
    $db = db();
    if (PURGE_DAYS > 0)
        $db->prepare('DELETE FROM articles WHERE unread=0 AND updated < ?')->execute([time() - PURGE_DAYS * 86400]);
    if (MAX_ARTICLES_PER_FEED > 0) {
        $del = $db->prepare('DELETE FROM articles WHERE feed_id=? AND id IN
            (SELECT id FROM articles WHERE feed_id=? ORDER BY updated DESC, id DESC LIMIT -1 OFFSET ?)');
        foreach ($db->query('SELECT id FROM feeds')->fetchAll(PDO::FETCH_COLUMN) as $fid)
            $del->execute([$fid, $fid, MAX_ARTICLES_PER_FEED]);
    }
}

/* ------------------- settings, accounts, refresh, OPML ------------------- */
function migrate_schema(): void {
    $db = db();
    $db->exec("CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL)");
    $db->exec("CREATE TABLE IF NOT EXISTS throttle(ip TEXT NOT NULL, kind TEXT NOT NULL, at INTEGER NOT NULL)");
    $db->exec("CREATE INDEX IF NOT EXISTS ix_throttle ON throttle(ip, kind, at)");
    $add = function (string $t, string $c, string $def) use ($db) {
        $cols = array_column($db->query("PRAGMA table_info($t)")->fetchAll(), 'name');
        if (!in_array($c, $cols, true)) $db->exec("ALTER TABLE $t ADD COLUMN $c $def");
    };
    $add('users', 'theme', "TEXT NOT NULL DEFAULT 'dark'");
    $add('users', 'custom_css', "TEXT NOT NULL DEFAULT ''");
    $add('users', 'rss_key', "TEXT NOT NULL DEFAULT ''");
    $add('users', 'last_login', 'INTEGER NOT NULL DEFAULT 0');
    $add('users', 'last_force', 'INTEGER NOT NULL DEFAULT 0');
    $add('feeds', 'sort_order', 'INTEGER NOT NULL DEFAULT 0');
    $add('feeds', 'last_error', "TEXT NOT NULL DEFAULT ''");
    $add('categories', 'sort_order', 'INTEGER NOT NULL DEFAULT 0');
}
function setting(string $k, string $def = ''): string {
    $st = db()->prepare('SELECT v FROM settings WHERE k=?'); $st->execute([$k]);
    $v = $st->fetchColumn(); return $v === false ? $def : (string)$v;
}
function set_setting(string $k, string $v): void { db()->prepare('INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)')->execute([$k, $v]); }
function registration_open(): bool { return setting('registration_open', '0') === '1'; }

/* refresh interval: each feed's own (update_interval > 0) or the site default; never below REFRESH_FLOOR */
const INTERVAL_CHOICES = [900 => '15 min', 1800 => '30 min', 3600 => '1 hour', 7200 => '2 hours', 21600 => '6 hours',
                          43200 => '12 hours', 86400 => '24 hours', 172800 => '48 hours'];
function default_interval(): int { return max(REFRESH_FLOOR, (int)setting('default_interval', '3600')); }
function due_sql(): string {      // SQL condition "feed f is due"; params: floor, default, now
    // CASTs: PDO sends the values as text, and a calculated value compared with text is always "smaller" in SQLite -
    // that made every feed due on every visit in the original
    return 'f.last_updated + (CASE WHEN f.update_interval > 0 THEN MAX(CAST(? AS INTEGER), f.update_interval) ELSE CAST(? AS INTEGER) END) <= CAST(? AS INTEGER)';
}
function due_params(): array { return [REFRESH_FLOOR, default_interval(), time()]; }

/* ---- throttling (login / registration), per IP ---- */
function client_ip(): string { return (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0'); }
function throttled(string $kind, int $max, int $window): bool {
    $db = db();
    $db->prepare('DELETE FROM throttle WHERE at < ?')->execute([time() - 86400]);
    $st = $db->prepare('SELECT COUNT(*) FROM throttle WHERE ip=? AND kind=? AND at>=?');
    $st->execute([client_ip(), $kind, time() - $window]);
    return (int)$st->fetchColumn() >= $max;
}
function throttle_hit(string $kind): void { db()->prepare('INSERT INTO throttle(ip,kind,at) VALUES(?,?,?)')->execute([client_ip(), $kind, time()]); }
function throttle_clear(string $kind): void { db()->prepare('DELETE FROM throttle WHERE ip=? AND kind=?')->execute([client_ip(), $kind]); }

/* ---- per-user starred-RSS key ---- */
function user_rss_key(int $uid): string {
    $u = user_row($uid);
    if (!$u) return '';
    if ((string)$u['rss_key'] !== '') return (string)$u['rss_key'];
    $k = bin2hex(random_bytes(16));
    db()->prepare('UPDATE users SET rss_key=? WHERE id=?')->execute([$k, $uid]);
    return $k;
}

/* ---- feeds on local / private network addresses (only admins may add those when BLOCK_PRIVATE_FEEDS) ---- */
function ip_is_public(string $ip): bool {
    return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false
        && !preg_match('/^(0\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.|::ffff:(127|10|192\.168|169\.254)\.)/i', $ip);
}
function host_ips(string $host): array {
    $host = trim($host, '[]');
    if (filter_var($host, FILTER_VALIDATE_IP)) return [$host];
    $ips = @gethostbynamel($host) ?: [];
    foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $r) if (!empty($r['ipv6'])) $ips[] = $r['ipv6'];
    return array_values(array_unique($ips));
}
function feed_owner_may_use_private(int $fid): bool {
    if (!BLOCK_PRIVATE_FEEDS) return true;
    $st = db()->prepare('SELECT u.access_level FROM feeds f JOIN users u ON u.id=f.owner_uid WHERE f.id=?');
    $st->execute([$fid]);
    return (int)$st->fetchColumn() >= 10;
}

/* ---- OPML ---- */
function opml_export(int $uid): string {
    $x = new XMLWriter(); $x->openMemory(); $x->setIndent(true);
    $x->startDocument('1.0', 'UTF-8');
    $x->startElement('opml'); $x->writeAttribute('version', '2.0');
    $x->startElement('head');
    $x->writeElement('title', 'Feeds of ' . (string)(user_row($uid)['login'] ?? ''));
    $x->writeElement('dateCreated', gmdate('D, d M Y H:i:s \G\M\T'));
    $x->endElement();
    $x->startElement('body');
    $feedsIn = function (int $cat) use ($x, $uid) {
        $st = db()->prepare('SELECT title, feed_url, site_url FROM feeds WHERE owner_uid=? AND category_id=? ORDER BY sort_order, title COLLATE NOCASE');
        $st->execute([$uid, $cat]);
        foreach ($st->fetchAll() as $f) {
            $x->startElement('outline');
            $t = $f['title'] !== '' ? $f['title'] : $f['feed_url'];
            $x->writeAttribute('type', 'rss'); $x->writeAttribute('text', $t); $x->writeAttribute('title', $t);
            $x->writeAttribute('xmlUrl', $f['feed_url']);
            if ($f['site_url'] !== '') $x->writeAttribute('htmlUrl', $f['site_url']);
            $x->endElement();
        }
    };
    $feedsIn(0);
    $st = db()->prepare('SELECT id, title FROM categories WHERE owner_uid=? ORDER BY sort_order, title COLLATE NOCASE');
    $st->execute([$uid]);
    foreach ($st->fetchAll() as $c) {
        $x->startElement('outline'); $x->writeAttribute('text', $c['title']); $x->writeAttribute('title', $c['title']);
        $feedsIn((int)$c['id']);
        $x->endElement();
    }
    $x->endElement(); $x->endElement(); $x->endDocument();
    return $x->outputMemory();
}
/* Imports feeds (and their folders as categories). Feeds are fetched later by the normal refresh. */
function opml_import(int $uid, string $text): array {
    if (strlen($text) > 2 * 1024 * 1024) throw new RuntimeException('OPML file too big (max 2 MB)');
    $prev = libxml_use_internal_errors(true);
    $xml = simplexml_load_string($text, 'SimpleXMLElement', LIBXML_NONET);
    libxml_clear_errors(); libxml_use_internal_errors($prev);
    if (!$xml || !isset($xml->body)) throw new RuntimeException('Not an OPML file');
    $db = db(); $added = 0; $dupes = 0; $bad = 0; $cats = 0;
    $catId = function (string $title) use ($db, $uid, &$cats): int {
        $title = mb_substr(trim($title), 0, 100);
        if ($title === '') return 0;
        $st = $db->prepare('SELECT id FROM categories WHERE owner_uid=? AND title=?'); $st->execute([$uid, $title]);
        $id = $st->fetchColumn();
        if ($id) return (int)$id;
        $db->prepare('INSERT INTO categories(owner_uid,title,sort_order) VALUES(?,?,(SELECT COALESCE(MAX(sort_order),0)+1 FROM categories WHERE owner_uid=?))')->execute([$uid, $title, $uid]);
        $cats++;
        return (int)$db->lastInsertId();
    };
    $walk = function (SimpleXMLElement $node, int $cat) use (&$walk, $db, $uid, $catId, &$added, &$dupes, &$bad) {
        foreach ($node->outline as $o) {
            $url = trim((string)($o['xmlUrl'] ?? ''));
            if ($url === '') {                                  // a folder: its feeds go into a category of that name
                $walk($o, $catId((string)($o['title'] ?? $o['text'] ?? '')));
                continue;
            }
            if (filter_var($url, FILTER_VALIDATE_URL) === false || !preg_match('#^https?://#i', $url)) { $bad++; continue; }
            if (feed_exists($uid, $url)) { $dupes++; continue; }
            $t = mb_substr(trim((string)($o['title'] ?? $o['text'] ?? '')), 0, 300);
            $db->prepare('INSERT INTO feeds(owner_uid,category_id,title,site_url,feed_url,sort_order) VALUES(?,?,?,?,?,(SELECT COALESCE(MAX(sort_order),0)+1 FROM feeds WHERE owner_uid=? AND category_id=?))')
               ->execute([$uid, $cat, $t !== '' ? $t : $url, (string)($o['htmlUrl'] ?? ''), $url, $uid, $cat]);
            $added++;
        }
    };
    $db->beginTransaction();
    try { $walk($xml->body, 0); $db->commit(); } catch (Throwable $e) { $db->rollBack(); throw $e; }
    return ['added' => $added, 'duplicates' => $dupes, 'invalid' => $bad, 'categories' => $cats];
}

/* ---- drag & drop order: categories in order, and for each category its feeds in order ---- */
function save_order(int $uid, array $cats, array $feedsByCat): void {
    $db = db();
    $db->beginTransaction();
    try {
        $own = $db->prepare('SELECT id FROM categories WHERE id=? AND owner_uid=?');
        foreach (array_values($cats) as $i => $cid) {
            $own->execute([(int)$cid, $uid]);
            if ($own->fetch()) $db->prepare('UPDATE categories SET sort_order=? WHERE id=?')->execute([$i + 1, (int)$cid]);
        }
        $ownF = $db->prepare('SELECT id FROM feeds WHERE id=? AND owner_uid=?');
        foreach ($feedsByCat as $cat => $ids) {
            $cat = owner_cat($uid, (int)$cat);
            foreach (array_values((array)$ids) as $i => $fid) {
                $ownF->execute([(int)$fid, $uid]);
                if ($ownF->fetch()) $db->prepare('UPDATE feeds SET category_id=?, sort_order=? WHERE id=?')->execute([$cat, $i + 1, (int)$fid]);
            }
        }
        $db->commit();
    } catch (Throwable $e) { $db->rollBack(); throw $e; }
}
function set_feed(int $uid, int $fid, array $r): void {
    $st = db()->prepare('SELECT id FROM feeds WHERE id=? AND owner_uid=?'); $st->execute([$fid, $uid]);
    if (!$st->fetch()) throw new RuntimeException('Feed not found');
    if (isset($r['update_interval'])) {
        $iv = (int)$r['update_interval'];
        if ($iv !== 0 && !isset(INTERVAL_CHOICES[$iv])) throw new RuntimeException('Bad refresh interval');
        db()->prepare('UPDATE feeds SET update_interval=? WHERE id=?')->execute([$iv, $fid]);
    }
    if (isset($r['category_id'])) {
        $cat = owner_cat($uid, (int)$r['category_id']);
        db()->prepare('UPDATE feeds SET category_id=?, sort_order=(SELECT COALESCE(MAX(sort_order),0)+1 FROM feeds WHERE owner_uid=? AND category_id=?) WHERE id=?')
            ->execute([$cat, $uid, $cat, $fid]);
    }
}
function feed_list(int $uid): array {
    $st = db()->prepare('SELECT f.id,f.category_id,f.title,f.feed_url,f.site_url,f.update_interval,f.last_updated,f.last_error,f.sort_order,COALESCE(u.n,0) unread FROM feeds f
        LEFT JOIN (SELECT feed_id,COUNT(*) n FROM articles WHERE unread=1 GROUP BY feed_id) u ON u.feed_id=f.id
        WHERE f.owner_uid=? ORDER BY f.sort_order, f.title COLLATE NOCASE');
    $st->execute([$uid]);
    $def = default_interval();
    return array_map(fn($r) => [
        'id' => (int)$r['id'], 'category_id' => (int)$r['category_id'],
        'title' => $r['title'] !== '' ? $r['title'] : $r['feed_url'], 'unread' => (int)$r['unread'],
        'feed_url' => $r['feed_url'], 'site_url' => $r['site_url'],
        'update_interval' => (int)$r['update_interval'], 'last_updated' => (int)$r['last_updated'],
        'next_update' => (int)$r['last_updated'] + ((int)$r['update_interval'] > 0 ? max(REFRESH_FLOOR, (int)$r['update_interval']) : $def),
        'last_error' => $r['last_error'], 'order_id' => (int)$r['sort_order'],
    ], $st->fetchAll());
}
function cat_list(int $uid): array {
    $st = db()->prepare('SELECT id,title,sort_order FROM categories WHERE owner_uid=? ORDER BY sort_order, title COLLATE NOCASE');
    $st->execute([$uid]);
    return array_map(fn($r) => ['id' => (int)$r['id'], 'title' => $r['title'], 'order_id' => (int)$r['sort_order']], $st->fetchAll());
}
/* Fetch due feeds (or all of a user's feeds: $force) for up to $budget seconds (0 = no limit). */
function refresh_feeds(int $uid, bool $force, int $budget): array {
    if ($force) {
        $st = db()->prepare('SELECT id FROM feeds f WHERE owner_uid=? AND last_updated < ? ORDER BY last_updated');
        $st->execute([$uid, time() - FORCE_REFRESH_GAP]);
    } else {
        $st = db()->prepare('SELECT id FROM feeds f WHERE owner_uid=? AND ' . due_sql() . ' ORDER BY last_updated');
        $st->execute(array_merge([$uid], due_params()));
    }
    $ids = $st->fetchAll(PDO::FETCH_COLUMN);
    $t0 = microtime(true); $feeds = 0; $articles = 0;
    foreach ($ids as $fid) {
        // start another feed only if even a worst-case fetch still fits in the budget: each request then
        // stays under ~25 s (shared hosts / proxies often cut requests at 30 s; 71 imported feeds took 42 s before)
        if ($budget > 0 && $feeds > 0 && microtime(true) - $t0 > $budget - FETCH_TIMEOUT) break;
        $articles += update_feed_row((int)$fid); $feeds++;
    }
    if ($feeds) purge_old();
    return ['updated' => $feeds, 'new_articles' => $articles, 'remaining' => count($ids) - $feeds];
}
function user_prefs(int $uid): array {
    $u = user_row($uid);
    return ['theme' => (string)($u['theme'] ?? 'dark'), 'custom_css' => (string)($u['custom_css'] ?? '')];
}
const THEMES = ['dark' => 'Dark', 'light' => 'Light', 'sepia' => 'Sepia', 'auto' => 'Follow the system (dark / light)'];
function set_prefs(int $uid, array $r): void {
    if (isset($r['theme'])) {
        if (!isset(THEMES[(string)$r['theme']])) throw new RuntimeException('Unknown theme');
        db()->prepare('UPDATE users SET theme=? WHERE id=?')->execute([(string)$r['theme'], $uid]);
    }
    if (isset($r['custom_css'])) {
        $css = (string)$r['custom_css'];
        if (strlen($css) > 20000) throw new RuntimeException('Custom CSS too long (max 20 KB)');
        db()->prepare('UPDATE users SET custom_css=? WHERE id=?')->execute([$css, $uid]);
    }
}
function safe_css(string $css): string { return str_replace(['</', '<!--'], ['<\\/', ''], $css); }   // can't close the <style> tag

/* ------------------------------ tt-rss API ------------------------------ */
class ApiErr extends Exception {
    public function __construct(string $msg, public int $apiCode = 0) { parent::__construct($msg); }
}

function handle_api(): void {
    header('Content-Type: application/json; charset=utf-8');
    $j = json_decode((string)file_get_contents('php://input'), true);
    $req = is_array($j) ? $j : $_REQUEST;
    $op = strtolower(trim((string)($req['op'] ?? '')));
    $seq = (int)($req['seq'] ?? 0);
    try {
        $uid = sess_uid();
        $open = ['login', 'getversion', 'getapilevel'];
        if (!in_array($op, $open, true) && $uid <= 0) throw new ApiErr('NOT_LOGGED_IN');
        $content = api_call($op, $req, $uid);
        echo json_encode(['seq' => $seq, 'status' => 0, 'content' => $content], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    } catch (ApiErr $e) {
        echo json_encode(['seq' => $seq, 'status' => 1, 'content' => ['error' => $e->getMessage(), 'code' => $e->apiCode]]);
    } catch (Throwable $e) {
        echo json_encode(['seq' => $seq, 'status' => 1, 'content' => ['error' => 'INTERNAL: ' . $e->getMessage()]]);
    }
}

function api_call(string $op, array $r, int $uid): mixed {
    switch ($op) {
        case 'login': {
            if (throttled('login', 10, 900)) throw new ApiErr('LOGIN_ERROR: too many failed logins, wait 15 minutes', 1);
            $u = find_user((string)($r['user'] ?? ''));
            if (!$u || !password_verify((string)($r['password'] ?? ''), $u['pwd_hash'])) {
                throttle_hit('login');
                throw new ApiErr('LOGIN_ERROR', 1);
            }
            db()->prepare('UPDATE users SET last_login=? WHERE id=?')->execute([time(), (int)$u['id']]);
            session_regenerate_id(true);
            $_SESSION['uid'] = (int)$u['id'];
            $_SESSION['csrf'] = bin2hex(random_bytes(16));
            return ['session_id' => session_id(), 'api_level' => API_LEVEL];
        }
        case 'logout':      $_SESSION = []; session_destroy(); return true;
        case 'isloggedin':  return $uid > 0;
        case 'getversion':  return APP_VERSION . ' (tt-rss API compatible clone)';
        case 'getapilevel': return API_LEVEL;
        case 'getunread':   return (string)count_unread($uid);
        case 'getcategories': return api_categories($uid);
        case 'getfeeds':    return api_feeds($uid, (int)($r['cat_id'] ?? 0), !empty($r['unread_only']));
        case 'getstarred':  return api_starred($uid, (int)($r['limit'] ?? 100)); // <-- ADD THIS
        case 'getheadlines':return api_headlines($uid, $r);
        case 'getarticle':  return api_articles($uid, (string)($r['article_id'] ?? ''));
        case 'updatearticle': return api_update_article($uid, (string)($r['article_ids'] ?? ''), (int)($r['mode'] ?? 0), (int)($r['field'] ?? 2));
        case 'subscribetofeed': return api_subscribe($uid, (string)($r['feed_url'] ?? ''), (int)($r['category_id'] ?? 0));
        case 'unsubscribefeed': return api_unsubscribe($uid, (int)($r['feed_id'] ?? 0));
        case 'getlabels':   return [];
        case 'setarticlelabel': return true;
        case 'getpref':
            return match (strtoupper((string)($r['pref_name'] ?? ''))) {
                'DEFAULT_ARTICLE_LIMIT' => 60,
                'ENABLE_API_ACCESS'     => true,
                default => false,
            };
        case 'setpref':     return true;
        case 'getconfig':   return ['icons_dir' => '', 'icons_url' => '', 'daemon_is_running' => true, 'num_feeds' => count_feeds($uid)];
        case 'getcounters': return ['feeds' => []];
        case 'sharetopublished': return true;
        // ---- extra calls (used by the desktop client) ----
        case 'catchupfeed': {
            $fid = (int)($r['feed_id'] ?? 0);
            if (!empty($r['is_cat'])) {
                db()->prepare('UPDATE articles SET unread=0 WHERE feed_id IN (SELECT id FROM feeds WHERE owner_uid=? AND category_id=?)')->execute([$uid, $fid]);
            } else {
                [$w, $p] = scope_where($uid, $fid);
                db()->prepare("UPDATE articles SET unread=0 WHERE id IN (SELECT a.id FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE $w)")->execute($p);
            }
            return ['status' => 'OK'];
        }
        case 'getfeedtree':   return ['categories' => cat_list($uid), 'feeds' => feed_list($uid), 'default_interval' => default_interval(),
                                      'intervals' => INTERVAL_CHOICES, 'due' => count_due($uid)];
        case 'updatefeeds':   session_write_close(); @set_time_limit(UPDATE_BUDGET + 60); @ignore_user_abort(true);
                              return refresh_feeds($uid, !empty($r['force']), UPDATE_BUDGET);
        case 'setfeed':       set_feed($uid, (int)($r['feed_id'] ?? 0), $r); return ['status' => 'OK'];
        case 'reorder':       save_order($uid, (array)($r['categories'] ?? []), (array)($r['feeds'] ?? [])); return ['status' => 'OK'];
        case 'addcategory': {
            $t = trim((string)($r['title'] ?? ''));
            if ($t === '' || mb_strlen($t) > 100) throw new ApiErr('Bad category name');
            try { db()->prepare('INSERT INTO categories(owner_uid,title,sort_order) VALUES(?,?,(SELECT COALESCE(MAX(sort_order),0)+1 FROM categories WHERE owner_uid=?))')->execute([$uid, $t, $uid]); }
            catch (PDOException) { throw new ApiErr('Category already exists'); }
            return ['id' => (int)db()->lastInsertId()];
        }
        case 'removecategory': {
            $cid = (int)($r['category_id'] ?? 0);
            db()->prepare('UPDATE feeds SET category_id=0 WHERE owner_uid=? AND category_id=?')->execute([$uid, $cid]);
            db()->prepare('DELETE FROM categories WHERE id=? AND owner_uid=?')->execute([$cid, $uid]);
            return ['status' => 'OK'];
        }
        case 'exportopml':    return ['opml' => opml_export($uid)];
        case 'importopml':    return opml_import($uid, (string)($r['opml'] ?? ''));
        case 'getprefs':      return user_prefs($uid) + ['themes' => THEMES, 'rss_url' => rss_url($uid)];
        case 'setprefs':      set_prefs($uid, $r); return ['status' => 'OK'];
        default: throw new ApiErr('UNKNOWN_METHOD: ' . $op);
    }
}

function api_categories(int $uid): array {
    $cats = [
        ['id' => -1, 'title' => 'Special',      'unread' => count_unread($uid)],
        ['id' =>  0, 'title' => 'Uncategorized','unread' => cat_unread($uid, 0)],
    ];
    foreach (cat_list($uid) as $c)
        $cats[] = ['id' => $c['id'], 'title' => $c['title'], 'unread' => cat_unread($uid, $c['id']), 'order_id' => $c['order_id']];
    return $cats;
}

function api_feeds(int $uid, int $cat_id, bool $unread_only): array {
    if ($cat_id === -1) return [
        ['id' => -1, 'title' => 'Starred articles', 'unread' => count_starred($uid), 'cat_id' => -1, 'has_icon' => false],
        ['id' => -3, 'title' => 'Fresh articles',   'unread' => count_fresh($uid),   'cat_id' => -1, 'has_icon' => false],
        ['id' => -4, 'title' => 'All articles',     'unread' => count_unread($uid),  'cat_id' => -1, 'has_icon' => false],
    ];
    $st = db()->prepare('SELECT f.*, COALESCE(u.n,0) unread FROM feeds f
        LEFT JOIN (SELECT feed_id, COUNT(*) n FROM articles WHERE unread=1 GROUP BY feed_id) u ON u.feed_id=f.id
        WHERE f.owner_uid=? AND f.category_id=? ORDER BY f.sort_order, f.title COLLATE NOCASE');
    $st->execute([$uid, $cat_id]);
    $out = [];
    foreach ($st->fetchAll() as $f) {
        if ($unread_only && !(int)$f['unread']) continue;
        $out[] = ['id' => (int)$f['id'], 'title' => $f['title'] !== '' ? $f['title'] : $f['feed_url'],
                  'unread' => (int)$f['unread'], 'cat_id' => (int)$f['category_id'], 'has_icon' => false,
                  'last_updated' => (int)$f['last_updated'], 'order_id' => (int)$f['sort_order']];
    }
    return $out;
}

function api_starred(int $uid, int $limit): array {
    $rows = headlines_query($uid, -1, 'all', max(1, min(1000, $limit)));
    return array_map(fn($row) => headline_obj($row, true, true), $rows);
}

function handle_rss(): void {
    header('Content-Type: application/rss+xml; charset=utf-8');
    $key = (string)($_GET['key'] ?? '');
    $u = null;
    if (preg_match('/^[0-9a-f]{32}$/', $key)) {                       // the user's own key (Settings -> starred RSS link)
        $st = db()->prepare("SELECT * FROM users WHERE rss_key=? AND rss_key<>''"); $st->execute([$key]);
        $u = $st->fetch() ?: null;
    } elseif (RSS_KEY !== '' && RSS_KEY !== 'change-me-rss' && hash_equals(RSS_KEY, $key)) {   // old shared key, only if changed
        $u = user_row(max(1, (int)($_GET['uid'] ?? 1)));
    }
    if (!$u) { http_response_code(403); exit("bad key\n"); }
    $uid = (int)$u['id'];
    if (!$u) { http_response_code(404); exit; }
    
    $items = headlines_query($uid, -1, 'all', 100);
    echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
    echo '<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">' . "\n";
    echo '<channel><title>tinytt Starred</title><link>' . htmlspecialchars((string)($_SERVER['HTTP_HOST'] ?? 'localhost')) . '</link><description>Starred articles for ' . htmlspecialchars($u['login']) . '</description>';
    foreach ($items as $r) {
        $p = blob_decode((string)$r['data']);
        $ts = gmdate('D, d M Y H:i:s \G\M\T', (int)$r['updated']);
        echo '<item>';
        echo '<title><![CDATA[' . str_replace(']]>', ']]]]><![CDATA[>', $p['t']) . ']]></title>';
        echo '<link>' . htmlspecialchars($p['l']) . '</link>';
        echo '<guid isPermaLink="false">' . htmlspecialchars((string)$r['guid']) . '</guid>';
        echo '<pubDate>' . $ts . '</pubDate>';
        echo '<content:encoded><![CDATA[' . str_replace(']]>', ']]]]><![CDATA[>', $p['c']) . ']]></content:encoded>';
        if ($p['a']) echo '<author>' . htmlspecialchars($p['a']) . '</author>';
        echo '</item>';
    }
    echo '</channel></rss>';
}

function api_headlines(int $uid, array $r): array {
    $fid = (int)($r['feed_id'] ?? -4);
    $view = strtolower((string)($r['view_mode'] ?? 'unread'));
    $mode = match ($view) {
        'all_articles' => 'all',
        'adaptive'     => 'adaptive',
        'marked'       => 'unread',
        default        => 'unread',
    };
    if ($view === 'marked') $fid = -1;
    $limit = max(1, min(1000, (int)($r['limit'] ?? 60)));
    $since = (int)($r['since_id'] ?? 0);
    $rows = headlines_query($uid, $fid, $mode, $limit, $since);
    $withContent = !empty($r['show_content']);
    return array_map(fn($row) => headline_obj($row, true, $withContent), $rows);
}

function api_articles(int $uid, string $ids): array {
    $out = [];
    foreach (csv_ids($ids) as $id) {
        $st = db()->prepare('SELECT a.*, f.title ftitle FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE a.id=? AND f.owner_uid=?');
        $st->execute([$id, $uid]);
        if ($row = $st->fetch()) $out[] = headline_obj($row, true, true);
    }
    return $out;
}

function api_update_article(int $uid, string $ids, int $mode, int $field): bool {
    $col = match ($field) { 0 => 'starred', 2 => 'unread', default => null };
    if ($col === null) return true; // published/notes: unsupported, pretend OK
    $db = db();
    foreach (csv_ids($ids) as $id) {
        $st = $db->prepare("SELECT a.$col v FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE a.id=? AND f.owner_uid=?");
        $st->execute([$id, $uid]);
        $row = $st->fetch();
        if (!$row) continue;
        $val = match ($mode) { 0 => 0, 1 => 1, default => ((int)$row['v']) ? 0 : 1 };
        $db->prepare("UPDATE articles SET $col=? WHERE id=?")->execute([$val, $id]);
    }
    return true;
}

function api_subscribe(int $uid, string $url, int $cat): array {
    $url = trim($url);
    if ($url === '' || filter_var($url, FILTER_VALIDATE_URL) === false || !preg_match('#^https?://#i', $url))
        return ['status' => ['code' => 2, 'message' => 'Invalid or unsupported URL']];
    if (feed_exists($uid, $url))
        return ['status' => ['code' => 3, 'message' => 'Duplicate feed']];
    $db = db();
    $cat = owner_cat($uid, $cat);
    $db->prepare('INSERT INTO feeds(owner_uid,category_id,title,feed_url,sort_order) VALUES(?,?,?,?,(SELECT COALESCE(MAX(sort_order),0)+1 FROM feeds WHERE owner_uid=? AND category_id=?))')
       ->execute([$uid, $cat, $url, $url, $uid, $cat]);
    $fid = (int)$db->lastInsertId();
    update_feed_row($fid);
    return ['status' => ['code' => 1, 'message' => 'Feed added: ' . feed_title($fid)]];
}

function api_unsubscribe(int $uid, int $fid): bool {
    $db = db();
    $st = $db->prepare('SELECT id FROM feeds WHERE id=? AND owner_uid=?');
    $st->execute([$fid, $uid]);
    if (!$st->fetch()) return false;
    $db->prepare('DELETE FROM articles WHERE feed_id=?')->execute([$fid]);
    $db->prepare('DELETE FROM feeds WHERE id=?')->execute([$fid]);
    return true;
}

/* -------------------------------- web RPC ------------------------------- */
function handle_rpc(): void {
    header('Content-Type: application/json; charset=utf-8');
    $uid = sess_uid();
    if ($uid <= 0) { http_response_code(401); exit(json_encode(['error' => 'Not logged in'])); }
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST'
        || !hash_equals($_SESSION['csrf'] ?? '', (string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''))) {
        http_response_code(403); exit(json_encode(['error' => 'Bad request']));
    }
    try {
        $out = rpc_call((string)($_POST['a'] ?? ''), $uid);
        $out['ok'] = 1;
        echo json_encode($out, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    } catch (Throwable $e) {
        echo json_encode(['error' => $e->getMessage()]);
    }
}

function rpc_call(string $a, int $uid): array {
    $db = db();
    $admin = user_level($uid) >= 10;
    switch ($a) {
        case 'feeds': {
            $last = (int)$db->query('SELECT COALESCE(MAX(last_updated),0) FROM feeds WHERE owner_uid=' . $uid)->fetchColumn();
            return ['cats' => cat_list($uid), 'feeds' => feed_list($uid), 'counters' => [
                'all' => count_unread($uid), 'fresh' => count_fresh($uid),
                'starred' => count_starred($uid), 'due' => count_due($uid),
            ], 'default_interval' => default_interval(), 'intervals' => INTERVAL_CHOICES, 'last_check' => $last];
        }
        case 'headlines': {
            $fid = (int)($_POST['feed_id'] ?? -4);
            $view = (string)($_POST['view'] ?? 'unread') === 'all' ? 'all' : 'unread';
            $limit = max(1, min(1000, (int)($_POST['limit'] ?? 300)));
            $rows = headlines_query($uid, $fid, $view, $limit);
            return ['items' => array_map(fn($r) => headline_obj($r, true, false), $rows)];
        }
        case 'article': {
            $id = (int)($_POST['id'] ?? 0);
            $st = $db->prepare('SELECT a.*, f.title ftitle FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE a.id=? AND f.owner_uid=?');
            $st->execute([$id, $uid]);
            $row = $st->fetch();
            if (!$row) throw new RuntimeException('Article not found');
            return headline_obj($row, true, true);
        }
        case 'update': {
            $ids = csv_ids((string)($_POST['ids'] ?? ''));
            if (!$ids) throw new RuntimeException('no ids');
            $field = (string)($_POST['field'] ?? '');
            $col = match ($field) { 'unread' => 'unread', 'starred' => 'starred', default => throw new RuntimeException('bad field') };
            $mode = (int)($_POST['value'] ?? 1);
            $last = null;
            foreach ($ids as $id) {
                $st = $db->prepare('SELECT a.id,a.unread,a.starred FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE a.id=? AND f.owner_uid=?');
                $st->execute([$id, $uid]);
                $row = $st->fetch();
                if (!$row) continue;
                $val = match ($mode) { 0 => 0, 1 => 1, default => ((int)$row[$col]) ? 0 : 1 };
                $db->prepare("UPDATE articles SET $col=? WHERE id=?")->execute([$val, $id]);
                $row[$col] = $val;
                $last = ['id' => (int)$row['id'], 'unread' => (int)$row['unread'], 'starred' => (int)$row['starred']];
            }
            return $last ?? [];
        }
        case 'markFeedRead': {
            $fid = (int)($_POST['feed_id'] ?? 0);
            [$w, $p] = scope_where($uid, $fid);
            $db->prepare("UPDATE articles SET unread=0 WHERE id IN
                (SELECT a.id FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE $w)")->execute($p);
            return [];
        }
        case 'addFeed': {
            $url = trim((string)($_POST['url'] ?? ''));
            if ($url === '' || filter_var($url, FILTER_VALIDATE_URL) === false || !preg_match('#^https?://#i', $url))
                throw new RuntimeException('Invalid URL');
            if (feed_exists($uid, $url)) throw new RuntimeException('Already subscribed to this feed');
            if (BLOCK_PRIVATE_FEEDS && !$admin) {
                $ips = host_ips((string)parse_url($url, PHP_URL_HOST));
                if (!$ips) throw new RuntimeException('That host could not be found');
                foreach ($ips as $ip) if (!ip_is_public($ip)) throw new RuntimeException('Feeds on local / private network addresses are not allowed');
            }
            $cat = owner_cat($uid, (int)($_POST['category_id'] ?? 0));
            $db->prepare('INSERT INTO feeds(owner_uid,category_id,title,feed_url,sort_order) VALUES(?,?,?,?,(SELECT COALESCE(MAX(sort_order),0)+1 FROM feeds WHERE owner_uid=? AND category_id=?))')
               ->execute([$uid, $cat, $url, $url, $uid, $cat]);
            $fid = (int)$db->lastInsertId();
            @set_time_limit(120);
            $added = update_feed_row($fid);
            return ['id' => $fid, 'title' => feed_title($fid),
                    'note' => $added > 0 ? "$added article(s) fetched" : 'Saved, but nothing could be fetched yet'];
        }
        case 'removeFeed': {
            $fid = (int)($_POST['feed_id'] ?? 0);
            $st = $db->prepare('SELECT id FROM feeds WHERE id=? AND owner_uid=?');
            $st->execute([$fid, $uid]);
            if (!$st->fetch()) throw new RuntimeException('Feed not found');
            $db->prepare('DELETE FROM articles WHERE feed_id=?')->execute([$fid]);
            $db->prepare('DELETE FROM feeds WHERE id=?')->execute([$fid]);
            return [];
        }
        case 'addCategory': {
            $t = trim((string)($_POST['title'] ?? ''));
            if ($t === '' || mb_strlen($t) > 100) throw new RuntimeException('Bad category name');
            try { $db->prepare('INSERT INTO categories(owner_uid,title,sort_order) VALUES(?,?,(SELECT COALESCE(MAX(sort_order),0)+1 FROM categories WHERE owner_uid=?))')->execute([$uid, $t, $uid]); }
            catch (PDOException) { throw new RuntimeException('Category already exists'); }
            return [];
        }
        case 'removeCategory': {
            $cid = (int)($_POST['id'] ?? 0);
            if ($cid <= 0) throw new RuntimeException('Bad id');
            $db->prepare('UPDATE feeds SET category_id=0 WHERE owner_uid=? AND category_id=?')->execute([$uid, $cid]);
            $db->prepare('DELETE FROM categories WHERE id=? AND owner_uid=?')->execute([$cid, $uid]);
            return [];
        }
        case 'updateFeeds': {
            session_write_close(); // don't block other requests while fetching
            @set_time_limit(UPDATE_BUDGET + 60); @ignore_user_abort(true);
            return refresh_feeds($uid, !empty($_POST['force']), UPDATE_BUDGET);
        }
        case 'setFeed': {
            $r = [];
            if (isset($_POST['update_interval'])) $r['update_interval'] = $_POST['update_interval'];
            if (isset($_POST['category_id']))     $r['category_id'] = $_POST['category_id'];
            set_feed($uid, (int)($_POST['feed_id'] ?? 0), $r);
            return [];
        }
        case 'reorder': {                        // drag & drop: {"cats":[ids...], "feeds":{"catId":[feedIds...]}}
            $o = json_decode((string)($_POST['order'] ?? ''), true);
            if (!is_array($o)) throw new RuntimeException('bad order');
            save_order($uid, (array)($o['cats'] ?? []), (array)($o['feeds'] ?? []));
            return [];
        }
        case 'importOpml':  return opml_import($uid, (string)($_POST['opml'] ?? ''));
        case 'prefs': {
            if (($_POST['sub'] ?? '') === 'set') set_prefs($uid, array_intersect_key($_POST, ['theme' => 1, 'custom_css' => 1]));
            return user_prefs($uid) + ['rss_url' => rss_url($uid)];
        }
        case 'newRssKey': {
            $db->prepare("UPDATE users SET rss_key='' WHERE id=?")->execute([$uid]);
            return ['rss_url' => rss_url($uid)];
        }
        case 'changePassword': {
            $u = user_row($uid);
            if (!$u || !password_verify((string)($_POST['current'] ?? ''), $u['pwd_hash']))
                throw new RuntimeException('Current password is wrong');
            $new = (string)($_POST['new'] ?? '');
            if (strlen($new) < 8) throw new RuntimeException('New password too short (min 8)');
            $db->prepare('UPDATE users SET pwd_hash=? WHERE id=?')->execute([password_hash($new, PASSWORD_DEFAULT), $uid]);
            return [];
        }
        case 'admin': {                          // site settings
            if (!$admin) throw new RuntimeException('admin only');
            if (($_POST['sub'] ?? '') === 'set') {
                if (isset($_POST['registration_open'])) set_setting('registration_open', $_POST['registration_open'] === '1' ? '1' : '0');
                if (isset($_POST['default_interval'])) {
                    $iv = (int)$_POST['default_interval'];
                    if (!isset(INTERVAL_CHOICES[$iv])) throw new RuntimeException('Bad interval');
                    set_setting('default_interval', (string)$iv);
                }
            }
            return ['registration_open' => registration_open(), 'default_interval' => default_interval(),
                    'warnings' => array_values(array_filter([
                        CRON_KEY === 'change-me-cron' ? 'CRON_KEY is still the default "change-me-cron" — anyone can trigger ?op=cron. Change it at the top of index.php.' : '',
                    ]))];
        }
        case 'users': {
            if (!$admin) throw new RuntimeException('admin only');
            $sub = (string)($_POST['sub'] ?? 'list');
            if ($sub === 'list') {
                $rows = $db->query('SELECT u.id,u.login,u.access_level,u.created,u.last_login,(SELECT COUNT(*) FROM feeds f WHERE f.owner_uid=u.id) nfeeds
                                    FROM users u ORDER BY u.id')->fetchAll();
                return ['users' => array_map(fn($r) => ['id' => (int)$r['id'], 'login' => $r['login'], 'access_level' => (int)$r['access_level'],
                    'created' => $r['created'], 'last_login' => (int)$r['last_login'], 'feeds' => (int)$r['nfeeds']], $rows)];
            }
            if ($sub === 'add') {
                $l = trim((string)($_POST['login'] ?? '')); $p = (string)($_POST['password'] ?? '');
                if (!preg_match('/^[a-zA-Z0-9_.-]{3,64}$/', $l)) throw new RuntimeException('Bad login (3-64 chars: a-z 0-9 _ . -)');
                if (strlen($p) < 8) throw new RuntimeException('Password too short (min 8)');
                if (find_user($l)) throw new RuntimeException('User exists');
                $db->prepare('INSERT INTO users(login,pwd_hash,access_level) VALUES(?,?,?)')
                   ->execute([$l, password_hash($p, PASSWORD_DEFAULT), !empty($_POST['admin']) ? 10 : 0]);
                return [];
            }
            $id = (int)($_POST['id'] ?? 0);
            if (!user_row($id)) throw new RuntimeException('No such user');
            if ($sub === 'del') {
                if ($id === $uid) throw new RuntimeException('Cannot delete yourself');
                $db->prepare('DELETE FROM articles WHERE feed_id IN (SELECT id FROM feeds WHERE owner_uid=?)')->execute([$id]);
                $db->prepare('DELETE FROM feeds WHERE owner_uid=?')->execute([$id]);
                $db->prepare('DELETE FROM categories WHERE owner_uid=?')->execute([$id]);
                $db->prepare('DELETE FROM users WHERE id=?')->execute([$id]);
                return [];
            }
            if ($sub === 'reset') {
                $np = (string)($_POST['np'] ?? '');
                if (strlen($np) < 8) throw new RuntimeException('Password too short');
                $db->prepare('UPDATE users SET pwd_hash=? WHERE id=?')->execute([password_hash($np, PASSWORD_DEFAULT), $id]);
                return [];
            }
            if ($sub === 'role') {
                if ($id === $uid) throw new RuntimeException('You cannot change your own role');
                $db->prepare('UPDATE users SET access_level=? WHERE id=?')->execute([!empty($_POST['admin']) ? 10 : 0, $id]);
                return [];
            }
            throw new RuntimeException('bad sub');
        }
    }
    throw new RuntimeException('Unknown action');
}

/* --------------------------------- cron --------------------------------- */
function handle_cron(): void {
    header('Content-Type: text/plain; charset=utf-8');
    if (CRON_KEY === '' || !hash_equals(CRON_KEY, (string)($_GET['key'] ?? ''))) {
        http_response_code(403); exit("bad key\n");
    }
    @set_time_limit(0); @ignore_user_abort(true);
    $r = update_due_feeds(null);
    echo "Updated {$r['feeds']} feed(s), {$r['articles']} new article(s).\n";
}

/* ------------------------------ auth routes ----------------------------- */
function do_login(): void {
    if (user_count() === 0) { header('Location: ?op=setup'); exit; }
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        if (throttled('login', 10, 900)) { render_login('Too many failed logins from here — wait 15 minutes.'); exit; }
        $u = find_user((string)($_POST['login'] ?? ''));
        $ok = hash_equals($_SESSION['csrf'] ?? '', (string)($_POST['csrf'] ?? ''))
            && $u && password_verify((string)($_POST['password'] ?? ''), $u['pwd_hash']);
        if ($ok) {
            throttle_clear('login');
            session_regenerate_id(true);
            $_SESSION['uid'] = (int)$u['id'];
            $_SESSION['csrf'] = bin2hex(random_bytes(16));
            db()->prepare('UPDATE users SET last_login=? WHERE id=?')->execute([time(), (int)$u['id']]);
            header('Location: ?'); exit;
        }
        throttle_hit('login');
        render_login('Invalid login or password.'); exit;
    }
    render_login();
}

function do_logout(): void {
    $_SESSION = []; session_destroy();
    header('Location: ?op=login'); exit;
}

/* Sign-up page - only while the admin has registration switched on (Settings -> Admin). */
function do_register(): void {
    if (user_count() === 0) { header('Location: ?op=setup'); exit; }
    if (!registration_open()) { render_login('Registration is closed on this server — ask the admin for an account.'); exit; }
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        $l = trim((string)($_POST['login'] ?? ''));
        $p = (string)($_POST['password'] ?? ''); $p2 = (string)($_POST['password2'] ?? '');
        $err = null;
        if (!hash_equals($_SESSION['csrf'] ?? '', (string)($_POST['csrf'] ?? ''))) $err = 'Bad token — reload the page.';
        elseif (throttled('register', 5, 3600)) $err = 'Too many new accounts from here — try again later.';
        elseif (!preg_match('/^[a-zA-Z0-9_.-]{3,64}$/', $l)) $err = 'Login must be 3-64 chars (a-z 0-9 _ . -).';
        elseif (strlen($p) < 8) $err = 'Password must be at least 8 characters.';
        elseif ($p !== $p2) $err = 'Passwords do not match.';
        elseif (find_user($l)) $err = 'That login is taken.';
        if ($err === null) {
            throttle_hit('register');
            db()->prepare('INSERT INTO users(login,pwd_hash,access_level,last_login) VALUES(?,?,0,?)')
               ->execute([$l, password_hash($p, PASSWORD_DEFAULT), time()]);
            $u = find_user($l);
            session_regenerate_id(true);
            $_SESSION['uid'] = (int)$u['id'];
            $_SESSION['csrf'] = bin2hex(random_bytes(16));
            header('Location: ?'); exit;
        }
        render_register($err); exit;
    }
    render_register();
}

function do_opml_export(): void {
    $uid = sess_uid();
    if ($uid <= 0) { header('Location: ?op=login'); exit; }
    header('Content-Type: text/x-opml; charset=utf-8');
    header('Content-Disposition: attachment; filename="feeds-' . date('Y-m-d') . '.opml"');
    header('Cache-Control: no-store');
    echo opml_export($uid);
}

function base_url(): string {
    $https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    $path = strtok((string)($_SERVER['REQUEST_URI'] ?? '/'), '?');
    return ($https ? 'https' : 'http') . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . $path;
}
function rss_url(int $uid): string { return base_url() . '?op=rss&key=' . user_rss_key($uid); }


function do_setup(): void {
    if (user_count() > 0) { header('Location: ?'); exit; }
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        $l = trim((string)($_POST['login'] ?? ''));
        $p = (string)($_POST['password'] ?? ''); $p2 = (string)($_POST['password2'] ?? '');
        $err = null;
        if (!preg_match('/^[a-zA-Z0-9_.-]{3,64}$/', $l)) $err = 'Login must be 3-64 chars (a-z 0-9 _ . -).';
        elseif (strlen($p) < 8) $err = 'Password must be at least 8 characters.';
        elseif ($p !== $p2) $err = 'Passwords do not match.';
        elseif (!hash_equals($_SESSION['csrf'] ?? '', (string)($_POST['csrf'] ?? ''))) $err = 'Bad token.';
        if ($err === null) {
            db()->prepare('INSERT INTO users(login,pwd_hash,access_level,last_login) VALUES(?,?,10,?)')
               ->execute([$l, password_hash($p, PASSWORD_DEFAULT), time()]);
            $u = find_user($l);
            session_regenerate_id(true);
            $_SESSION['uid'] = (int)$u['id'];
            $_SESSION['csrf'] = bin2hex(random_bytes(16));
            header('Location: ?'); exit;
        }
        render_setup($err); exit;
    }
    render_setup();
}

/* --------------------------------- pages -------------------------------- */
function auth_css(): string {
    return <<<'CSS'
:root{--bg:#0e1116;--panel:#151a23;--line:#242d3d;--tx:#d5dbe6;--tx2:#8b95a7;--acc:#5aa9e6;--bad:#e5534b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;
display:flex;align-items:center;justify-content:center;min-height:100vh}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:28px;width:min(360px,92vw)}
.card h1{font-size:20px;margin:0 0 4px}.card p.sub{color:var(--tx2);margin:0 0 18px;font-size:13px}
input{width:100%;background:#0d1017;border:1px solid var(--line);border-radius:8px;padding:9px 11px;margin-bottom:10px;color:var(--tx);font:inherit}
input:focus{outline:none;border-color:var(--acc)}
button{width:100%;background:var(--acc);border:0;border-radius:8px;padding:10px;font:inherit;font-weight:600;color:#08131c;cursor:pointer}
button:hover{filter:brightness(1.1)}
.err{color:var(--bad);font-size:13px;margin:0 0 10px}
CSS;
}

function render_login(?string $err = null): void {
    $csrf = ensure_csrf();
    ?><!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
    <title>Sign in · tinytt</title><style><?= auth_css() ?> .alt{display:block;text-align:center;margin-top:12px;color:var(--tx2);font-size:13px}.alt a{color:var(--acc)}</style></head><body>
    <form class="card" method="post" action="?op=login" autocomplete="on">
      <h1>📡 tiny·tt</h1><p class="sub">encrypted rss reader — sign in</p>
      <?php if ($err): ?><p class="err"><?= htmlspecialchars($err) ?></p><?php endif; ?>
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
      <input name="login" placeholder="Login" required autofocus autocomplete="username">
      <input name="password" type="password" placeholder="Password" required autocomplete="current-password">
      <button type="submit">Sign in</button>
      <?php if (registration_open()): ?><span class="alt">No account yet? <a href="?op=register">Create one</a></span><?php endif; ?>
    </form></body></html><?php
}

function render_register(?string $err = null): void {
    $csrf = ensure_csrf();
    ?><!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
    <title>Create account · tinytt</title><style><?= auth_css() ?> .alt{display:block;text-align:center;margin-top:12px;color:var(--tx2);font-size:13px}.alt a{color:var(--acc)}</style></head><body>
    <form class="card" method="post" action="?op=register">
      <h1>📡 tiny·tt</h1><p class="sub">Create your account — your feeds stay private to you.</p>
      <?php if ($err): ?><p class="err"><?= htmlspecialchars($err) ?></p><?php endif; ?>
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
      <input name="login" placeholder="Login (3-64: a-z 0-9 _ . -)" required autofocus autocomplete="username">
      <input name="password" type="password" placeholder="Password (min 8)" required autocomplete="new-password">
      <input name="password2" type="password" placeholder="Repeat password" required autocomplete="new-password">
      <button type="submit">Create account</button>
      <span class="alt">Have one? <a href="?op=login">Sign in</a></span>
    </form></body></html><?php
}


function render_setup(?string $err = null): void {
    $csrf = ensure_csrf();
    ?><!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
    <title>Setup · tinytt</title><style><?= auth_css() ?></style></head><body>
    <form class="card" method="post" action="?op=setup">
      <h1>📡 tiny·tt</h1><p class="sub">First run — create the administrator account.</p>
      <?php if ($err): ?><p class="err"><?= htmlspecialchars($err) ?></p><?php endif; ?>
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
      <input name="login" placeholder="Admin login" required autofocus>
      <input name="password" type="password" placeholder="Password (min 8)" required>
      <input name="password2" type="password" placeholder="Repeat password" required>
      <button type="submit">Create account</button>
    </form></body></html><?php
}

function render_ui(array $u): void {
    $csrf = ensure_csrf();
    $admin = user_level((int)$u['id']) >= 10;
    $prefs = user_prefs((int)$u['id']);
    $theme = isset(THEMES[$prefs['theme']]) ? $prefs['theme'] : 'dark';
    $boot = ['csrf' => $csrf, 'uid' => (int)$u['id'], 'admin' => $admin, 'name' => $u['login'], 'theme' => $theme, 'themes' => THEMES];
?><!doctype html><html lang="en" data-theme="<?= htmlspecialchars($theme) ?>"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="<?= $theme === 'auto' ? 'dark light' : ($theme === 'dark' ? 'dark' : 'light') ?>">
<title>tiny·tt — encrypted rss</title>
<style>
/* theme colours with zero specificity (:where), so the user's own CSS - e.g. :root{--acc:red} - always wins */
:where(:root){--bg:#0e1116;--panel:#151a23;--panel2:#1b2230;--line:#242d3d;--tx:#d5dbe6;--tx2:#8b95a7;--acc:#5aa9e6;--gold:#e0b04e;--bad:#e5534b;--input:#0d1017;--onacc:#08131c;--drop:#5aa9e633}
:where(html[data-theme=light]){--bg:#f5f6f8;--panel:#ffffff;--panel2:#eef1f5;--line:#d8dde5;--tx:#1d2330;--tx2:#5b6677;--acc:#1f6fb2;--gold:#b7861f;--bad:#c93c35;--input:#ffffff;--onacc:#ffffff;--drop:#1f6fb22e}
:where(html[data-theme=sepia]){--bg:#f3ead6;--panel:#faf4e4;--panel2:#eee3c8;--line:#dccfae;--tx:#3a3125;--tx2:#78684f;--acc:#8a5a2b;--gold:#b07a1f;--bad:#b3412f;--input:#fffaf0;--onacc:#ffffff;--drop:#8a5a2b2e}
@media (prefers-color-scheme: light){:where(html[data-theme=auto]){--bg:#f5f6f8;--panel:#ffffff;--panel2:#eef1f5;--line:#d8dde5;--tx:#1d2330;--tx2:#5b6677;--acc:#1f6fb2;--gold:#b7861f;--bad:#c93c35;--input:#ffffff;--onacc:#ffffff;--drop:#1f6fb22e}}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}
#app{display:flex;height:100vh;overflow:hidden}
#sb{width:290px;min-width:290px;background:var(--panel);border-right:1px solid var(--line);display:flex;flex-direction:column}
.brand{padding:14px 16px;font-weight:700;letter-spacing:.4px;border-bottom:1px solid var(--line)}
.brand small{color:var(--tx2);font-weight:400}
.userbox{display:flex;justify-content:space-between;align-items:center;padding:8px 16px;color:var(--tx2);font-size:13px;border-bottom:1px solid var(--line)}
#feeds{flex:1;overflow:auto;padding:8px}
.sec{font-size:11px;text-transform:uppercase;letter-spacing:.12em;color:var(--tx2);padding:12px 8px 4px;display:flex;justify-content:space-between;align-items:center;border-radius:6px}
.sec[draggable=true]{cursor:grab}
.feed{display:flex;align-items:center;gap:6px;padding:6px 8px;border-radius:8px;cursor:pointer}
.feed[draggable=true]{cursor:grab}
.feed:hover{background:var(--panel2)}
.feed.active{background:var(--panel2);outline:1px solid var(--line)}
.feed.dragging,.sec.dragging{opacity:.4}
.drop-before{box-shadow:inset 0 2px 0 var(--acc)}.drop-after{box-shadow:inset 0 -2px 0 var(--acc)}.drop-into{background:var(--drop)}
.fname{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ferr{color:var(--bad);font-size:12px}
.badge{background:var(--acc);color:var(--onacc);font-size:11px;font-weight:700;border-radius:99px;padding:1px 7px}
.x,.gear{color:var(--tx2);cursor:pointer;padding:0 4px;visibility:hidden}
.feed:hover .x,.sec:hover .x,.feed:hover .gear{visibility:visible}.x:hover{color:var(--bad)}.gear:hover{color:var(--acc)}
@media(hover:none){.gear{visibility:visible}}
.sub{border-top:1px solid var(--line);padding:10px}
input,select,button,textarea{font:inherit;color:inherit}
input,select,textarea{width:100%;background:var(--input);border:1px solid var(--line);border-radius:8px;padding:7px 9px;margin-bottom:6px;color:var(--tx)}
textarea{font:13px/1.4 ui-monospace,Consolas,monospace;min-height:110px;resize:vertical}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--acc)}
button{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:7px 10px;cursor:pointer;color:var(--tx)}
button:hover{border-color:var(--acc);color:var(--acc)}
.row2{display:flex;gap:6px}.row2 input,.row2 select{margin:0;flex:1}
main{flex:1;display:flex;flex-direction:column;min-width:0}
#topbar{display:flex;align-items:center;gap:8px;padding:10px 14px;border-bottom:1px solid var(--line);background:var(--panel);flex-wrap:wrap}
#viewTitle{font-weight:600}.grow{flex:1}
#chk{color:var(--tx2);font-size:12px}
.seg{display:flex;border:1px solid var(--line);border-radius:8px;overflow:hidden}
.seg button{border:0;border-radius:0;background:transparent;color:var(--tx2)}
.seg button.on{background:var(--acc);color:var(--onacc);font-weight:600}
.tbtn{font-size:13px;padding:4px 9px}
#list{flex:1;overflow:auto}
.item{padding:10px 16px;border-bottom:1px solid var(--line);cursor:pointer}
.item:hover{background:var(--panel)}
.item .r1{display:flex;gap:8px;align-items:baseline}
.item .ttl{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--tx2)}
.item.unread .ttl{color:var(--tx);font-weight:600}
.item .time{color:var(--tx2);font-size:12px;white-space:nowrap}
.item .r2{display:flex;gap:8px;margin-top:2px;font-size:13px;color:var(--tx2)}
.item .src{color:var(--acc);white-space:nowrap}
.item .snip{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.star{cursor:pointer;color:var(--tx2)}.star.on{color:var(--gold)}
.empty{padding:40px;text-align:center;color:var(--tx2)}
#article{flex:1;overflow:auto;padding:24px;display:none}
#article h1{font-size:22px;margin:8px 0}
#article h1 a{color:var(--tx);text-decoration:none}#article h1 a:hover{color:var(--acc)}
.meta{color:var(--tx2);font-size:13px;margin-bottom:16px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.meta .src{color:var(--acc)}
.acBody{max-width:46rem}
.acBody img,.acBody video{max-width:100%;height:auto;border-radius:6px}
.acBody a{color:var(--acc)}
.acBody pre{background:var(--input);padding:10px;border-radius:8px;overflow:auto}
.acBody blockquote{border-left:3px solid var(--line);margin-left:0;padding-left:12px;color:var(--tx2)}
#toasts{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z-index:99}
.toast{background:var(--panel2);border:1px solid var(--acc);padding:9px 14px;border-radius:8px;box-shadow:0 6px 24px #0008;animation:fade 4s forwards}
.toast.bad{border-color:var(--bad)}
@keyframes fade{0%,80%{opacity:1}100%{opacity:0}}
.spin{animation:rot 1s linear infinite;display:inline-block}@keyframes rot{to{transform:rotate(360deg)}}
.modal{position:fixed;inset:0;background:#000a;display:flex;align-items:center;justify-content:center;z-index:50}
.modal[hidden]{display:none}
.mbox{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;width:min(470px,92vw);max-height:88vh;overflow:auto}
.mhead{display:flex;justify-content:space-between;font-weight:700;margin-bottom:10px}
.mbox .sec{padding-left:0}
.hint{color:var(--tx2);font-size:12px;margin:0 0 6px}
.warn{color:var(--bad);font-size:13px;margin:4px 0}
.urow{display:flex;gap:6px;align-items:center;padding:6px 0;border-bottom:1px solid var(--line);flex-wrap:wrap}
.urow button{padding:2px 8px;font-size:12px}
.urow .who{flex:1;min-width:140px}.urow small{color:var(--tx2)}
.chk{display:flex;gap:8px;align-items:center;margin:4px 0 8px}.chk input{width:auto;margin:0}
code.link{display:block;word-break:break-all;background:var(--input);border:1px solid var(--line);border-radius:8px;padding:6px 8px;font-size:12px;margin-bottom:6px}
#btnMenu{display:none}
@media(max-width:800px){
 #sb{position:fixed;left:0;top:0;bottom:0;z-index:40;transform:translateX(-100%);transition:.2s}
 body.sidenav #sb{transform:none;box-shadow:0 0 60px #000c}
 #btnMenu{display:inline-block}
}
</style>
<style id="userCss"><?= safe_css($prefs['custom_css']) ?></style></head><body>
<div id="app">
  <aside id="sb">
    <div class="brand">📡 carss <small>encrypted</small></div>
    <div class="userbox"><span><?= htmlspecialchars((string)$u['login']) ?></span>
      <button class="tbtn" id="btnSet" title="Settings">⚙</button></div>
    <div id="feeds"></div>
    <div class="sub">
      <input id="subUrl" type="url" placeholder="Subscribe: paste feed URL">
      <select id="subCat"></select>
      <button id="subBtn" style="width:100%">+ Add feed</button>
      <div class="row2"><input id="catName" placeholder="New category"><button id="catBtn">+</button></div>
    </div>
  </aside>
  <main>
    <div id="topbar">
      <button id="btnMenu" class="tbtn">☰</button>
      <span id="viewTitle"></span>
      <span class="grow"></span>
      <span id="chk" title="Feeds are fetched by themselves when their refresh interval is up"></span>
      <div class="seg"><button data-view="unread" class="on">Unread</button><button data-view="all">All</button></div>
      <button id="btnRead" class="tbtn" title="Mark this view as read">✓ Mark read</button>
      <button id="btnUpd" class="tbtn" title="Fetch all your feeds now"><span id="updIcon">⟳</span> Refresh</button>
      <button id="btnOut" class="tbtn" title="Log out">Logout</button>
    </div>
    <div id="list"></div>
    <div id="article">
      <button class="tbtn" id="aBack">← Back</button>
      <h1 id="aTitle"></h1>
      <div class="meta" id="aMeta"></div>
      <div class="acBody" id="aBody"></div>
    </div>
  </main>
</div>
<div id="toasts"></div>

<div id="modal" class="modal" hidden>
  <div class="mbox">
    <div class="mhead">Settings <button class="tbtn" id="mClose">✕</button></div>

    <div class="sec">Appearance</div>
    <select id="thSel"></select>
    <p class="hint">Your own CSS (only for you, added after the theme) — e.g. <code>body{font-size:17px}</code> or <code>:root{--acc:#e67e22}</code></p>
    <textarea id="thCss" spellcheck="false"></textarea>
    <button id="thSave" style="width:100%">Save appearance</button>

    <div class="sec">Feeds</div>
    <div class="row2" style="margin-bottom:6px"><a href="?op=opml" id="opmlOut" style="flex:1"><button style="width:100%">⇩ Export OPML</button></a>
      <button id="opmlInBtn" style="flex:1">⇧ Import OPML…</button><input type="file" id="opmlFile" accept=".opml,.xml,text/xml,text/x-opml" hidden></div>
    <p class="hint">Import adds the feeds (folders become categories) and skips ones you already have. They are fetched by the next refresh.</p>

    <div class="sec">Starred articles as RSS</div>
    <code class="link" id="rssLink"></code>
    <div class="row2"><button id="rssCopy" style="flex:1">Copy link</button><button id="rssNew" style="flex:1" title="The old link stops working">New link</button></div>

    <div class="sec">Change password</div>
    <input id="pwCur" type="password" placeholder="Current password">
    <input id="pwNew" type="password" placeholder="New password (min 8)">
    <button id="pwBtn" style="width:100%">Change password</button>

    <?php if ($admin): ?>
    <div class="sec">Admin — site</div>
    <label class="chk"><input type="checkbox" id="adReg"> Anyone can create an account (sign-up link on the login page)</label>
    <p class="hint">Default refresh interval for every feed (each feed can have its own — ⚙ next to it):</p>
    <select id="adIv"></select>
    <div id="adWarn"></div>
    <div class="sec">Admin — users</div>
    <div id="userList"></div>
    <div class="row2" style="margin-top:8px">
      <input id="nuLogin" placeholder="login"><input id="nuPass" type="password" placeholder="password">
      <button id="nuBtn">Add</button>
    </div>
    <label class="chk"><input type="checkbox" id="nuAdmin"> as admin</label>
    <?php endif; ?>
  </div>
</div>

<div id="fmodal" class="modal" hidden>
  <div class="mbox">
    <div class="mhead"><span id="fmTitle">Feed</span> <button class="tbtn" id="fmClose">✕</button></div>
    <code class="link" id="fmUrl"></code>
    <p class="hint" id="fmInfo"></p>
    <div class="sec">Category</div>
    <select id="fmCat"></select>
    <div class="sec">Refresh interval</div>
    <select id="fmIv"></select>
    <div class="sec">Position</div>
    <div class="row2"><button id="fmUp" style="flex:1">▲ Move up</button><button id="fmDown" style="flex:1">▼ Move down</button></div>
    <p class="hint">Or drag feeds and categories in the sidebar.</p>
    <div class="row2" style="margin-top:10px"><button id="fmSave" style="flex:1">Save</button><button id="fmDel" style="flex:1">Unsubscribe…</button></div>
  </div>
</div>
<script>
const B = <?= json_encode($boot, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP) ?>;
const $ = s => document.querySelector(s);
const S = { feeds:[], cats:[], counters:{all:0,fresh:0,starred:0,due:0}, fid:-4, view:'unread', items:[], cur:null, busy:false,
            intervals:{}, defIv:3600, lastCheck:0 };

async function rpc(a, p={}) {
  const fd = new URLSearchParams(); fd.set('a', a);
  for (const [k,v] of Object.entries(p)) fd.set(k, v);
  const r = await fetch('?op=rpc', { method:'POST', headers:{'X-CSRF-Token':B.csrf}, body:fd });
  if (r.status === 401) { location.href = '?'; throw new Error('session expired'); }
  const j = await r.json().catch(() => ({ error:'Bad response' }));
  if (j.error) throw new Error(j.error);
  return j;
}
function esc(s){ const d = document.createElement('div'); d.textContent = s ?? ''; return d.innerHTML; }
function relTime(ts){ const d = Math.max(0, Date.now()/1000 - ts);
  if (d < 60) return 'now'; if (d < 3600) return Math.floor(d/60)+'m';
  if (d < 86400) return Math.floor(d/3600)+'h'; if (d < 86400*7) return Math.floor(d/86400)+'d';
  return new Date(ts*1000).toLocaleDateString(); }
function ivName(s){ return S.intervals[s] || (s >= 3600 ? (s/3600)+' h' : (s/60)+' min'); }
function toast(msg, bad){ const t = document.createElement('div'); t.className = 'toast'+(bad?' bad':'');
  t.textContent = msg; $('#toasts').appendChild(t); setTimeout(() => t.remove(), 4200); }
function feedTitle(id){ if (id === -4) return 'All articles'; if (id === -3) return 'Fresh';
  if (id === -1) return 'Starred'; const f = S.feeds.find(f => f.id === id); return f ? f.title : '#'+id; }

async function loadAll(){ await loadFeeds(); await loadHeadlines(); }
async function loadFeeds(){
  const j = await rpc('feeds');
  S.feeds = j.feeds; S.cats = j.cats; S.counters = j.counters; S.intervals = j.intervals; S.defIv = j.default_interval; S.lastCheck = j.last_check;
  renderSidebar(); renderCatSelect(); renderChk();
}
function renderChk(){
  const ago = t => { const r = relTime(t); return r === 'now' ? 'just now' : r + ' ago'; };
  $('#chk').textContent = S.lastCheck ? `checked ${ago(S.lastCheck)} · every ${ivName(S.defIv)}` : '';
}
function renderCatSelect(){
  const opts = '<option value="0">Uncategorized</option>' + S.cats.map(c => `<option value="${c.id}">${esc(c.title)}</option>`).join('');
  $('#subCat').innerHTML = opts; $('#fmCat').innerHTML = opts;
}
function renderSidebar(){
  const item = (id,name,count) =>
    `<div class="feed${S.fid===id?' active':''}" data-id="${id}">
       <span class="x" style="visibility:hidden">·</span>
       <span class="fname">${esc(name)}</span>
       ${count>0?`<span class="badge">${count>999?'999+':count}</span>`:''}</div>`;
  let html = '<div class="sec">Views</div>'
    + item(-4,'All articles',S.counters.all)
    + item(-3,'Fresh (< 24 h)',S.counters.fresh)
    + item(-1,'Starred',S.counters.starred);
  const byCat = {0:[]};
  for (const f of S.feeds) (byCat[f.category_id] ??= []).push(f);
  for (const c of [{id:0,title:'Uncategorized'}, ...S.cats]) {
    html += `<div class="sec" data-cat="${c.id}"${c.id>0?' draggable="true" title="Drag to reorder categories"':''}>${esc(c.title)}${c.id>0?`<span class="x" data-delcat="${c.id}" title="Delete category">✕</span>`:''}</div>`;
    for (const f of (byCat[c.id] || [])) {
      const tip = `${f.feed_url}\nchecked ${f.last_updated ? relTime(f.last_updated)+' ago' : 'never'} · every ${ivName(f.update_interval || S.defIv)}${f.update_interval ? '' : ' (default)'}` + (f.last_error ? `\nlast error: ${f.last_error}` : '');
      html += `<div class="feed${S.fid===f.id?' active':''}" data-id="${f.id}" data-feed="${f.id}" data-cat="${c.id}" draggable="true" title="${esc(tip)}">
        <span class="x" data-delfeed="${f.id}" title="Unsubscribe">✕</span>
        <span class="fname">${esc(f.title)}</span>${f.last_error?'<span class="ferr" title="'+esc(f.last_error)+'">⚠</span>':''}
        ${f.unread>0?`<span class="badge">${f.unread>999?'999+':f.unread}</span>`:''}
        <span class="gear" data-gear="${f.id}" title="Feed settings">⚙</span></div>`;
    }
  }
  $('#feeds').innerHTML = html;
}
$('#feeds').addEventListener('click', e => {
  const g = e.target.closest('[data-gear]');
  if (g) { e.stopPropagation(); openFeedDlg(+g.dataset.gear); return; }
  const df = e.target.closest('[data-delfeed]');
  if (df) { e.stopPropagation();
    if (confirm('Unsubscribe this feed and delete its articles?'))
      rpc('removeFeed', { feed_id: df.dataset.delfeed })
        .then(() => { if (S.fid == df.dataset.delfeed) S.fid = -4; loadAll(); })
        .catch(err => toast(err.message, 1));
    return; }
  const dc = e.target.closest('[data-delcat]');
  if (dc) { e.stopPropagation();
    if (confirm('Delete category? Its feeds move to Uncategorized.'))
      rpc('removeCategory', { id: dc.dataset.delcat }).then(loadAll).catch(err => toast(err.message, 1));
    return; }
  const f = e.target.closest('.feed');
  if (f) selectFeed(+f.dataset.id);
});

/* ---- drag & drop: feeds (reorder, or onto another category) and categories (reorder) ---- */
const DD = { el:null, kind:null };
function clearDrop(){ document.querySelectorAll('.drop-before,.drop-after,.drop-into').forEach(x => x.classList.remove('drop-before','drop-after','drop-into')); }
function currentOrder(){                      // read the order straight from the sidebar
  const cats = [...document.querySelectorAll('#feeds .sec[data-cat]')].map(x => +x.dataset.cat).filter(id => id > 0);
  const feeds = {}; let cat = null;
  for (const n of document.querySelectorAll('#feeds .sec[data-cat], #feeds .feed[data-feed]')) {
    if (n.classList.contains('sec')) { cat = +n.dataset.cat; feeds[cat] = feeds[cat] || []; }
    else if (cat !== null) feeds[cat].push(+n.dataset.feed);
  }
  return { cats, feeds };
}
async function saveOrder(){
  try { await rpc('reorder', { order: JSON.stringify(currentOrder()) }); }
  catch (e) { toast(e.message, 1); }
  await loadFeeds();
}
$('#feeds').addEventListener('dragstart', e => {
  const f = e.target.closest('.feed[data-feed]'), c = e.target.closest('.sec[draggable=true]');
  DD.el = f || c; DD.kind = f ? 'feed' : (c ? 'cat' : null);
  if (!DD.el) return;
  DD.el.classList.add('dragging'); e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', DD.kind);
});
$('#feeds').addEventListener('dragend', () => { if (DD.el) DD.el.classList.remove('dragging'); DD.el = null; clearDrop(); });
function dropTarget(e){
  if (!DD.el) return null;
  if (DD.kind === 'feed') {
    const f = e.target.closest('.feed[data-feed]'); if (f && f !== DD.el) {
      const r = f.getBoundingClientRect(); return { el:f, where: e.clientY < r.top + r.height/2 ? 'before' : 'after' }; }
    const c = e.target.closest('.sec[data-cat]'); if (c) return { el:c, where:'into' };
  } else {
    const c = e.target.closest('.sec[draggable=true]'); if (c && c !== DD.el) {
      const r = c.getBoundingClientRect(); return { el:c, where: e.clientY < r.top + r.height/2 ? 'before' : 'after' }; }
  }
  return null;
}
$('#feeds').addEventListener('dragover', e => {
  const t = dropTarget(e); clearDrop(); if (!t) return;
  e.preventDefault(); e.dataTransfer.dropEffect = 'move'; t.el.classList.add('drop-' + t.where);
});
$('#feeds').addEventListener('drop', e => {
  const t = dropTarget(e); clearDrop(); if (!t) return;
  e.preventDefault();
  if (DD.kind === 'feed') {
    if (t.where === 'into') t.el.after(DD.el); else t.el[t.where === 'before' ? 'before' : 'after'](DD.el);
  } else {                                     // move the category header together with its feeds
    const group = [DD.el]; let n = DD.el.nextElementSibling;
    while (n && n.classList.contains('feed')) { group.push(n); n = n.nextElementSibling; }
    let anchor = t.el;
    if (t.where === 'after') { let m = t.el.nextElementSibling; while (m && m.classList.contains('feed')) { anchor = m; m = m.nextElementSibling; } }
    if (t.where === 'before') group.forEach(g => anchor.before(g)); else group.slice().reverse().forEach(g => anchor.after(g));
  }
  saveOrder();
});

/* ---- per-feed settings (also the way to reorder on phones / touch screens) ---- */
let FM = null;
function ivOptions(withDefault){
  return (withDefault ? `<option value="0">Site default (${esc(ivName(S.defIv))})</option>` : '') +
    Object.entries(S.intervals).map(([s,n]) => `<option value="${s}">${esc(n)}</option>`).join('');
}
function openFeedDlg(id){
  const f = S.feeds.find(x => x.id === id); if (!f) return;
  FM = f;
  $('#fmTitle').textContent = f.title; $('#fmUrl').textContent = f.feed_url;
  $('#fmInfo').textContent = `Last checked ${f.last_updated ? relTime(f.last_updated)+' ago' : 'never'} · next check ${f.next_update > Date.now()/1000 ? 'in ' + relTime(2*Date.now()/1000 - f.next_update) : 'on the next refresh'}` + (f.last_error ? ` · last error: ${f.last_error}` : '');
  $('#fmCat').value = f.category_id; $('#fmIv').innerHTML = ivOptions(true); $('#fmIv').value = f.update_interval;
  $('#fmodal').hidden = false;
}
function moveFeed(dir){
  const el = document.querySelector(`#feeds .feed[data-feed="${FM.id}"]`); if (!el) return;
  const sib = dir < 0 ? el.previousElementSibling : el.nextElementSibling;
  if (!sib || !sib.classList.contains('feed') || !sib.dataset.feed) return toast(dir < 0 ? 'Already first in its category' : 'Already last in its category');
  if (dir < 0) sib.before(el); else sib.after(el);
  saveOrder();
}
$('#fmUp').onclick = () => moveFeed(-1); $('#fmDown').onclick = () => moveFeed(1);
$('#fmClose').onclick = () => $('#fmodal').hidden = true;
$('#fmodal').addEventListener('click', e => { if (e.target.id === 'fmodal') $('#fmodal').hidden = true; });
$('#fmSave').onclick = async () => {
  try {
    const p = { feed_id: FM.id, update_interval: $('#fmIv').value };
    if (+$('#fmCat').value !== FM.category_id) p.category_id = $('#fmCat').value;
    await rpc('setFeed', p); $('#fmodal').hidden = true; toast('Feed saved'); await loadFeeds();
  } catch (e) { toast(e.message, 1); }
};
$('#fmDel').onclick = () => {
  if (!confirm('Unsubscribe this feed and delete its articles?')) return;
  rpc('removeFeed', { feed_id: FM.id }).then(() => { $('#fmodal').hidden = true; if (S.fid == FM.id) S.fid = -4; loadAll(); }).catch(err => toast(err.message, 1));
};

function selectFeed(id){ S.fid = id; closeArticle(); renderSidebar(); loadHeadlines(); }

async function loadHeadlines(){
  $('#viewTitle').textContent = feedTitle(S.fid);
  try { const j = await rpc('headlines', { feed_id: S.fid, view: S.view });
        S.items = j.items; renderList(); }
  catch (e) { toast(e.message, 1); }
}
function renderList(){
  const L = $('#list');
  if (!S.items.length) { L.innerHTML = '<div class="empty">Nothing here. Try <b>Refresh</b>, or switch to <b>All</b>.</div>'; return; }
  L.innerHTML = S.items.map(it => `
    <div class="item${it.unread?' unread':''}" data-id="${it.id}">
      <div class="r1">
        <span class="star${it.starred?' on':''}" data-star="${it.id}">${it.starred?'★':'☆'}</span>
        <span class="ttl">${esc(it.title)}</span>
        <span class="time">${relTime(it.updated)}</span>
      </div>
      <div class="r2"><span class="src">${esc(it.feed_title||'')}</span>
        ${it.excerpt?`<span class="snip">${esc(it.excerpt)}</span>`:''}</div>
    </div>`).join('');
}
$('#list').addEventListener('click', e => {
  const st = e.target.closest('[data-star]');
  if (st) { e.stopPropagation(); toggleStar(+st.dataset.star); return; }
  const it = e.target.closest('.item');
  if (it) openArticle(+it.dataset.id);
});
async function toggleStar(id){
  try {
    const j = await rpc('update', { ids:id, field:'starred', value:2 });
    if (j.id !== undefined) {
      const it = S.items.find(i => i.id === id);
      if (it) it.starred = j.starred;
      if (S.cur && S.cur.id === id) { S.cur.starred = j.starred; syncArticleMeta(); }
      renderList();
    }
  } catch (e) { toast(e.message, 1); }
}
function decUnread(fid){
  const f = S.feeds.find(x => x.id === fid);
  if (f && f.unread > 0) f.unread--;
  if (S.counters.all > 0) S.counters.all--;
  renderSidebar();
}
async function openArticle(id){
  const it = S.items.find(i => i.id === id);
  try {
    const j = await rpc('article', { id });
    S.cur = j;
    $('#aTitle').innerHTML = `<a href="${esc(j.link)}" target="_blank" rel="noopener noreferrer">${esc(j.title || '(untitled)')}</a>`;
    $('#aMeta').innerHTML = `<span class="src">${esc(j.feed_title)}</span> · ${new Date(j.updated*1000).toLocaleString()}` +
      (j.author ? ` · ${esc(j.author)}` : '') +
      ` <button id="aStar" class="tbtn"></button> <button id="aUnread" class="tbtn">mark unread</button>`;
    $('#aBody').innerHTML = j.content || '<i>(no content stored)</i>';
    syncArticleMeta();
    $('#list').style.display = 'none'; $('#article').style.display = 'block';
    $('#aStar').onclick = () => toggleStar(j.id);
    $('#aUnread').onclick = async () => {
      await rpc('update', { ids:j.id, field:'unread', value:1 });
      closeArticle(); loadAll();
    };
    if (it && it.unread) {
      it.unread = false;
      rpc('update', { ids:id, field:'unread', value:0 }).catch(() => {});
      decUnread(it.feed_id); renderList();
    }
  } catch (e) { toast(e.message, 1); }
}
function syncArticleMeta(){ if (S.cur && $('#aStar')) $('#aStar').textContent = S.cur.starred ? '★ starred' : '☆ star'; }
function closeArticle(){ $('#article').style.display = 'none'; $('#list').style.display = 'block'; S.cur = null; }
$('#aBack').onclick = closeArticle;

/* refresh: due feeds only (automatic), or every feed (the button); big lists go in batches */
async function refreshFeeds(force){
  if (S.busy) return; S.busy = true; $('#updIcon').classList.add('spin');
  let upd = 0, added = 0;
  try {
    for (let round = 0; round < 40; round++) {
      const j = await rpc('updateFeeds', force ? { force:1 } : {});
      upd += j.updated; added += j.new_articles;
      if (!j.remaining || !j.updated) break;
      toast(`Fetched ${upd} feed(s), ${j.remaining} to go…`);
    }
    toast(`${force?'':'Auto-refresh: '}${upd} feed(s), ${added} new article(s)`);
    await loadAll();
  } catch (e) { toast(e.message, 1); }
  finally { S.busy = false; $('#updIcon').classList.remove('spin'); }
}
$('#btnUpd').onclick = () => refreshFeeds(true);
$('#btnRead').onclick = async () => {
  if (!confirm(`Mark everything in “${feedTitle(S.fid)}” as read?`)) return;
  try { await rpc('markFeedRead', { feed_id: S.fid }); await loadAll(); } catch (e) { toast(e.message, 1); }
};
document.querySelectorAll('.seg button').forEach(b => b.onclick = () => {
  S.view = b.dataset.view;
  document.querySelectorAll('.seg button').forEach(x => x.classList.toggle('on', x === b));
  loadHeadlines();
});
$('#btnOut').onclick = () => location.href = '?op=logout';
$('#btnMenu').onclick = () => document.body.classList.toggle('sidenav');

$('#subBtn').onclick = async () => {
  const url = $('#subUrl').value.trim();
  if (!url) return toast('Enter a feed URL', 1);
  try { toast('Fetching feed…');
    const j = await rpc('addFeed', { url, category_id: $('#subCat').value });
    $('#subUrl').value = '';
    toast(`Added: ${j.title}` + (j.note ? ` (${j.note})` : ''));
    await loadAll();
  } catch (e) { toast(e.message, 1); }
};
$('#catBtn').onclick = async () => {
  const t = $('#catName').value.trim(); if (!t) return;
  try { await rpc('addCategory', { title:t }); $('#catName').value = ''; await loadFeeds(); }
  catch (e) { toast(e.message, 1); }
};

/* ---- settings ---- */
function closeModal(){ $('#modal').hidden = true; }
$('#thSel').innerHTML = Object.entries(B.themes).map(([k,n]) => `<option value="${k}">${esc(n)}</option>`).join('');
$('#thSel').value = B.theme;
$('#thSel').onchange = () => document.documentElement.dataset.theme = $('#thSel').value;          // live preview
$('#thCss').oninput = () => $('#userCss').textContent = $('#thCss').value;
async function loadPrefs(){
  const j = await rpc('prefs');
  $('#thSel').value = j.theme; $('#thCss').value = j.custom_css; $('#rssLink').textContent = j.rss_url;
}
$('#btnSet').onclick = () => { $('#modal').hidden = false; loadPrefs().catch(e => toast(e.message, 1)); if (B.admin) { loadUsers().catch(() => {}); loadAdmin().catch(() => {}); } };
$('#mClose').onclick = () => { closeModal(); };
$('#modal').addEventListener('click', e => { if (e.target.id === 'modal') closeModal(); });
$('#thSave').onclick = async () => {
  try { await rpc('prefs', { sub:'set', theme: $('#thSel').value, custom_css: $('#thCss').value }); B.theme = $('#thSel').value; toast('Appearance saved'); }
  catch (e) { toast(e.message, 1); }
};
$('#opmlInBtn').onclick = () => $('#opmlFile').click();
$('#opmlFile').onchange = async () => {
  const f = $('#opmlFile').files[0]; if (!f) return;
  try {
    const j = await rpc('importOpml', { opml: await f.text() });
    toast(`OPML: ${j.added} feed(s) added, ${j.duplicates} already there` + (j.categories ? `, ${j.categories} new categor${j.categories>1?'ies':'y'}` : '') + (j.invalid ? `, ${j.invalid} invalid` : ''));
    $('#opmlFile').value = ''; await loadFeeds();
    if (j.added) refreshFeeds(false);
  } catch (e) { toast(e.message, 1); }
};
$('#rssCopy').onclick = () => navigator.clipboard.writeText($('#rssLink').textContent).then(() => toast('Link copied'), () => toast('Copy failed', 1));
$('#rssNew').onclick = async () => {
  if (!confirm('Make a new link? The old one stops working.')) return;
  try { const j = await rpc('newRssKey'); $('#rssLink').textContent = j.rss_url; toast('New link made'); } catch (e) { toast(e.message, 1); }
};
$('#pwBtn').onclick = async () => {
  try { await rpc('changePassword', { current: $('#pwCur').value, new: $('#pwNew').value });
        toast('Password changed'); $('#pwCur').value = $('#pwNew').value = ''; }
  catch (e) { toast(e.message, 1); }
};
<?php if ($admin): ?>
async function loadAdmin(){
  const j = await rpc('admin');
  $('#adReg').checked = j.registration_open;
  $('#adIv').innerHTML = ivOptions(false); $('#adIv').value = j.default_interval;
  $('#adWarn').innerHTML = j.warnings.map(w => `<p class="warn">⚠ ${esc(w)}</p>`).join('');
}
$('#adReg').onchange = () => rpc('admin', { sub:'set', registration_open: $('#adReg').checked ? '1' : '0' })
  .then(() => toast($('#adReg').checked ? 'Sign-up is open' : 'Sign-up is closed')).catch(e => toast(e.message, 1));
$('#adIv').onchange = () => rpc('admin', { sub:'set', default_interval: $('#adIv').value })
  .then(() => { toast('Default refresh interval saved'); loadFeeds(); }).catch(e => toast(e.message, 1));
async function loadUsers(){
  const j = await rpc('users', { sub:'list' });
  $('#userList').innerHTML = j.users.map(u =>
    `<div class="urow"><span class="who">${esc(u.login)}${u.access_level>=10?' <em>(admin)</em>':''}<br>
       <small>${u.feeds} feed(s) · last login ${u.last_login ? relTime(u.last_login)+' ago' : 'never'}</small></span>
     <button data-uid="${u.id}" data-act="pw">reset pw</button>
     ${u.id!==B.uid?`<button data-uid="${u.id}" data-act="role" data-admin="${u.access_level>=10?0:1}">${u.access_level>=10?'make user':'make admin'}</button>
                     <button data-uid="${u.id}" data-act="del">✕</button>`:''}</div>`).join('');
}
$('#nuBtn').onclick = async () => {
  try { await rpc('users', { sub:'add', login: $('#nuLogin').value, password: $('#nuPass').value, admin: $('#nuAdmin').checked ? 1 : '' });
        toast('User added'); $('#nuLogin').value = $('#nuPass').value = ''; $('#nuAdmin').checked = false; loadUsers(); }
  catch (e) { toast(e.message, 1); }
};
$('#userList').addEventListener('click', async e => {
  const b = e.target.closest('button[data-uid]'); if (!b) return;
  const id = b.dataset.uid;
  try {
    if (b.dataset.act === 'pw') {
      const np = prompt('New password (min 8):'); if (!np) return;
      await rpc('users', { sub:'reset', id, np }); toast('Password reset');
    } else if (b.dataset.act === 'role') {
      await rpc('users', { sub:'role', id, admin: b.dataset.admin === '1' ? 1 : '' }); loadUsers();
    } else {
      if (!confirm('Delete this user, their feeds and articles?')) return;
      await rpc('users', { sub:'del', id }); loadUsers();
    }
  } catch (err) { toast(err.message, 1); }
});
<?php endif; ?>

addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    if (!$('#fmodal').hidden) $('#fmodal').hidden = true;
    else if (!$('#modal').hidden) closeModal();
    else if ($('#article').style.display === 'block') closeArticle();
  }
});

(async function init(){
  try {
    await loadAll();
    if (S.counters.due > 0) refreshFeeds(false); // lazy background update
  } catch (e) { toast(e.message, 1); }
  // while the page stays open: fetch whatever becomes due (checked every 5 minutes)
  setInterval(async () => { if (S.busy) return; try { await loadFeeds(); if (S.counters.due > 0) refreshFeeds(false); } catch (e) {} }, 300000);
  setInterval(renderChk, 60000);
})();
</script>
<noscript><p style="padding:20px">This app requires JavaScript.</p></noscript>
</body></html><?php
}


/* -------------------------------- router -------------------------------- */
ensure_data_dir();
init_schema();
migrate_schema();

$op = strtolower((string)($_REQUEST['op'] ?? ''));

$sid = (string)($_GET['sid'] ?? $_POST['sid'] ?? '');
if ($sid === '' && $op === 'api') {                  // tt-rss clients send the session id inside the JSON body
    $jb = json_decode((string)file_get_contents('php://input'), true);
    if (is_array($jb) && isset($jb['sid'])) $sid = (string)$jb['sid'];
}
if ($sid !== '' && preg_match('/^[A-Za-z0-9,\-]{8,128}$/', $sid)) session_id($sid);
ini_set('session.use_strict_mode', '1');
ini_set('session.gc_maxlifetime', (string)SESSION_LIFETIME);
session_name('tinytt');
session_set_cookie_params([
    'lifetime' => SESSION_LIFETIME, 'path' => '/',
    'httponly' => true, 'samesite' => 'Lax',
    'secure' => !empty($_SERVER['HTTPS']),
]);
session_start();

switch ($op) {
    case 'api':    handle_api();  exit;
    case 'rpc':    handle_rpc();  exit;
    case 'cron':   handle_cron(); exit;
    case 'rss':    handle_rss();  exit;  // <-- ADD THIS
    case 'logout': do_logout();   exit;
    case 'login':  do_login();    exit;
    case 'setup':  do_setup();    exit;
    case 'register': do_register(); exit;
    case 'opml':   do_opml_export(); exit;
}

if (user_count() === 0) { render_setup(); exit; }
$u = user_row(sess_uid());
if (!$u) { render_login(); exit; }
render_ui($u);