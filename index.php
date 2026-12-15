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
 */

/* ---------------------------- configuration ---------------------------- */
const DATA_DIR            = __DIR__ . '/data';
const ACCESS_KEY          = '';                     // master key; '' = auto-generate DATA_DIR/.key
const CRON_KEY            = 'change-me-cron';       // '' disables ?op=cron
const SESSION_LIFETIME    = 604800;                 // 7 days
const FETCH_TIMEOUT       = 20;                     // seconds per feed
const MAX_FETCH_BYTES     = 2 * 1024 * 1024;
const MAX_ARTICLES_PER_FEED = 500;
const PURGE_DAYS          = 60;                     // purge READ articles older than this (0 = keep)
const USER_AGENT          = 'Mozilla/5.0 (compatible; carss/1.0)';
const APP_VERSION         = '1.0';
const API_LEVEL           = 14;
const REFRESH_FLOOR       = 900;                    // min seconds between auto-refreshes per feed
const RSS_KEY             = 'change-me-rss';        // NEW: Access starred RSS via ?op=rss&key=...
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
    $st = db()->prepare('SELECT COUNT(*) FROM feeds WHERE owner_uid=? AND last_updated + MAX(?, update_interval) <= ?');
    $st->execute([$uid, REFRESH_FLOOR, time()]); return (int)$st->fetchColumn();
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
function fetch_url(string $url): array { // [ok, body|null, error]
    if (filter_var($url, FILTER_VALIDATE_URL) === false || !preg_match('#^https?://#i', $url))
        return [false, null, 'invalid URL'];
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 5,
            CURLOPT_TIMEOUT => FETCH_TIMEOUT, CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_USERAGENT => USER_AGENT, CURLOPT_ACCEPT_ENCODING => '',
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_MAXFILESIZE => MAX_FETCH_BYTES,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err  = curl_error($ch);
        curl_close($ch);
        if ($body === false) return [false, null, $err ?: 'fetch failed'];
        if ($code === 304)   return [true, null, 'not modified'];
        if ($code < 200 || $code >= 300) return [false, null, "HTTP $code"];
        return [true, $body, ''];
    }
    $ctx = stream_context_create(['http' => ['timeout' => FETCH_TIMEOUT, 'user_agent' => USER_AGENT, 'follow_location' => 1, 'max_redirects' => 5]]);
    $body = @file_get_contents($url, false, $ctx, 0, MAX_FETCH_BYTES);
    return $body === false ? [false, null, 'fetch failed'] : [true, $body, ''];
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
    [$ok, $body] = fetch_url($f['feed_url']);
    if ($ok && $body !== null) {
        $p = parse_feed($body);
        if ($p) {
            $title = $p['title'] !== '' ? $p['title'] : ($f['title'] !== '' ? $f['title'] : $f['feed_url']);
            db()->prepare('UPDATE feeds SET title=?, site_url=?, last_updated=? WHERE id=?')
                ->execute([mb_substr($title, 0, 300), $p['site_url'], time(), $fid]);
            return store_items($fid, $p['items']);
        }
    }
    db()->prepare('UPDATE feeds SET last_updated=? WHERE id=?')->execute([time(), $fid]);
    return 0;
}

function update_due_feeds(?int $uid = null): array {
    $sql = 'SELECT id FROM feeds WHERE last_updated + MAX(?, update_interval) <= ?';
    $p = [REFRESH_FLOOR, time()];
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
            $u = find_user((string)($r['user'] ?? ''));
            if (!$u || !password_verify((string)($r['password'] ?? ''), $u['pwd_hash']))
                throw new ApiErr('LOGIN_ERROR', 1);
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
        default: throw new ApiErr('UNKNOWN_METHOD: ' . $op);
    }
}

function api_categories(int $uid): array {
    $cats = [
        ['id' => -1, 'title' => 'Special',      'unread' => count_unread($uid)],
        ['id' =>  0, 'title' => 'Uncategorized','unread' => cat_unread($uid, 0)],
    ];
    $st = db()->prepare('SELECT id,title FROM categories WHERE owner_uid=? ORDER BY title COLLATE NOCASE');
    $st->execute([$uid]);
    foreach ($st->fetchAll() as $c)
        $cats[] = ['id' => (int)$c['id'], 'title' => $c['title'], 'unread' => cat_unread($uid, (int)$c['id'])];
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
        WHERE f.owner_uid=? AND f.category_id=? ORDER BY f.title COLLATE NOCASE');
    $st->execute([$uid, $cat_id]);
    $out = [];
    foreach ($st->fetchAll() as $f) {
        if ($unread_only && !(int)$f['unread']) continue;
        $out[] = ['id' => (int)$f['id'], 'title' => $f['title'] !== '' ? $f['title'] : $f['feed_url'],
                  'unread' => (int)$f['unread'], 'cat_id' => (int)$f['category_id'], 'has_icon' => false,
                  'last_updated' => (int)$f['last_updated'], 'order_id' => 0];
    }
    return $out;
}

function api_starred(int $uid, int $limit): array {
    $rows = headlines_query($uid, -1, 'all', max(1, min(1000, $limit)));
    return array_map(fn($row) => headline_obj($row, true, true), $rows);
}

function handle_rss(): void {
    header('Content-Type: application/rss+xml; charset=utf-8');
    if (RSS_KEY === '' || !hash_equals(RSS_KEY, (string)($_GET['key'] ?? ''))) {
        http_response_code(403); exit("bad key\n");
    }
    $uid = max(1, (int)($_GET['uid'] ?? 1));
    $u = user_row($uid);
    if (!$u) { http_response_code(404); exit; }
    
    $items = headlines_query($uid, -1, 'all', 100);
    echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
    echo '<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">' . "\n";
    echo '<channel><title>tinytt Starred</title><link>' . htmlspecialchars((string)($_SERVER['HTTP_HOST'] ?? 'localhost')) . '</link><description>Starred articles for ' . htmlspecialchars($u['login']) . '</description>';
    foreach ($items as $r) {
        $p = blob_decode((string)$r['data']);
        $ts = gmdate('D, d M Y H:i:s \G\M\T', (int)$r['updated']);
        echo '<item>';
        echo '<title><![CDATA[' . $p['t'] . ']]></title>';
        echo '<link>' . htmlspecialchars($p['l']) . '</link>';
        echo '<guid isPermaLink="false">' . htmlspecialchars((string)$r['guid']) . '</guid>';
        echo '<pubDate>' . $ts . '</pubDate>';
        echo '<content:encoded><![CDATA[' . $p['c'] . ']]></content:encoded>';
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
    $db->prepare('INSERT INTO feeds(owner_uid,category_id,title,feed_url) VALUES(?,?,?,?)')
       ->execute([$uid, owner_cat($uid, $cat), $url, $url]);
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
    switch ($a) {
        case 'feeds': {
            $st = $db->prepare('SELECT id,title FROM categories WHERE owner_uid=? ORDER BY title COLLATE NOCASE');
            $st->execute([$uid]);
            $cats = array_map(fn($r) => ['id' => (int)$r['id'], 'title' => $r['title']], $st->fetchAll());
            $st = $db->prepare('SELECT f.id,f.category_id,f.title,f.feed_url,COALESCE(u.n,0) unread FROM feeds f
                LEFT JOIN (SELECT feed_id,COUNT(*) n FROM articles WHERE unread=1 GROUP BY feed_id) u ON u.feed_id=f.id
                WHERE f.owner_uid=? ORDER BY f.title COLLATE NOCASE');
            $st->execute([$uid]);
            $feeds = array_map(fn($r) => [
                'id' => (int)$r['id'], 'category_id' => (int)$r['category_id'],
                'title' => $r['title'] !== '' ? $r['title'] : $r['feed_url'], 'unread' => (int)$r['unread'],
            ], $st->fetchAll());
            return ['cats' => $cats, 'feeds' => $feeds, 'counters' => [
                'all' => count_unread($uid), 'fresh' => count_fresh($uid),
                'starred' => count_starred($uid), 'due' => count_due($uid),
            ]];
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
            $db->prepare('INSERT INTO feeds(owner_uid,category_id,title,feed_url) VALUES(?,?,?,?)')
               ->execute([$uid, owner_cat($uid, (int)($_POST['category_id'] ?? 0)), $url, $url]);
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
            try { $db->prepare('INSERT INTO categories(owner_uid,title) VALUES(?,?)')->execute([$uid, $t]); }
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
            @set_time_limit(600); @ignore_user_abort(true);
            $r = update_due_feeds($uid);
            return ['updated' => $r['feeds'], 'new_articles' => $r['articles']];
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
        case 'users': {
            if (user_level($uid) < 10) throw new RuntimeException('admin only');
            $sub = (string)($_POST['sub'] ?? 'list');
            if ($sub === 'list') {
                $rows = $db->query('SELECT id,login,access_level FROM users ORDER BY id')->fetchAll();
                return ['users' => array_map(fn($r) => ['id' => (int)$r['id'], 'login' => $r['login'], 'access_level' => (int)$r['access_level']], $rows)];
            }
            if ($sub === 'add') {
                $l = trim((string)($_POST['login'] ?? '')); $p = (string)($_POST['password'] ?? '');
                if (!preg_match('/^[a-zA-Z0-9_.-]{3,64}$/', $l)) throw new RuntimeException('Bad login (3-64 chars: a-z 0-9 _ . -)');
                if (strlen($p) < 8) throw new RuntimeException('Password too short (min 8)');
                if (find_user($l)) throw new RuntimeException('User exists');
                $db->prepare('INSERT INTO users(login,pwd_hash,access_level) VALUES(?,?,0)')
                   ->execute([$l, password_hash($p, PASSWORD_DEFAULT)]);
                return [];
            }
            $id = (int)($_POST['id'] ?? 0);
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
        $u = find_user((string)($_POST['login'] ?? ''));
        $ok = hash_equals($_SESSION['csrf'] ?? '', (string)($_POST['csrf'] ?? ''))
            && $u && password_verify((string)($_POST['password'] ?? ''), $u['pwd_hash']);
        if ($ok) {
            session_regenerate_id(true);
            $_SESSION['uid'] = (int)$u['id'];
            $_SESSION['csrf'] = bin2hex(random_bytes(16));
            header('Location: ?'); exit;
        }
        render_login('Invalid login or password.'); exit;
    }
    render_login();
}

function do_logout(): void {
    $_SESSION = []; session_destroy();
    header('Location: ?op=login'); exit;
}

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
            db()->prepare('INSERT INTO users(login,pwd_hash,access_level) VALUES(?,?,10)')
               ->execute([$l, password_hash($p, PASSWORD_DEFAULT)]);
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
    <title>Sign in · tinytt</title><style><?= auth_css() ?></style></head><body>
    <form class="card" method="post" action="?op=login" autocomplete="on">
      <h1>📡 tiny·tt</h1><p class="sub">encrypted rss reader — sign in</p>
      <?php if ($err): ?><p class="err"><?= htmlspecialchars($err) ?></p><?php endif; ?>
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
      <input name="login" placeholder="Login" required autofocus autocomplete="username">
      <input name="password" type="password" placeholder="Password" required autocomplete="current-password">
      <button type="submit">Sign in</button>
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
    $boot = ['csrf' => $csrf, 'uid' => (int)$u['id'], 'admin' => $admin, 'name' => $u['login']];
?><!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
<title>tiny·tt — encrypted rss</title>
<style>
:root{--bg:#0e1116;--panel:#151a23;--panel2:#1b2230;--line:#242d3d;--tx:#d5dbe6;--tx2:#8b95a7;--acc:#5aa9e6;--gold:#e0b04e;--bad:#e5534b}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}
#app{display:flex;height:100vh;overflow:hidden}
#sb{width:290px;min-width:290px;background:var(--panel);border-right:1px solid var(--line);display:flex;flex-direction:column}
.brand{padding:14px 16px;font-weight:700;letter-spacing:.4px;border-bottom:1px solid var(--line)}
.brand small{color:var(--tx2);font-weight:400}
.userbox{display:flex;justify-content:space-between;align-items:center;padding:8px 16px;color:var(--tx2);font-size:13px;border-bottom:1px solid var(--line)}
#feeds{flex:1;overflow:auto;padding:8px}
.sec{font-size:11px;text-transform:uppercase;letter-spacing:.12em;color:var(--tx2);padding:12px 8px 4px;display:flex;justify-content:space-between;align-items:center}
.feed{display:flex;align-items:center;gap:6px;padding:6px 8px;border-radius:8px;cursor:pointer}
.feed:hover{background:var(--panel2)}
.feed.active{background:var(--panel2);outline:1px solid var(--line)}
.fname{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.badge{background:var(--acc);color:#08131c;font-size:11px;font-weight:700;border-radius:99px;padding:1px 7px}
.x{color:var(--tx2);cursor:pointer;padding:0 4px;visibility:hidden}
.feed:hover .x,.sec:hover .x{visibility:visible}.x:hover{color:var(--bad)}
.sub{border-top:1px solid var(--line);padding:10px}
input,select,button{font:inherit;color:inherit}
input,select{width:100%;background:#0d1017;border:1px solid var(--line);border-radius:8px;padding:7px 9px;margin-bottom:6px;color:var(--tx)}
input:focus,select:focus{outline:none;border-color:var(--acc)}
button{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:7px 10px;cursor:pointer;color:var(--tx)}
button:hover{border-color:var(--acc);color:var(--acc)}
.row2{display:flex;gap:6px}.row2 input{margin:0;flex:1}
main{flex:1;display:flex;flex-direction:column;min-width:0}
#topbar{display:flex;align-items:center;gap:8px;padding:10px 14px;border-bottom:1px solid var(--line);background:var(--panel);flex-wrap:wrap}
#viewTitle{font-weight:600}.grow{flex:1}
.seg{display:flex;border:1px solid var(--line);border-radius:8px;overflow:hidden}
.seg button{border:0;border-radius:0;background:transparent;color:var(--tx2)}
.seg button.on{background:var(--acc);color:#08131c;font-weight:600}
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
.acBody pre{background:#0d1017;padding:10px;border-radius:8px;overflow:auto}
.acBody blockquote{border-left:3px solid var(--line);margin-left:0;padding-left:12px;color:var(--tx2)}
#toasts{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z-index:99}
.toast{background:var(--panel2);border:1px solid var(--acc);padding:9px 14px;border-radius:8px;box-shadow:0 6px 24px #0008;animation:fade 4s forwards}
.toast.bad{border-color:var(--bad)}
@keyframes fade{0%,80%{opacity:1}100%{opacity:0}}
.spin{animation:rot 1s linear infinite;display:inline-block}@keyframes rot{to{transform:rotate(360deg)}}
#modal{position:fixed;inset:0;background:#000a;display:flex;align-items:center;justify-content:center;z-index:50}
#modal[hidden]{display:none}
.mbox{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;width:min(430px,92vw);max-height:85vh;overflow:auto}
.mhead{display:flex;justify-content:space-between;font-weight:700;margin-bottom:10px}
.urow{display:flex;gap:8px;align-items:center;padding:6px 0;border-bottom:1px solid var(--line)}
.urow button{padding:2px 8px;font-size:12px}
#btnMenu{display:none}
@media(max-width:800px){
 #sb{position:fixed;left:0;top:0;bottom:0;z-index:40;transform:translateX(-100%);transition:.2s}
 body.sidenav #sb{transform:none;box-shadow:0 0 60px #000c}
 #btnMenu{display:inline-block}
}
</style></head><body>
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
      <div class="seg"><button data-view="unread" class="on">Unread</button><button data-view="all">All</button></div>
      <button id="btnRead" class="tbtn" title="Mark this view as read">✓ Mark read</button>
      <button id="btnUpd" class="tbtn" title="Fetch feeds now"><span id="updIcon">⟳</span> Refresh</button>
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
<div id="modal" hidden>
  <div class="mbox">
    <div class="mhead">Settings <button class="tbtn" id="mClose">✕</button></div>
    <div class="sec">Change password</div>
    <input id="pwCur" type="password" placeholder="Current password">
    <input id="pwNew" type="password" placeholder="New password (min 8)">
    <button id="pwBtn" style="width:100%">Change password</button>
    <?php if ($admin): ?>
    <div class="sec">Users (admin)</div>
    <div id="userList"></div>
    <div class="row2" style="margin-top:8px">
      <input id="nuLogin" placeholder="login"><input id="nuPass" type="password" placeholder="password">
      <button id="nuBtn">Add</button>
    </div>
    <?php endif; ?>
  </div>
</div>
<script>
const B = <?= json_encode($boot, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP) ?>;
const $ = s => document.querySelector(s);
const S = { feeds:[], cats:[], counters:{all:0,fresh:0,starred:0,due:0}, fid:-4, view:'unread', items:[], cur:null, busy:false };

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
function toast(msg, bad){ const t = document.createElement('div'); t.className = 'toast'+(bad?' bad':'');
  t.textContent = msg; $('#toasts').appendChild(t); setTimeout(() => t.remove(), 4200); }
function feedTitle(id){ if (id === -4) return 'All articles'; if (id === -3) return 'Fresh';
  if (id === -1) return 'Starred'; const f = S.feeds.find(f => f.id === id); return f ? f.title : '#'+id; }

async function loadAll(){ await loadFeeds(); await loadHeadlines(); }
async function loadFeeds(){
  const j = await rpc('feeds');
  S.feeds = j.feeds; S.cats = j.cats; S.counters = j.counters;
  renderSidebar(); renderCatSelect();
}
function renderCatSelect(){
  $('#subCat').innerHTML = '<option value="0">Uncategorized</option>' +
    S.cats.map(c => `<option value="${c.id}">${esc(c.title)}</option>`).join('');
}
function renderSidebar(){
  const item = (id,name,count,del='') =>
    `<div class="feed${S.fid===id?' active':''}" data-id="${id}">
       <span class="x" style="visibility:hidden">·</span>${del}
       <span class="fname">${esc(name)}</span>
       ${count>0?`<span class="badge">${count>999?'999+':count}</span>`:''}</div>`;
  let html = '<div class="sec">Views</div>'
    + item(-4,'All articles',S.counters.all)
    + item(-3,'Fresh (< 24 h)',S.counters.fresh)
    + item(-1,'Starred',S.counters.starred);
  const byCat = {0:[]};
  for (const f of S.feeds) (byCat[f.category_id] ??= []).push(f);
  for (const c of [{id:0,title:'Uncategorized'}, ...S.cats]) {
    html += `<div class="sec">${esc(c.title)}${c.id>0?`<span class="x" data-delcat="${c.id}" title="Delete category">✕</span>`:''}</div>`;
    for (const f of (byCat[c.id] || []))
      html += `<div class="feed${S.fid===f.id?' active':''}" data-id="${f.id}">
        <span class="x" data-delfeed="${f.id}" title="Unsubscribe">✕</span>
        <span class="fname">${esc(f.title)}</span>
        ${f.unread>0?`<span class="badge">${f.unread>999?'999+':f.unread}</span>`:''}</div>`;
  }
  $('#feeds').innerHTML = html;
}
$('#feeds').addEventListener('click', e => {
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

async function refreshFeeds(silent){
  if (S.busy) return; S.busy = true; $('#updIcon').classList.add('spin');
  try {
    const j = await rpc('updateFeeds');
    toast(`${silent?'Auto-refresh: ':''}${j.updated} feed(s), ${j.new_articles} new article(s)`);
    await loadAll();
  } catch (e) { toast(e.message, 1); }
  finally { S.busy = false; $('#updIcon').classList.remove('spin'); }
}
$('#btnUpd').onclick = () => refreshFeeds(false);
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

function closeModal(){ $('#modal').hidden = true; }
$('#btnSet').onclick = () => { $('#modal').hidden = false; if (B.admin) loadUsers().catch(() => {}); };
$('#mClose').onclick = closeModal;
$('#modal').addEventListener('click', e => { if (e.target.id === 'modal') closeModal(); });
$('#pwBtn').onclick = async () => {
  try { await rpc('changePassword', { current: $('#pwCur').value, new: $('#pwNew').value });
        toast('Password changed'); $('#pwCur').value = $('#pwNew').value = ''; }
  catch (e) { toast(e.message, 1); }
};
<?php if ($admin): ?>
async function loadUsers(){
  const j = await rpc('users', { sub:'list' });
  $('#userList').innerHTML = j.users.map(u =>
    `<div class="urow"><span style="flex:1">${esc(u.login)}${u.access_level>=10?' <em>(admin)</em>':''}</span>
     <button data-uid="${u.id}" data-act="pw">reset pw</button>
     ${u.id!==B.uid?`<button data-uid="${u.id}" data-act="del">✕</button>`:''}</div>`).join('');
}
$('#nuBtn').onclick = async () => {
  try { await rpc('users', { sub:'add', login: $('#nuLogin').value, password: $('#nuPass').value });
        toast('User added'); $('#nuLogin').value = $('#nuPass').value = ''; loadUsers(); }
  catch (e) { toast(e.message, 1); }
};
$('#userList').addEventListener('click', async e => {
  const b = e.target.closest('button[data-uid]'); if (!b) return;
  const id = b.dataset.uid;
  try {
    if (b.dataset.act === 'pw') {
      const np = prompt('New password (min 8):'); if (!np) return;
      await rpc('users', { sub:'reset', id, np }); toast('Password reset');
    } else {
      if (!confirm('Delete this user, their feeds and articles?')) return;
      await rpc('users', { sub:'del', id }); loadUsers();
    }
  } catch (err) { toast(err.message, 1); }
});
<?php endif; ?>

addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    if (!$('#modal').hidden) closeModal();
    else if ($('#article').style.display === 'block') closeArticle();
  }
});

(async function init(){
  try {
    await loadAll();
    if (S.counters.due > 0) refreshFeeds(true); // lazy background update
  } catch (e) { toast(e.message, 1); }
})();
</script>
<noscript><p style="padding:20px">This app requires JavaScript.</p></noscript>
</body></html><?php
}

/* -------------------------------- router -------------------------------- */
ensure_data_dir();
init_schema();

$op = strtolower((string)($_REQUEST['op'] ?? ''));

$sid = (string)($_GET['sid'] ?? $_POST['sid'] ?? '');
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
}

if (user_count() === 0) { render_setup(); exit; }
$u = user_row(sess_uid());
if (!$u) { render_login(); exit; }
render_ui($u);