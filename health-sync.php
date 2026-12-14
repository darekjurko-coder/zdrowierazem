<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function syncReply(int $status, array $data = []): void {
    http_response_code($status);
    echo json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

$method = $_SERVER['REQUEST_METHOD'] ?? '';
if (!in_array($method, ['GET', 'POST'], true)) syncReply(405);
if ($method === 'POST' &&
    (!in_array($_SERVER['HTTP_ORIGIN'] ?? '', ['https://zdrowierazem.pl', 'https://www.zdrowierazem.pl'], true) ||
     !preg_match('/\Aapplication\/json(?:;|$)/i', $_SERVER['CONTENT_TYPE'] ?? ''))) syncReply(403);

session_name('__Host-zr-google');
ini_set('session.use_strict_mode', '1');
session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>true,'httponly'=>true,'samesite'=>'Lax']);
if (!isset($_COOKIE[session_name()]) || !session_start()) syncReply(401);
$account = $_SESSION['account']['id'] ?? '';
$expiry = $_SESSION['validUntil'] ?? 0;
session_write_close();
if ($expiry <= time() || !is_string($account) || !preg_match('/\A[0-9a-f]{64}\z/', $account)) syncReply(401);
if (!hash_equals($account, $_SERVER['HTTP_X_ZR_ACCOUNT'] ?? '')) syncReply(403);

umask(0077);
$directory = dirname(__DIR__) . '/.zr-sync-private';
$keyDirectory = dirname(__DIR__) . '/.zr-sync-secrets';
$keyPath = $keyDirectory . '/key';
try {
    $documentRoot = realpath($_SERVER['DOCUMENT_ROOT'] ?? __DIR__);
    if ($documentRoot === false) throw new RuntimeException();
    foreach ([$directory, $keyDirectory] as $privateDirectory) {
        if (strpos($privateDirectory . '/', rtrim($documentRoot, '/') . '/') === 0 ||
            (!is_dir($privateDirectory) && !@mkdir($privateDirectory, 0700) && !is_dir($privateDirectory)) ||
            is_link($privateDirectory) ||
            file_put_contents($privateDirectory . '/.htaccess', "Require all denied\n", LOCK_EX) === false) {
            throw new RuntimeException();
        }
    }
    if (is_link($keyPath) || is_link($directory . '/accounts.sqlite')) throw new RuntimeException();
    $keyFile = fopen($keyPath, 'c+b');
    if (!$keyFile || !flock($keyFile, LOCK_EX)) throw new RuntimeException();
    $secret = stream_get_contents($keyFile);
    if ($secret === '' && !file_exists($directory . '/accounts.sqlite')) {
        $secret = random_bytes(32);
        if (fwrite($keyFile, $secret) !== 32 || !fflush($keyFile)) throw new RuntimeException();
    }
    fclose($keyFile);
    if (!is_string($secret) || strlen($secret) !== 32) throw new RuntimeException();
    $db = new PDO('sqlite:' . $directory . '/accounts.sqlite', null, null, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
    $db->exec('PRAGMA busy_timeout = 5000');
    $db->exec('CREATE TABLE IF NOT EXISTS snapshots (
        account TEXT NOT NULL, revision INTEGER NOT NULL, payload TEXT NOT NULL,
        PRIMARY KEY (account, revision)
    )');
    $get = $db->prepare('SELECT revision, payload FROM snapshots WHERE account = ? ORDER BY revision DESC LIMIT 1');

    if ($method === 'GET') {
        $get->execute([$account]);
        $row = $get->fetch(PDO::FETCH_ASSOC);
        if (!$row) syncReply(200, ['revision'=>0,'data'=>null]);
        $revision = (int) $row['revision'];
        $packed = base64_decode($row['payload'], true);
        if ($packed === false || strlen($packed) <= 28) throw new RuntimeException();
        $json = openssl_decrypt(substr($packed, 28), 'aes-256-gcm', $secret, OPENSSL_RAW_DATA,
            substr($packed, 0, 12), substr($packed, 12, 16), $account . ':' . $revision);
        if ($json === false) throw new RuntimeException();
        syncReply(200, ['revision'=>$revision,'data'=>json_decode($json, false, 128, JSON_THROW_ON_ERROR)]);
    }

    $limit = 8000000;
    $raw = file_get_contents('php://input', false, null, 0, $limit + 1);
    if ($raw === false || strlen($raw) > $limit) syncReply(413);
    $input = json_decode($raw);
    $expected = $input->revision ?? null;
    $data = $input->data ?? null;
    if (!is_int($expected) || $expected < 0 || !is_object($data) || !is_array($data->meds ?? null) ||
        !is_object($data->taken ?? null) || !is_string($data->clinic ?? null)) syncReply(400);

    $db->exec('BEGIN IMMEDIATE');
    $get->execute([$account]);
    $current = $get->fetch(PDO::FETCH_ASSOC);
    $get->closeCursor();
    $revision = (int) ($current['revision'] ?? 0);
    if ($expected !== $revision) {
        $db->exec('ROLLBACK');
        syncReply(409);
    }
    $revision++;
    $nonce = random_bytes(12);
    $cipher = openssl_encrypt(json_encode($data, JSON_THROW_ON_ERROR), 'aes-256-gcm', $secret, OPENSSL_RAW_DATA,
        $nonce, $tag, $account . ':' . $revision);
    if ($cipher === false) throw new RuntimeException();
    $insert = $db->prepare('INSERT INTO snapshots (account, revision, payload) VALUES (?, ?, ?)');
    $insert->execute([$account, $revision, base64_encode($nonce . $tag . $cipher)]);
    $prune = $db->prepare('DELETE FROM snapshots WHERE account = ? AND revision <= ?');
    $prune->execute([$account, $revision - 10]);
    $db->exec('COMMIT');
    syncReply(200, ['revision'=>$revision]);
} catch (Throwable $error) {
    syncReply(503);
}
