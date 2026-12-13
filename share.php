<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function respond(int $status, array $response = []): void {
    http_response_code($status);
    echo json_encode($response);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    respond(405);
}
if (!in_array($_SERVER['HTTP_ORIGIN'] ?? '', ['https://zdrowierazem.pl', 'https://www.zdrowierazem.pl'], true) ||
    !preg_match('/^application\/json(?:;|$)/i', $_SERVER['CONTENT_TYPE'] ?? '')) {
    respond(403);
}
$maxBody = 4200000;
if ((int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > $maxBody) {
    respond(413);
}
$raw = file_get_contents('php://input', false, null, 0, $maxBody + 1);
if ($raw === false || strlen($raw) > $maxBody) {
    respond(413);
}
$request = json_decode($raw, true);
if (!is_array($request)) {
    respond(400);
}
$operation = $request['operation'] ?? '';
$pin = $request['pin'] ?? '';
if (!is_string($pin) || !preg_match('/\A[0-9]{4}\z/', $pin) ||
    !in_array($operation, ['create', 'open'], true)) {
    respond(400);
}

umask(0077);
$directory = dirname(__DIR__) . '/.zr-share-private';
if (!is_dir($directory) && !@mkdir($directory, 0700) && !is_dir($directory)) {
    respond(503);
}
if (is_link($directory) || !is_writable($directory) ||
    file_put_contents($directory . '/.htaccess', "Require all denied\n", LOCK_EX) === false) {
    respond(503);
}
$lock = fopen($directory . '/transaction.lock', 'c');
if (!$lock || !flock($lock, LOCK_EX)) {
    respond(503);
}
$now = time();
$files = glob($directory . '/item-*.json') ?: [];
foreach ($files as $index => $file) {
    $modified = filemtime($file);
    if ($modified !== false && $modified + 86400 <= $now) {
        unlink($file);
        unset($files[$index]);
    }
}

if ($operation === 'create') {
    $encrypted = $request['encrypted'] ?? null;
    $iv = $request['iv'] ?? null;
    if (!is_string($encrypted) || strlen($encrypted) > 4000000 ||
        strlen($encrypted) < 24 || base64_decode($encrypted, true) === false ||
        !is_string($iv) || !preg_match('/\A[0-9a-f]{24}\z/', $iv)) {
        respond(400);
    }
    $ratePath = $directory . '/rate.json';
    $rate = is_file($ratePath) ? json_decode(file_get_contents($ratePath), true) : [];
    if (!is_array($rate) || ($rate['hour'] ?? null) !== intdiv($now, 3600)) {
        $rate = ['hour' => intdiv($now, 3600), 'total' => 0, 'clients' => []];
    }
    $client = hash('sha256', ($_SERVER['REMOTE_ADDR'] ?? '') . '|' . $rate['hour']);
    if (count($files) >= 40 || $rate['total'] >= 30 || ($rate['clients'][$client] ?? 0) >= 6) {
        respond(429);
    }
    $rate['total']++;
    $rate['clients'][$client] = ($rate['clients'][$client] ?? 0) + 1;
    if (file_put_contents($ratePath, json_encode($rate)) === false) {
        respond(503);
    }
    $id = bin2hex(random_bytes(24));
    $record = ['pin' => password_hash($pin, PASSWORD_DEFAULT), 'attempts' => 0,
        'expires' => $now + 86400, 'iv' => $iv, 'encrypted' => $encrypted];
    if (file_put_contents($directory . '/item-' . $id . '.json', json_encode($record)) === false) {
        respond(503);
    }
    respond(201, ['id' => $id]);
}

$id = $request['id'] ?? '';
if (!is_string($id) || !preg_match('/\A[0-9a-f]{48}\z/', $id)) {
    respond(400);
}
$file = $directory . '/item-' . $id . '.json';
if (!is_file($file)) {
    respond(404);
}
$record = json_decode(file_get_contents($file), true);
if (!is_array($record) || $record['expires'] <= $now || $record['attempts'] >= 5) {
    unlink($file);
    respond(404);
}
if (!password_verify($pin, $record['pin'])) {
    $record['attempts']++;
    $written = $record['attempts'] >= 5 ? unlink($file) : file_put_contents($file, json_encode($record));
    if ($written === false) {
        respond(503);
    }
    // Preserve the original deadline used by the cleanup job.
    if ($record['attempts'] < 5) {
        touch($file, $record['expires'] - 86400);
    }
    respond(401);
}
if (!unlink($file)) {
    respond(503);
}
respond(200, ['iv' => $record['iv'], 'encrypted' => $record['encrypted']]);
