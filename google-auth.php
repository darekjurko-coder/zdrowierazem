<?php
declare(strict_types=1);

const GOOGLE_CLIENT_ID = '509523073482-8u6gle0e24jelmo1k400jqfu4lcdlr88.apps.googleusercontent.com';
const GOOGLE_CERTS_URL = 'https://www.googleapis.com/oauth2/v1/certs';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function reply(int $status, array $response = []): void {
    http_response_code($status);
    echo json_encode($response);
    exit;
}

function decodeSegment(string $segment) {
    if (!preg_match('/\A[A-Za-z0-9_-]+\z/', $segment)) {
        return false;
    }
    return base64_decode(strtr($segment, '-_', '+/'), true);
}

function googleCertificate(string $kid): ?string {
    $stream = stream_context_create(['http' => ['timeout' => 6, 'follow_location' => 0]]);
    $result = @file_get_contents(GOOGLE_CERTS_URL, false, $stream, 0, 100000);
    if ($result === false && function_exists('curl_init')) {
        $curl = curl_init(GOOGLE_CERTS_URL);
        curl_setopt_array($curl, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 6, CURLOPT_FOLLOWLOCATION => false]);
        $result = curl_exec($curl);
        curl_close($curl);
    }
    $certificates = is_string($result) ? json_decode($result, true) : null;
    $certificate = $certificates[$kid] ?? null;
    return is_string($certificate) ? $certificate : null;
}

function verifyCredential(string $token, string $nonce): ?array {
    if (strlen($token) > 10000) {
        return null;
    }
    $segments = explode('.', $token);
    if (count($segments) !== 3) {
        return null;
    }
    [$encodedHeader, $encodedClaims, $encodedSignature] = $segments;
    $header = json_decode((string) decodeSegment($encodedHeader), true);
    $claims = json_decode((string) decodeSegment($encodedClaims), true);
    $signature = decodeSegment($encodedSignature);
    $kid = $header['kid'] ?? null;
    $sub = $claims['sub'] ?? null;
    $expiry = $claims['exp'] ?? null;
    $issued = $claims['iat'] ?? null;
    $tokenNonce = $claims['nonce'] ?? null;
    $now = time();
    if (($header['alg'] ?? null) !== 'RS256' || !is_string($kid) || !preg_match('/\A[0-9a-f]{40}\z/i', $kid) ||
        $signature === false || !is_string($sub) || !preg_match('/\A[0-9]{1,255}\z/', $sub) ||
        ($claims['aud'] ?? null) !== GOOGLE_CLIENT_ID ||
        (isset($claims['azp']) && $claims['azp'] !== GOOGLE_CLIENT_ID) ||
        !in_array($claims['iss'] ?? '', ['https://accounts.google.com', 'accounts.google.com'], true) ||
        !is_int($expiry) || $expiry <= $now || !is_int($issued) || $issued > $now + 60 ||
        !is_string($tokenNonce) || !hash_equals($nonce, $tokenNonce)) {
        return null;
    }
    $certificate = googleCertificate($kid);
    if ($certificate === null || openssl_verify($encodedHeader . '.' . $encodedClaims, $signature, $certificate, OPENSSL_ALGO_SHA256) !== 1) {
        return null;
    }
    $label = $claims['email'] ?? '';
    return ['id' => hash('sha256', 'google:' . $sub),
        'label' => is_string($label) && ($claims['email_verified'] ?? false) === true ? substr($label, 0, 150) : 'Konto Google'];
}

$method = $_SERVER['REQUEST_METHOD'] ?? '';
if (!in_array($method, ['GET', 'POST'], true)) {
    reply(405);
}
if ($method === 'POST' &&
    (!in_array($_SERVER['HTTP_ORIGIN'] ?? '', ['https://zdrowierazem.pl', 'https://www.zdrowierazem.pl'], true) ||
    !preg_match('/^application\/json(?:;|$)/i', $_SERVER['CONTENT_TYPE'] ?? ''))) {
    reply(403);
}
session_name('__Host-zr-google');
ini_set('session.use_strict_mode', '1');
session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
if (!session_start()) {
    reply(503);
}

if (($_SESSION['validUntil'] ?? 0) <= time()) {
    unset($_SESSION['account'], $_SESSION['validUntil']);
}
if ($method === 'GET') {
    if (isset($_SESSION['account'])) {
        reply(200, ['account' => $_SESSION['account']]);
    }
    $_SESSION['challenge'] = ['nonce' => bin2hex(random_bytes(24)), 'validUntil' => time() + 1800];
    reply(200, ['clientId' => GOOGLE_CLIENT_ID, 'nonce' => $_SESSION['challenge']['nonce']]);
}

$request = json_decode((string) file_get_contents('php://input', false, null, 0, 12000), true);
if (($request['operation'] ?? null) === 'logout') {
    $_SESSION = [];
    setcookie(session_name(), '', ['expires' => time() - 3600, 'path' => '/', 'secure' => true,
        'httponly' => true, 'samesite' => 'Lax']);
    session_destroy();
    reply(200, ['signedOut' => true]);
}
$challenge = $_SESSION['challenge'] ?? null;
unset($_SESSION['challenge']);
$credential = $request['credential'] ?? null;
if (($request['operation'] ?? null) !== 'login' || !is_string($credential) ||
    !$challenge || $challenge['validUntil'] <= time()) {
    reply(401);
}
$account = verifyCredential($credential, $challenge['nonce']);
if (!$account || !session_regenerate_id(true)) {
    reply(401);
}
$_SESSION['account'] = $account;
$_SESSION['validUntil'] = time() + 8 * 3600;
reply(200, ['account' => $account]);
