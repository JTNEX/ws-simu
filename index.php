<?php
declare(strict_types=1);

require __DIR__ . '/src/ImageProxy.php';
$config = require __DIR__ . '/config.php';

header('Access-Control-Allow-Origin: ' . $config['allowed_origin']);
header('Access-Control-Allow-Methods: GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');
header('Vary: Origin');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

try {
    if ($_SERVER['REQUEST_METHOD'] !== 'GET') throw new ProxyError(405, 'GET のみ対応しています');
    $url = $_GET['url'] ?? null;
    if (!is_string($url) || $url === '') throw new ProxyError(400, 'url パラメータが必要です');

    [$contentType, $body] = render_image(fetch_image($url, $config), $config);
    header('Content-Type: ' . $contentType);
    header('Cache-Control: public, max-age=86400');
    header('X-Content-Type-Options: nosniff');
    echo $body;
} catch (ProxyError $e) {
    http_response_code($e->status);
    header('Content-Type: text/plain; charset=utf-8');
    echo $e->getMessage();
} catch (Throwable $e) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo '内部エラー';
}
