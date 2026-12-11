<?php
declare(strict_types=1);
// 使い方: php tests/run.php
require __DIR__ . '/../src/ImageProxy.php';

$failures = 0;
function check(string $name, bool $cond): void
{
    global $failures;
    echo ($cond ? '  ok   ' : '  FAIL ') . $name . PHP_EOL;
    if (!$cond) $failures++;
}
function throws(callable $fn, int $status): bool
{
    try { $fn(); } catch (ProxyError $e) { return $e->status === $status; }
    return false;
}

$allow = ['images.example.com'];
echo "validate_url\n";
check('許可ホストの https は通る', validate_url('https://images.example.com/a.png', $allow) === null);
check('大文字は同一視', validate_url('https://IMAGES.example.com/a.png', $allow) === null);
check('末尾ドットは拒否（ピン留め回避対策）', validate_url('https://images.example.com./a.png', $allow) !== null);
check('既定は全拒否', validate_url('https://images.example.com/a.png', []) !== null);
check('http は拒否', validate_url('http://images.example.com/a.png', $allow) !== null);
check('file:// は拒否', validate_url('file:///etc/passwd', $allow) !== null);
check('php:// は拒否', validate_url('php://filter/resource=index.php', $allow) !== null);
check('ローカルパスは拒否', validate_url('/etc/passwd', $allow) !== null);
check('サブドメインの偽装は拒否', validate_url('https://images.example.com.evil.test/a.png', $allow) !== null);
check('userinfo 偽装は拒否', validate_url('https://images.example.com@evil.test/a.png', $allow) !== null);
check('別ポートは拒否', validate_url('https://images.example.com:8443/a.png', $allow) !== null);

echo "is_public_ip / resolve_public_ip\n";
foreach (['127.0.0.1', '10.0.0.1', '192.168.1.1', '169.254.169.254', '::1', 'fc00::1', '0.0.0.0', '::ffff:127.0.0.1', '::ffff:7f00:1', '64:ff9b::7f00:1', '100.64.0.1', '100.127.255.255', 'not-an-ip',
    '::127.0.0.1', '::ffff:0:7f00:1', '2002:7f00:1::1', '2002:a00:1::1', '64:ff9b:1::7f00:1', '198.18.0.1', '224.0.0.1', '255.255.255.255',
    'ff02::1', 'fec0::1', 'fe80::1', '2001:db8::1', '2001:0:4136:e378::1', '::'] as $ip) {
    check("{$ip} は非公開", !is_public_ip($ip));
}
check('8.8.8.8 は公開', is_public_ip('8.8.8.8'));
check('100.128.0.1 は公開（CGNAT の範囲外）', is_public_ip('100.128.0.1'));
check('::ffff:8.8.8.8 は公開', is_public_ip('::ffff:8.8.8.8'));
check('2606:4700::1111 は公開', is_public_ip('2606:4700::1111'));
check('2002:808:808::1（6to4 で 8.8.8.8）は公開', is_public_ip('2002:808:808::1'));
check('64:ff9b::808:808（NAT64 で 8.8.8.8）は公開', is_public_ip('64:ff9b::808:808'));
check('1.1.1.1 は公開', is_public_ip('1.1.1.1'));
check('公開と非公開が混在したら拒否（リバインディング対策）', throws(fn() => resolve_public_ip('x', fn() => ['8.8.8.8', '127.0.0.1']), 403));
check('解決できなければ 502', throws(fn() => resolve_public_ip('x', fn() => []), 502));
check('公開アドレスのみなら先頭を返す', resolve_public_ip('x', fn() => ['8.8.8.8', '1.1.1.1']) === '8.8.8.8');

echo "target_size\n";
check('大きい縦長は箱に収める（比率維持）', target_size(800, 1120, 400, 599) === [400, 560, false]);
check('小さい画像は拡大しない', target_size(200, 280, 400, 599) === [200, 280, false]);
check('横長は回転して縦長に（旧実装は大きい横長画像を回転せず歪めていた）', target_size(1120, 800, 400, 599) === [400, 560, true]);

echo "render_image\n";
$config = require __DIR__ . '/../config.php';
$png = function (int $w, int $h): string { $im = imagecreatetruecolor($w, $h); ob_start(); imagepng($im); return (string)ob_get_clean(); };
[$type, $out] = render_image($png(1120, 800), $config);
$info = getimagesizefromstring($out);
check('横長 PNG → 縦長 PNG で出力', $type === 'image/png' && $info[0] === 400 && $info[1] === 560);
check('寸法超過は展開前に 413（解凍爆弾対策）', throws(fn() => render_image($png(5000, 10), $config), 413));
check('画像以外は 415', throws(fn() => render_image('<?php echo 1;', $config), 415));
check('fetch_image は既定設定では全拒否', throws(fn() => fetch_image('https://example.com/a.png', $config), 403));

echo $failures === 0 ? "\nALL PASSED\n" : "\n{$failures} FAILED\n";
exit($failures === 0 ? 0 : 1);
