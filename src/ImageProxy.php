<?php
declare(strict_types=1);

/**
 * 画像プロキシの本体。I/O（HTTP 取得・出力）と純粋な判定ロジックを分けてあり、
 * 判定ロジック（validate_url / is_public_ip / target_size）は tests/run.php で CLI テストする。
 */

final class ProxyError extends RuntimeException
{
    public function __construct(public readonly int $status, string $message)
    {
        parent::__construct($message);
    }
}

/** https・許可ホスト完全一致・既定ポートのみ。問題があれば理由を返し、なければ null。 */
function validate_url(string $url, array $allowedHosts): ?string
{
    $p = parse_url($url);
    if ($p === false || !isset($p['scheme'], $p['host'])) return 'URL を解釈できません';
    if (strtolower($p['scheme']) !== 'https') return 'https 以外は許可していません';
    if (isset($p['user']) || isset($p['pass'])) return '認証情報付き URL は許可していません';
    if (isset($p['port']) && (int)$p['port'] !== 443) return '443 以外のポートは許可していません';
    // 末尾ドット付きホストは拒否する（curl の CURLOPT_RESOLVE と一致せず、ピン留めが外れて DNS を引き直すため）
    if (str_ends_with($p['host'], '.')) return '末尾がドットのホスト名は許可していません';
    $host = strtolower($p['host']);
    $allowed = array_map(fn($h) => strtolower((string)$h), $allowedHosts);
    if (!in_array($host, $allowed, true)) return "許可されていないホストです: {$host}";
    return null;
}

/** 公開されていない IPv4 範囲（RFC 6890 の特殊用途アドレスなど） */
const DENY_V4 = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
    '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
    '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
];
/** 公開されていない／経路が不明な IPv6 範囲 */
const DENY_V6 = [
    '::/128', '100::/64', '2001::/23', '2001:db8::/32', '64:ff9b:1::/48',
    'fc00::/7', 'fe80::/10', 'fec0::/10', 'ff00::/8',
];

function ip_in_cidr(string $bin, string $cidr): bool
{
    [$net, $bits] = explode('/', $cidr);
    $netBin = (string)inet_pton($net);
    if (strlen($netBin) !== strlen($bin)) return false;
    $bits = (int)$bits;
    $bytes = intdiv($bits, 8);
    if (substr($bin, 0, $bytes) !== substr($netBin, 0, $bytes)) return false;
    $rest = $bits % 8;
    if ($rest === 0) return true;
    $mask = (0xFF << (8 - $rest)) & 0xFF;
    return (ord($bin[$bytes]) & $mask) === (ord($netBin[$bytes]) & $mask);
}

/**
 * IPv4 を埋め込んだ IPv6 から IPv4 部分を取り出す。
 * IPv4 互換 (::/96)・IPv4 射影 (::ffff:0:0/96)・SIIT (::ffff:0:0:0/96)・NAT64 (64:ff9b::/96)・6to4 (2002::/16)
 */
function embedded_ipv4(string $bin16): ?string
{
    $zeros = fn(int $n) => str_repeat("\0", $n);
    $p12 = substr($bin16, 0, 12);
    if ($p12 === $zeros(12) || $p12 === $zeros(10) . "\xff\xff" || $p12 === $zeros(8) . "\xff\xff\0\0"
        || $p12 === "\x00\x64\xff\x9b" . $zeros(8)) {
        return substr($bin16, 12, 4);
    }
    if (substr($bin16, 0, 2) === "\x20\x02") return substr($bin16, 2, 4);
    return null;
}

/** 公開アドレスか。PHP の FILTER_FLAG_NO_RES_RANGE だけでは IPv4 射影・CGNAT などを見逃すため、拒否リストで判定する */
function is_public_ip(string $ip): bool
{
    $bin = @inet_pton($ip);
    if ($bin === false) return false;
    if (strlen($bin) === 16) {
        $v4 = embedded_ipv4($bin);
        if ($v4 !== null) return is_public_ip((string)inet_ntop($v4));
        foreach (DENY_V6 as $c) if (ip_in_cidr($bin, $c)) return false;
    } else {
        foreach (DENY_V4 as $c) if (ip_in_cidr($bin, $c)) return false;
    }
    return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
}

/**
 * 縦長の箱 (boxW×boxH) に収める出力サイズ。横長画像は 90° 回転して縦長にする。
 * アスペクト比を保ち、拡大はしない。戻り値: [幅, 高さ, 回転するか]
 */
function target_size(int $w, int $h, int $boxW, int $boxH): array
{
    $rotate = $w > $h;
    if ($rotate) [$w, $h] = [$h, $w];
    $scale = min(1.0, $boxW / $w, $boxH / $h);
    return [max(1, (int)round($w * $scale)), max(1, (int)round($h * $scale)), $rotate];
}

/** ホスト名を解決し、全アドレスが公開アドレスであることを確認して 1 つ返す（DNS リバインディング対策でピン留めに使う） */
function resolve_public_ip(string $host, ?callable $resolver = null): string
{
    $resolver ??= static function (string $h): array {
        $ips = [];
        foreach (@dns_get_record($h, DNS_A | DNS_AAAA) ?: [] as $r) {
            $ips[] = $r['ip'] ?? $r['ipv6'] ?? null;
        }
        return array_values(array_filter($ips));
    };
    $ips = $resolver($host);
    if ($ips === []) throw new ProxyError(502, "名前解決できません: {$host}");
    foreach ($ips as $ip) {
        if (!is_public_ip($ip)) throw new ProxyError(403, '公開されていないアドレスへの接続は許可していません');
    }
    return $ips[0];
}

/** リダイレクトは手動で追い、各ホップで URL と IP を再検証する */
function fetch_image(string $url, array $config): string
{
    $deadline = microtime(true) + $config['timeout_sec']; // リダイレクト全体で共有する時間上限
    for ($hop = 0; $hop <= $config['max_redirects']; $hop++) {
        $remainingMs = (int)(($deadline - microtime(true)) * 1000);
        if ($remainingMs <= 0) throw new ProxyError(504, '時間切れです');
        $error = validate_url($url, $config['allowed_hosts']);
        if ($error !== null) throw new ProxyError(403, $error);
        $host = strtolower((string)parse_url($url, PHP_URL_HOST));
        $ip = resolve_public_ip($host);

        $body = '';
        $tooLarge = false;
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_PROTOCOLS       => CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION  => false,
            CURLOPT_RESOLVE         => ["{$host}:443:" . (str_contains($ip, ':') ? "[{$ip}]" : $ip)],
            CURLOPT_PROXY           => '', // 環境変数のプロキシを使わない（プロキシ側で名前解決されるとピン留めが無効になる）
            CURLOPT_NOPROXY         => '*',
            CURLOPT_CONNECTTIMEOUT_MS => $remainingMs,
            CURLOPT_TIMEOUT_MS      => $remainingMs,
            CURLOPT_WRITEFUNCTION   => static function ($ch, string $chunk) use (&$body, &$tooLarge, $config): int {
                if (strlen($body) + strlen($chunk) > $config['max_bytes']) {
                    $tooLarge = true;
                    return 0; // 中断
                }
                $body .= $chunk;
                return strlen($chunk);
            },
        ]);
        $ok = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $next = (string)curl_getinfo($ch, CURLINFO_REDIRECT_URL);
        $connectedIp = (string)curl_getinfo($ch, CURLINFO_PRIMARY_IP);
        curl_close($ch);

        // ピン留めが本当に効いたかを確認する（二重の防御）
        if ($connectedIp !== '' && @inet_pton($connectedIp) !== @inet_pton($ip)) {
            throw new ProxyError(502, '接続先がピン留めした IP と一致しません');
        }

        if ($tooLarge) throw new ProxyError(413, '画像が大きすぎます');
        if ($ok === false) throw new ProxyError(502, '取得に失敗しました');
        if ($status >= 300 && $status < 400 && $next !== '') {
            $url = $next;
            continue;
        }
        if ($status !== 200) throw new ProxyError(502, "取得先が {$status} を返しました");
        return $body;
    }
    throw new ProxyError(508, 'リダイレクトが多すぎます');
}

/** 取得済みのバイト列を検証・回転・縮小して [Content-Type, バイト列] を返す */
function render_image(string $bytes, array $config): array
{
    $info = @getimagesizefromstring($bytes);
    if ($info === false) throw new ProxyError(415, '画像ではありません');
    [$w, $h, $type] = $info;
    if (!in_array($type, [IMAGETYPE_JPEG, IMAGETYPE_PNG], true)) throw new ProxyError(415, 'JPEG/PNG のみ対応しています');
    // 展開前に寸法を確認する（解凍爆弾対策）
    if ($w <= 0 || $h <= 0 || $w > $config['max_pixels_side'] || $h > $config['max_pixels_side']) {
        throw new ProxyError(413, '画像の寸法が大きすぎます');
    }
    $src = @imagecreatefromstring($bytes);
    if ($src === false) throw new ProxyError(415, '画像を読み込めません');

    [$tw, $th, $rotate] = target_size($w, $h, $config['box_width'], $config['box_height']);
    if ($rotate) {
        $rotated = imagerotate($src, 90, 0);
        imagedestroy($src);
        $src = $rotated;
    }
    $dst = imagecreatetruecolor($tw, $th);
    if ($type === IMAGETYPE_PNG) {
        imagealphablending($dst, false);
        imagesavealpha($dst, true);
    }
    imagecopyresampled($dst, $src, 0, 0, 0, 0, $tw, $th, imagesx($src), imagesy($src));
    imagedestroy($src);

    ob_start();
    $type === IMAGETYPE_PNG ? imagepng($dst) : imagejpeg($dst, null, 90);
    $out = (string)ob_get_clean();
    imagedestroy($dst);
    return [$type === IMAGETYPE_PNG ? 'image/png' : 'image/jpeg', $out];
}
