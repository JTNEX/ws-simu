<?php
// 画像プロキシの設定。既定は「全拒否」: allowed_hosts に完全一致のホスト名を足したものだけを取得する。
// 例: 'allowed_hosts' => ['ws-tcg.com'],
return [
    'allowed_hosts'  => [],
    'allowed_origin' => 'https://ws-simu.top',
    'max_bytes'      => 5 * 1024 * 1024,
    'max_pixels_side'=> 4096,
    'timeout_sec'    => 5,
    'max_redirects'  => 3,
    'box_width'      => 400,
    'box_height'     => 599,
];
