## 説明

画像などのCORSを外すために利用していた
ws-simu自体は別途バックエンドがあったがそちらを上げていたVPSは存在を忘れてて消え去った(discordでOAuthとかやってたのに......)

## 画像プロキシ（index.php）

`GET /index.php?url=<https の画像 URL>` で、画像を縦長の箱（400×599）に収まるよう縮小して返す。横長の画像は 90° 回転して縦長にする。

- **既定は全拒否**。取得してよいホストは `config.php` の `allowed_hosts` に完全一致で書く。
- https のみ。リダイレクトは手動で最大 3 回追い、各ホップでホストと IP を再検証する。
- 名前解決した IP がプライベート／予約済みなら拒否し、接続先をその IP に固定する（DNS リバインディング対策）。
- 取得サイズ 5MB、タイムアウト 5 秒、画像の 1 辺 4096px が上限。JPEG/PNG のみ。
- 必要な拡張: curl, gd

構成: `index.php`（入出力のみ）/ `src/ImageProxy.php`（ロジック）/ `config.php`（設定）

テスト: `php tests/run.php`
