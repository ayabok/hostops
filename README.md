# HostOps

マルチホスト対応の **SBOM 管理（＋脆弱性照合）・リソース監視・プロセス管理・ネットワーク待受／接続先・トラフィック監視・ログ検索・リモートコンソール・Web 死活監視・ASM 管理** を統合した運用管理プラットフォームです。

---

## 1. 概要・アーキテクチャ

HostOps は **管理サーバ (`server/`)** と **単一静的バイナリの監視エージェント (`agent/`)** で構成されます。

```mermaid
flowchart LR
    Admin["管理者 / ブラウザ<br/>(Web UI / /sp)"] -->|HTTPS / WSS| Nginx["Nginx リバースプロキシ"]
    Nginx -->|"127.0.0.1:8094 (ASGI)"| Server["HostOps 管理サーバ<br/>(FastAPI + Granian)"]
    Server --> SQLite["SQLite (WAL)<br/>マスタ・監査・設定・SBOM"]
    Server --> Redis["Redis<br/>時系列メトリクス・最新状態・ログ"]

    Server -->|"Direct モード (HTTPS / mTLS)"| AgentDirect["hostops-agent<br/>(ローカル/プライベート網)"]
    AgentReverse["hostops-agent<br/>(NAT配下 / 外部網)"] -->|"Reverse モード (アウトバウンド WSS)"| Nginx
```

- **管理サーバ (`server/`)**: Python 3.12+ / FastAPI / SQLAlchemy (SQLite WAL) / Redis / Jinja2 + HTMX + Chart.js + xterm.js（既定待受 `127.0.0.1:8094`）
- **監視エージェント (`agent/`)**: Go 製 Linux 単一静的バイナリ（`systemd` 常駐）。管理サーバから接続する `direct` モードと、エージェント側からアウトバウンド WebSocket トンネルを張る `reverse` モード（HTTP/HTTPS Proxy 対応）の両方に対応します。

---

## 2. 主な機能一覧

- **マルチホスト監視**: CPU・メモリ・ディスク・ロードアベレージ・ネットワーク I/O・ストレージ／ハードウェア情報・Docker コンテナ・Proxmox / Ceph 状態の収集と時系列グラフ表示
- **SBOM 管理と脆弱性照合**: OS パッケージ・言語依存関係・Docker イメージ内パッケージを CycloneDX 形式で収集し、OSV.dev と照合して脆弱性およびスナップショット差分を検出
- **プロセス・ネットワーク・トラフィック監視**: 稼働プロセス一覧／制御、待受ポート・接続先確認、iptables ログ連携によるトラフィックイベント収集・ルール管理
- **ログ検索 & Web リモートコンソール**: journald / 指定ログファイルの検索・リアルタイム Tail、xterm.js ベースの対話的リモートシェル（OS コンソール / mosh / Docker exec / Proxmox / Gemini AI 支援）
- **Website 監視 & ASM 管理**: HTTP(S) 死活・ステータス・キーワード・TLS 証明書有効期限監視、および ASM ポータル検知に対するポート/バナー/SSL スキャンと対応チケット管理
- **OS アップデート & エージェント一括更新**: 対象ホストのパッケージ更新確認・実行、および管理画面からのエージェントバイナリビルド・リモート一括アップデート
- **セキュリティ & 認証**: ユーザー・ロール管理 (RBAC)、操作監査ログ、WebAuthn Passkey 対応、独自 Root CA によるエージェント間 mTLS 認証
- **通知 & モバイル UI**: Discord Webhook / Bot および Secota Manor Incoming Webhook によるアラート通知、スマートフォン向け軽量 UI (`/sp`)

---

## 3. 動作要件

### 管理サーバ側
- **OS**: Linux (Ubuntu 22.04 / 24.04, Debian 12 等)
- **Python**: 3.12 以上（`python3-venv` 利用可能）
- **Go**: 1.22 以上（管理画面または `make build-agent` でエージェントバイナリをビルドする場合に必要）
- **Redis**: 7.0 以上推奨（時系列メトリクス・高速状態ストア用。Redis 無効時は SQLite 単体モードでも動作可能）
- **プロセス管理 / Web**: `supervisor` (`supervisord`), `nginx`

### 監視対象ホスト（エージェント側）
- **OS**: Linux (`systemd` 環境)
- **対応アーキテクチャ**: `amd64` (`x86_64`), `arm64` (`aarch64`), `arm` (`armv7l` 等)

---

## 4. 新規ホストへのセットアップ手順

以下は `/opt/hostops` へ配置し、専用ユーザー `hostops` で稼働させる標準的な構築手順です。

### 4.1 ディレクトリ配置と専用ユーザー作成

```bash
sudo useradd --system --create-home --shell /bin/bash hostops
sudo mkdir -p /opt/hostops /var/log/hostops
# 本ディレクトリの内容を /opt/hostops へコピーした上で所有者を変更
sudo chown -R hostops:hostops /opt/hostops /var/log/hostops
```

### 4.2 Python 仮想環境と依存パッケージのインストール

```bash
sudo -u hostops bash -c '
  cd /opt/hostops
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -e .
'
```

### 4.3 Redis のセットアップ（推奨）

Redis をインストールし、`deploy/redis-hostops.conf` を参考に永続化・メモリ上限を設定します（`maxmemory-policy noeviction` 推奨）。

```bash
sudo apt-get update && sudo apt-get install -y redis-server
# /etc/redis/redis.conf または conf.d へ deploy/redis-hostops.conf の設定を反映
sudo systemctl enable --now redis-server
redis-cli ping
```

> [!NOTE]
> Redis を使用しない場合は、後の `.env` 設定で `HOSTOPS_REDIS_ENABLED=false` と `HOSTOPS_TIMESERIES_BACKEND=sqlite` を指定してください。

### 4.4 環境変数 (`.env`) の作成

`.env.example` をコピーして `.env` を作成し、パーミッションを制限したうえで必須値を設定します。

```bash
sudo -u hostops cp /opt/hostops/.env.example /opt/hostops/.env
sudo chmod 600 /opt/hostops/.env
```

シークレットキーを生成し、`/opt/hostops/.env` を編集します。

```bash
openssl rand -hex 32
```

最低限、以下の項目を環境に合わせて必ず変更してください：

| 変数名 | 設定内容 |
|---|---|
| `HOSTOPS_SECRET_KEY` | 上記 `openssl rand -hex 32` で生成したランダム文字列 |
| `HOSTOPS_ADMIN_PASSWORD` | 初回管理者の強固なパスワード（ログイン後に管理画面で変更推奨） |
| `HOSTOPS_PUBLIC_URL` | 外部・クライアントから到達する管理サーバ URL（例: `https://hostops.example.com`） |
| `HOSTOPS_ENROLLMENT_HOSTS` | エージェント登録スクリプト生成で許可するホスト名（カンマ区切り） |
| `HOSTOPS_TRUSTED_PROXIES` | リバースプロキシの IP（同ホストの Nginx なら `127.0.0.1,::1`） |
| `HOSTOPS_COOKIE_SECURE` | HTTPS リバースプロキシ配下では `true`（HTTP 直結検証時は `false`） |

Passkey 認証、SSH コンソールショートカット、ASM スキャナ、Gemini AI 支援などを利用する場合は、`.env.example` 内の該当コメント行を参考に有効化してください。

### 4.5 エージェントバイナリのビルド

管理サーバの `/opt/hostops/dist/` に各アーキテクチャ用のバイナリとメタデータを生成します（エージェントのワンライナー登録・リモート配布に利用されます）。

```bash
sudo -u hostops bash -c 'cd /opt/hostops && make build-agent'
```

特定アーキテクチャのみビルドする場合は `make build-agent-amd64` / `make build-agent-arm64` / `make build-agent-arm` を実行してください。管理画面の **Hosts** 画面からも管理者権限でビルドできます。

### 4.6 管理サーバ起動 (`supervisord`)

`deploy/hostops-server.supervisor.conf` を配置します（配置先パスや実行ユーザーが異なる場合はファイル内を調整してください）。

```bash
sudo apt-get install -y supervisor
sudo cp /opt/hostops/deploy/hostops-server.supervisor.conf /etc/supervisor/conf.d/hostops-server.conf
sudo supervisorctl reread
sudo supervisorctl update
sudo supervisorctl status hostops-server
```

ヘルスチェック応答を確認します：

```bash
curl -fsS http://127.0.0.1:8094/healthz
# 期待値例: {"status":"ok","redis":"ok","timeseries_backend":"redis"}
```

### 4.7 Nginx リバースプロキシ設定

`deploy/nginx-hostops.conf.example` をベースにサイト設定を作成します。Web コンソールおよび Reverse モードエージェントは WebSocket を使用するため、`Upgrade` / `Connection` ヘッダおよび長めのタイムアウト設定（`3600s`）を含めてください。

- 管理 UI をインターネットから分離し、外部エッジ Proxy ではエージェント登録・Reverse トンネル・Passkey 用エンドポイントのみ公開したい場合は、`deploy/nginx-hostops.conf.example` 後半のコメント例（`/install-agent.sh`, `/api/v1/enroll/`, `/api/v1/agent/connect`, `/passkey/`, `/api/v1/auth/passkey/...`）を参照してください。

```bash
sudo nginx -t && sudo systemctl reload nginx
```

### 4.8 初回ログインと初期設定

1. ブラウザで管理画面 URL（例: `https://hostops.example.com/`）へアクセスします。
2. `.env` に設定した `HOSTOPS_ADMIN_USERNAME` / `HOSTOPS_ADMIN_PASSWORD` でログインします。
3. **Users** 画面から管理者パスワードの更新や運用ユーザーの作成を行います。
4. Direct モードで独自 CA による mTLS を利用する場合は、**Settings** 画面から Root CA を初期化してください。

---

## 5. エージェント展開手順

### 5.1 管理画面からのワンライナー登録（推奨）

1. 管理画面の **Hosts** 画面で新規ホストを追加し、接続モード（`Direct` または `Reverse`）を選択して登録トークンを発行します。
2. 表示されるインストールコマンドを監視対象ホスト上で実行します：

```bash
curl -fsSL https://hostops.example.com/install-agent.sh | sudo bash -s -- --token <ENROLLMENT_TOKEN>
```

主なオプション（`install-agent.sh --help` で確認可能）：
- `--proxy <URL>`: 通信に利用する HTTP/HTTPS プロキシを指定
- `--arch <amd64|arm64|arm>`: アーキテクチャを明示指定
- `--console-user <USER>`: Web コンソールで使用する OS ユーザーを指定
- `--insecure` / `-k`: サーバ側が自己署名証明書の場合に TLS 検証をスキップ

### 5.2 手動インストール（`--gen-config` / `--gen-service`）

ワンライナーを使わず、バイナリ単体で設定と `systemd` ユニットを生成する手順です。

#### Direct モード（管理サーバからエージェントへ接続）
```bash
sudo install -m 0755 ./dist/hostops-agent-linux-amd64 /usr/local/bin/hostops-agent
sudo hostops-agent --gen-config \
  --listen 0.0.0.0:9094 \
  --allowed-ips 127.0.0.1/32,<SERVER_IP>/32 \
  --tls \
  -o /etc/hostops-agent/config.yaml
sudo hostops-agent --gen-service -o /etc/systemd/system/hostops-agent.service
sudo systemctl daemon-reload && sudo systemctl enable --now hostops-agent
```
生成された `/etc/hostops-agent/config.yaml` 内の `api_token` を控え、管理画面の **Hosts** から登録します。mTLS を利用する場合は `--tls-cert` / `--tls-key` / `--tls-ca` / `--require-client-cert` を併用してください。

#### Reverse モード（エージェントから管理サーバへアウトバウンド接続）
```bash
sudo hostops-agent --gen-config \
  --mode reverse \
  --server-url https://hostops.example.com \
  --host-id <HOST_ID> \
  --proxy-url http://proxy.example.local:8080 \
  -o /etc/hostops-agent/config.yaml
sudo hostops-agent --gen-service -o /etc/systemd/system/hostops-agent.service
sudo systemctl daemon-reload && sudo systemctl enable --now hostops-agent
```
`--proxy-url` を省略した場合は環境変数（`HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`）を参照します。

---

## 6. 運用・メンテナンス

### バックアップ対象
移植や定期バックアップの際は、以下のファイル・ディレクトリを保護してください：
- `/opt/hostops/.env`（シークレットキー・環境設定）
- `/opt/hostops/data/hostops.db`（SQLite DB — バックアップ時は `sqlite3 ... ".backup ..."` を推奨）
- `/opt/hostops/data/traffic_logs.db`（トラフィックログ DB）
- `/opt/hostops/data/pki/`（Root CA 秘密鍵・証明書群）
- `/opt/hostops/data/sboms/`（収集済み SBOM スナップショット）
- Redis の RDB / AOF ファイル（通常 `/var/lib/redis/`）

### ログ確認方法
- **管理サーバ**: `/var/log/hostops/server.out.log`, `/var/log/hostops/server.err.log`（または `sudo supervisorctl tail -f hostops-server`）
- **エージェント**: `sudo journalctl -u hostops-agent -f`

---

## 7. セキュリティチェックリスト

- [ ] `/opt/hostops/.env` のパーミッションが `600` かつ実行ユーザーのみ読取可能である
- [ ] `HOSTOPS_SECRET_KEY` と `HOSTOPS_ADMIN_PASSWORD` を初期値から強力なランダム値へ変更した
- [ ] 本番 HTTPS リバースプロキシ配下で `HOSTOPS_COOKIE_SECURE=true` を有効化した
- [ ] `HOSTOPS_TRUSTED_PROXIES` に信頼するプロキシ IP のみを指定した
- [ ] Direct モードのエージェントでは `allowed_ips` と TLS（推奨: 独自 CA mTLS）を有効化した
- [ ] Secota Webhook を使用する場合は `HOSTOPS_SECOTA_WEBHOOK_ALLOWED_HOSTS` に許可ホストを明示した
