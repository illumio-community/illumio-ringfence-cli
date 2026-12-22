# illumio-rf

[English](README.md)

illumio-rf は、SaaS の Illumio PCE 上のアプリケーションをリングフェンスするためのコマンドラインツールです。PCE が記録した通信をもとに許可ルールを作り、PCE の Draft に追加します。アプリのワークロードを Full Enforcement に切り替えてよいかを判断するための情報も表示します。

この README では簡単な使い方を説明します。設定、各コマンドの動き、オプションは [詳しい説明](docs/usage.ja.md) に書いています。

## 目次

- [このツールのリングフェンス](#このツールのリングフェンス)
- [リングフェンスの流れ](#リングフェンスの流れ)
- [準備](#準備)
- [簡単な使い方](#簡単な使い方)
  - [手順 1：plan コマンドで計画を作る](#手順-1plan-コマンドで計画を作る)
  - [手順 2：apply コマンドで計画のルールを Draft に追加する](#手順-2apply-コマンドで計画のルールを-draft-に追加する)
  - [手順 3：verify コマンドで Full Enforcement に切り替えてよいか確かめる](#手順-3verify-コマンドで-full-enforcement-に切り替えてよいか確かめる)
- [例](#例)
- [詳しい説明](#詳しい説明)
- [貢献について](#貢献について)
- [ライセンス](#ライセンス)

## このツールのリングフェンス

このツールでいうリングフェンスは、次のとおりです。

- 1 つのアプリを単位にします。アプリは app と env のラベルで決まり、`--loc` で場所を絞ることもできます。
- アプリのワークロード同士の通信は、既定ではすべて許可します。`--intra observed` を指定すると、使われたポートだけを許可します。
- アプリが受ける通信は、PCE が記録した通信をもとに、相手のラベルや IP リストごとに、使われたポートだけを許可します。
- アプリが送る通信は、`--outbound` を指定したときに許可します。
- 最後に、アプリのワークロードを Full Enforcement に切り替え、許可していない通信をブロックします。

## リングフェンスの流れ

1 つのアプリをリングフェンスし、Full Enforcement に切り替えるまでの手順と、このツールがすること、人がすることは次のとおりです。

| 手順 | このツールがすること | 人がすること |
|---|---|---|
| 1 | `plan` コマンドで、PCE が記録した通信から許可ルールの計画を作り、確かめるべきルールに印を付ける | 計画を読み、要らないルールを計画から消す。「Needs review」の相手にラベルや IP リストを用意し、計画を作り直す |
| 2 | `apply` コマンドで、計画のルールを Draft に追加する | ほかのアプリのポリシーに入るルールがあるときは、`apply` コマンドを実行する前に、そのアプリの管理者に伝える |
| 3 | `verify` コマンドで、Draft のルールが許可していない通信を表示する | 残った通信を許可するかを決め、許可するならルールを足す |
| 4 | | 追加されたルールを PCE の Draft View で確認し、Provision する |
| 5 | | PCE の画面で、アプリのワークロードを Full Enforcement に切り替える |

ここで「計画」と呼ぶのは、illumio-rf が提案する許可ルールの一覧です。

PCE に記録された通信が、業務に必要な通信とは限りません。計画のルールは、記録された通信をそのまま許可するものです。アプリの担当者とセキュリティの担当者が、業務に必要な通信かを PCE の Draft で確かめ、Provision するかを決めてください。

## 準備

Python 3 が必要です。動作は Python 3.14 で確認しています。このリポジトリをダウンロードするか clone し、そのフォルダでコマンドを実行してください。

PCE には、ユーザーまたはサービスアカウントの API キーで接続します。API キーの持ち主には、`check`、`plan`、`verify` コマンドのために Viewer のロールを、`apply` コマンドのために Admin のロールを与えてください。

接続情報は環境変数から読みます。次の例のように環境変数を設定し、`check` コマンドで接続を確かめてください。

PowerShell:

```powershell
$env:ILLUMIO_PCE = "xxx.illum.io:443"
$env:ILLUMIO_ORG_ID = "1"
$env:ILLUMIO_API_KEY = "api_xxxxxxxxxxxxxxxx"
$env:ILLUMIO_API_SECRET = "シークレット"
python -m illumio_rf check
```

bash:

```bash
export ILLUMIO_PCE=xxx.illum.io:443
export ILLUMIO_ORG_ID=1
export ILLUMIO_API_KEY=api_xxxxxxxxxxxxxxxx
export ILLUMIO_API_SECRET=シークレット
python -m illumio_rf check
```

`Connected` と表示されれば準備は完了です。

## 簡単な使い方

次の例では、app ラベルが CRM、env ラベルが Prod のアプリをリングフェンスします。

### 手順 1：plan コマンドで計画を作る

`plan` コマンドは、対象アプリのワークロードについて PCE が記録した通信を読み、その通信を許可するルールの計画を作ります。PCE には何も書き込みません。

```
python -m illumio_rf plan --app CRM --env Prod -o plan-crm-prod.json
```

計画は、`apply` コマンドが読む plan-crm-prod.json と、人が読むための plan-crm-prod.md に保存され、コマンドの出力には要約が表示されます。計画の中身は plan-crm-prod.md で確かめてください。確かめが必要なルールには、先頭に `[check: …]` のような印が付きます。印の意味は、詳しい説明の「計画の見方」の節に書いています。

既定では、対象アプリが受ける通信のルールだけを作ります。Full Enforcement では送る通信もブロックされるので、切り替える前に、送る通信のルールも用意してください。`--outbound observed` を付けると、記録された送る通信のルールも作ります。

app ラベルの無いワークロードとの通信、`--env` を指定したときの env ラベルの無いワークロードとの通信、Any のほかにどの IP リストにも含まれない IP アドレスとの通信はルールにならず、plan-crm-prod.md の「Needs review」の一覧に載ります。相手にラベルを付けるか、その IP アドレスを含む IP リストを作ってから、計画を作り直してください。

### 手順 2：apply コマンドで計画のルールを Draft に追加する

`apply` コマンドは、計画のルールを PCE の Draft に追加します。Provision はしません。

```
python -m illumio_rf apply plan-crm-prod.json
```

計画が表示され、`yes` の入力を求められます。`yes` と入力すると、計画のルールが Draft に追加されます。

### 手順 3：verify コマンドで Full Enforcement に切り替えてよいか確かめる

`verify` コマンドは、対象アプリのワークロードの Enforcement の状態と、Draft のルールが許可していない通信を表示します。PCE には何も書き込みません。

```
python -m illumio_rf verify --app CRM --env Prod
```

表示される通信は、Full Enforcement に切り替えると PCE がブロックする通信です。`--outbound` を付けずに作った計画では、対象アプリが送る通信もここに残ります。それぞれ許可するかどうかを決めてください。許可されていない通信が残らなくなったら、PCE の画面で Provision し、ワークロードを Full Enforcement に切り替えます。

## 例

- [plan-crm-prod.md](examples/plan-crm-prod.md) と [plan-crm-prod.json](examples/plan-crm-prod.json)：単体テストの架空のデータから、`plan --app CRM --env Prod --outbound observed -o plan-crm-prod.json` が作る計画です。`python tests/make_example.py` を実行すると、PCE なしで作り直せます。
- [observed-flows.csv](examples/observed-flows.csv)、[review.md](examples/review.md)、[review.json](examples/review.json)：このリポジトリで最初に提案された、確認の形式です。

## 詳しい説明

[詳しい説明](docs/usage.ja.md) には次のことを書いています。

- 環境変数と設定ファイル、ラベルのキー、必要な権限
- `plan` コマンドが作るルール、ルールを入れるポリシー、計画の見方、オプション
- `apply` コマンドと `verify` コマンドの動きとオプション
- テストの方法
- 動作を確認した環境

## 貢献について

変更を提案する前に [CONTRIBUTING.md](CONTRIBUTING.md) を読んでください。このツールはコミュニティのプロジェクトです。

## ライセンス

Apache License 2.0 です。全文は [LICENSE](LICENSE) にあります。
