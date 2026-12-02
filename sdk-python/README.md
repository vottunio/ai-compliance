# Vottun AI Compliance Python SDK

Install:

```bash
pip install vottun-compliance
```

Usage (free testnet mode):

```python
from vottun_compliance import VottunComplianceClient

client = VottunComplianceClient()  # no X-API-Key => free testnet mode

res = client.certify_content(
    content="Hello world",
    ai_system="gpt-4o",
)

print(res)
```

Usage (paid/mainnet mode):

```python
client = VottunComplianceClient(api_key="YOUR_API_KEY")
cert = client.certify_content(content="Hello", ai_system="gpt-4o")
detail = client.get_certificate(cert["cert_id"] or cert["certificate_id"])
print(detail)
```

## AI Ledger capture SDK (`vottun_compliance.ledger`)

Besides the certification client above, the package holds the client side of the Vottun **AI Ledger**: your servers
sign each event of an AI system with your own Ed25519 key and send only the signed envelope; the payload and its
salt stay in a local SQLite store, so Vottun never sees the content.

- `init_store(api_key, activation_id, store_path)` (or the CLI below) creates the store and the key file (mode 0600)
  and registers the public key for the activation. `LedgerClient(api_key, activation_id, system_slug, store_path)`
  records events (`client.session("run-1").record(event_type, payload, actor=...)`), uploads them in the background
  and gives you receipts (`get_receipt`) with your local payload, which `verify_receipt` checks offline.
  `on_failure="continue"` (default) never stops your code, but an event that cannot be written to the local store is
  logged and lost; `on_failure="block"` raises instead. The API key is passed by your code (the CLI reads it from
  `VOTTUN_LEDGER_API_KEY`) and never stored; the base URL must be `https` (plain `http` only for `localhost` / `127.0.0.1`).
- CLI `vottun-ledger` (installed with the package):
  - `vottun-ledger init --activation-id ID --store PATH [--key-file PATH] [--base-url URL]` (API key in
    `VOTTUN_LEDGER_API_KEY`) creates the store and registers the key;
  - `vottun-ledger verify receipt.json [--trusted-key KEY_ID ...] [--mandate-receipt mandate.json] [--rpc URL
    [--anchor-contract ADDRESS]]` verifies a receipt without Vottun;
  - `vottun-ledger verify-checkpoints checkpoints.json --keys public_keys.json` verifies the checkpoints and the
    consistency proof of an audit pack.
- Framework integrations, as extras (the frameworks need Python 3.10+; on 3.9 the extras install nothing):
  `pip install "vottun-compliance[openai-agents]"`, `[claude-agent]` or `[langchain]`, then import from
  `vottun_compliance.ledger.integrations.<framework>`. Each run becomes `agent.run_started` / `agent.tool_called` /
  `agent.model_called` / `agent.run_finished` events with hashed arguments and results.

Full rules (events, links, failures) are in the repository README; the published keys and how to verify are in
`LEDGER_KEYS.md`.

## Local testing (localhost:8000)

Assuming `vottun-ai-backend` is running at `http://localhost:8000`.

```bash
cd sdk-python
python3 -m pip install -r requirements.txt
python3 -m pip install -e .
```

```bash
python3 -c "
from vottun_compliance import VottunComplianceClient
client = VottunComplianceClient(base_url='http://localhost:8000/api')
cert = client.certify_content(content='Hello world', ai_system='gpt-4o', watermark=True)
cid = cert.get('cert_id') or cert.get('certificate_id')
print('cert:', cert)
print('verify:', client.verify_certificate(cid))
"
```

