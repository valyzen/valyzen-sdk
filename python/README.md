# valyzen

Python client and CLI for the [Valyzen Negotiation Gateway](https://www.valyzen.ai):
negotiate under a neutral arbiter, then verify the signed receipt offline.

```sh
pip install valyzen
export VALYZEN_API_KEY=vz_pk_test_…    # free test key: https://www.valyzen.ai/keys
valyzen try                            # a sample buyer negotiates the Demo Monitor
valyzen verify receipt.json            # verify any receipt offline
valyzen verify r.json --log r.log.json # …and its whole session log (add --partial for a tail)
```

```python
from valyzen import GatewayClient, verify_receipt

client = GatewayClient()                      # VALYZEN_API_KEY, VALYZEN_BASE_URL
session = client.open_session("DEMO-MONITOR-27", agent_id="my-buyer",
                              inclusions=["warranty", "cable"])
while not session.finished:
    edge = session.fair_edge_minor            # cheapest price the arbiter scores fair
    standing = session.merchant_offer_minor
    if standing is not None and standing <= edge:
        session.accept()
    else:
        session.offer(edge, inclusions=session.table_inclusions)

result = verify_receipt(session.receipt(),   # offline, pinned Valyzen keys
                        allow_test=True)      # sandbox receipts are test mode
if result.ok:
    print(result.signed_terms)                # act on the signed terms only
```

`result.ok` is true only when the signature verifies, the key is a pinned Valyzen arbiter key
(a live one unless `allow_test`; a retired one only for receipts signed before it retired),
the terms are the signed ones, and, given `log=`, the whole chain from the signed genesis
to the signed agreement holds (`partial=True` accepts a tail and says so). `result.settlement`
is merchant-reported and not signed, and it never changes `ok`. Details:
https://github.com/valyzen/valyzen-sdk#what-verified-means

`valyzen.buyer` adds a guard that keeps a private ceiling in your process
(`Ceiling`) and an LLM buyer over any OpenAI-compatible chat API (`run_buyer`,
`OpenAICompatibleModel`); `FairEdgeModel` is the same buyer without a model.
`examples/grok_buyer.py` runs the LLM buyer on xAI Grok (or any OpenAI-compatible API).

Source, docs and the TypeScript SDK: https://github.com/valyzen/valyzen-sdk · Apache-2.0
