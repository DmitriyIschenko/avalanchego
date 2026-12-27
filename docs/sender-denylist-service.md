# Sender denylist service

An address is added to the service once, and the validators fetch the list themselves. No node restarts or config edits are needed.
This continues [sender-denylist-research.md](sender-denylist-research.md). The limits described there still apply: this is a mempool and block building filter, not a consensus rule.

## 1. How it works

```
administrator ──(SSH tunnel)──> :8081  denylist-service  :8443 <──(TLS + token, every 5 s)── validators
                                 CRUD   denylist.json     read-only
```

1. Every 5 seconds the node sends `GET /v1/denylist` with the header `If-None-Match: <checksum of its list>`.
2. If the list has not changed, the service answers `304` with no body. If it has, the service returns the whole list and its new checksum in `ETag`.
3. The node swaps the list in memory atomically and saves a copy to `sender-denylist.json` in the chain data directory.
4. The mempool checks senders against this list when it admits a transaction (RPC, gossip, reorg) and when it hands transactions to the block builder.

Transactions admitted before their sender was denied stay in the mempool, but the block builder does not see them. If the address is removed from the list while they are still in a mempool, they can be included in a block.

### Why this design

| Option | Decision |
|---|---|
| Polling with a checksum | **Chosen.** One `GET` in the node, no inbound ports, no long-lived subscriptions. The next poll makes up for a missed update |
| Push from the backend (webhook) | Needs an open port and authentication on every validator, retries, and still polling in case a push is missed |
| WebSocket, gRPC, long polling | Saves a few seconds at the cost of handling reconnects and stalled connections |
| Fetching only new addresses | Not needed: a full list of 10,000 addresses is about 450 KB and is sent only when it changes |
| A request per transaction | The mempool would depend on the network and the service |

### Failure behavior

| Case | What the node does |
|---|---|
| Service unreachable, or it answers `401`, `5xx` or garbage | Keeps the last list it received. Logs `denylist service unavailable` once |
| Node restarted while the service is unreachable | Startup is delayed by at most 5 seconds and the saved copy is used |
| First start, no saved copy, service unreachable | **The node starts without the service's list** and keeps polling. Stopping a validator because of an auxiliary service is the greater risk |
| The service has lost its data file | The service refuses to start. Otherwise it would serve an empty list and unblock every address |

## 2. Node configuration

In the chain config of every validator:

```json
{
  "sender-denylist-url": "https://denylist.internal:8443/v1/denylist",
  "sender-denylist-token-file": "/etc/avalanchego/denylist.token"
}
```

`sender-denylist` still works: its addresses are added to those from the service. The token is in a file rather than in the config because the node logs its config at startup. For the same reason, do not put a password in the URL.

## 3. API

| Port | Request | Action |
|---|---|---|
| node | `GET /v1/denylist` | the list and its checksum |
| admin | `GET /v1/addresses` | entries with comment, date and author |
| admin | `POST /v1/addresses` `{"addresses":["0x…"],"comment":"…"}` | add a batch: all of it or nothing |
| admin | `PUT /v1/addresses/{address}` `{"comment":"…"}` | add an address or change its comment |
| admin | `DELETE /v1/addresses/{address}` | remove an address |
| admin | `POST /v1/addresses/remove` `{"addresses":["0x…"]}` | remove a batch; the answer has the number removed and the addresses that were not in the list |
| admin | `GET /v1/nodes` | when each node last polled and whether it applies the current list |

Mixed-case addresses are checked against their EIP-55 checksum, so a typing error returns `400`. Changes are written to the service log with the administrator's name.

## 4. Access and secrets

Read access reveals only the addresses. Write access is the greater danger: it can block any address, such as your relayer, or lift a block. The two paths are therefore separate.

1. **Network.** Put the service in a private network with the validators: a VPC or WireGuard. Open the node port in the firewall only to the validators' IPs. Expose neither port to the internet.
2. **The admin port** listens on `127.0.0.1` without TLS. Reach it with `ssh -L 8081:127.0.0.1:8081 <server>`.
3. **TLS on the node port.** Without it the token is sent in clear text, which is acceptable only inside WireGuard. A certificate from your own CA works: add the CA to the system trust store of the validators (`update-ca-certificates`) and restart the node. Setting `SSL_CERT_FILE` for avalanchego has no effect, because it does not pass this variable to the plugin. The node has no option to skip certificate verification.
4. **A separate token for each node.** A leaked token does not affect the others, and `/v1/nodes` can tell the nodes apart. The service stores only SHA-256 hashes of the tokens.
5. **The token file on the node** is owned by the avalanchego user, mode `0400`. Deliver it the way you deliver staking keys (Ansible Vault, Vault, SOPS), not through git.

To issue a token:

```bash
T=$(openssl rand -hex 32)
(umask 077; printf %s "$T" > v1.token)      # goes to validator V1
echo "v1 $(printf %s "$T" | sha256sum | cut -d' ' -f1)" >> nodes.tokens   # goes to the service
```

Administrators' tokens are issued the same way, in `admins.tokens`. To rotate a token without a restart, add a line with the new hash, replace the file on the node, then delete the old line. Both sides read their files again on every request. Give the old and new tokens different names if you want to see them separately.

mTLS is not included. In a private network with TLS and per-node tokens it adds little, and it would need more code in the node and rotation of client certificates.

## 5. Deployment

**The service** runs as one instance on a small machine of its own, not on a validator. A standby is optional: while the service is down the nodes use the last list, and only changes are impossible.

```bash
cd graft/subnet-evm && CGO_ENABLED=0 go build -o denylist-service ./cmd/denylist-service
```

```ini
# /etc/systemd/system/denylist-service.service
[Unit]
After=network-online.target
Wants=network-online.target

[Service]
User=denylist
StateDirectory=denylist
ExecStart=/usr/local/bin/denylist-service \
  -listen 10.0.0.10:8443 -tls-cert /etc/denylist/tls.crt -tls-key /etc/denylist/tls.key \
  -admin-listen 127.0.0.1:8081 \
  -node-tokens /etc/denylist/nodes.tokens -admin-tokens /etc/denylist/admins.tokens \
  -data /var/lib/denylist/denylist.json
Restart=always
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

Create the data file once by running the service by hand as the `denylist` user with `-init`. Do not put this flag in the unit. Restart the service after replacing the TLS certificate. Back up `denylist.json`.

**The nodes** are updated once and need no restarts after that:

1. Start the service with an empty list.
2. Check access from every validator: `curl -H "Authorization: Bearer $(cat /etc/avalanchego/denylist.token)" https://denylist.internal:8443/v1/denylist`.
3. Upgrade the validators one at a time: the new plugin and the two config lines. The log must contain a `sender denylist` line with your `url`.
4. Once `/v1/nodes` shows `current: true` for every node, start adding addresses.

This order removes the main risk of the earlier rollout: by the time the first address is denied, no unpatched validator is left that could have built a block with its transaction.

**Monitoring.** Poll `/v1/nodes` and alert if a node's `lastSeen` is older than a minute or if `current` stays `false` for more than 30 seconds. A single validator with an old list will include transactions from a denied address.

## 6. Test results (2026-12-27)

The setup is the same as before: five validators and two unpatched read-only nodes. Each network ran its own instance of the real service binary.

| Run | Result |
|---|---|
| The 8 earlier scenarios, list from the service | 8 of 8 passed |
| New `service` scenario, over HTTPS | passed |
| New `load` scenario | passed |
| The 8 earlier scenarios, list in the config (regression) | 8 of 8 passed |
| Control: the `main` scenario with an empty service list | fails, as it must |

For scenarios 2, 5c and "young chain", passing means that the known bypass was reproduced.

In the `service` scenario the validators are restarted only in step 3, after the initial setup:

1. With an empty list, the sender's transaction is mined. The address is then added and is in force on all five validators after 1.9 s. Its next transaction is in none of 30 blocks.
2. Six more list changes take 4.9–5.0 s to reach the last validator.
3. The service is stopped and the validators are restarted. They use the saved copy, and the transaction is in none of 30 blocks.
4. The service is started and the address removed. This is in force after 5 s, and the old transaction held by R1 is mined 16 s later.

Overhead:

- **Per transaction:** `validateTx` takes 32.0 µs with no list and 31.8 µs with 10,000 addresses (medians of nine runs). The difference is noise.
- **Per poll with no change:** about 35 µs of CPU including the test server, with a 228-byte request and a 108-byte response, not counting TLS and TCP. For 11 nodes this is 2.2 requests per second.
- **Service:** about 11 MB of memory.

TLS from the node: the validators got the list over HTTPS with a certificate from a test CA. They refused a certificate from an unknown CA and one issued for another address, kept their list and sent no token. The test gives the CA to the plugin through a wrapper script, so the system trust store itself was not exercised.

Load, on one machine with all seven nodes, 30 s per phase:

| Phase | Mined tx/s | Plugin CPU per validator, % of one core |
|---|---|---|
| Empty list (two runs) | 476, 476 | 37.9, 38.7 |
| 10,020 addresses (two runs) | 476, 476 | 37.0, 39.4 |
| 10,020 addresses and a flood of denied transactions, about 500 per second over all validators | 476 | 41.9 |

- Throughput was capped by the block gas limit of the test chain, so CPU is the figure to compare. The list length makes no measurable difference.
- All 15,400 transactions of the flood were refused.
- 20 active senders were denied while their transactions were in the mempools. This was in force after 3.4 s, and no block built later contains their transactions.
- Their transactions stayed in the mempools of the validators. With nothing else to mine, no blocks were built and the plugins used 0.4% of a core.
- 10,020 addresses were added in one batch in 4–5 s. Removing them in one batch (`POST /v1/addresses/remove`, measured in a later run of the same scenario) took 4.2 s, including the poll delay. With single `DELETE` requests it took 2 minutes, because every change rewrites the file.

Not tested: a real network, load close to the production level and the Bazel build.

To run the tests again, build `base`, `patched` and `avalanchego` as described in section 5 of the research report. Then, from `graft/subnet-evm`:

```bash
B=$PWD/../../build/denylist-research
go build -o $B/denylist-service ./cmd/denylist-service
DENYLIST_SERVICE=1 DENYLIST_BUILD_DIR=$B go test ./tests/denylist \
  -run TestSenderDenylistNetwork -count=1 -parallel 2 -timeout 40m -v
```

Add `DENYLIST_LOAD=1` and `-run 'TestSenderDenylistNetwork/load$'` for the load scenario. Run it alone. It needs Linux.

Without `DENYLIST_SERVICE` the list comes from the chain config and the `service` scenario is not run.
