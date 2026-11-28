# Family & External Channel Intake Starter Guide (RFC-0031 & RFC-0026)

> **Security Principle:** Keep **RFC-0023 (`hq-channel-bridge/v1`)** strictly 1:1 owner-only. Never pipe third-party or family group messages into `[HQ] Front Desk` (`IngressOwnerInteractive`), and never use headless browser scraping for Messenger/WhatsApp inside the core Vault.

This guide shows the three sanctioned, Ring-0-safe ways to ingest real-world schedule changes from family or external collaborators without widening the Lethal Trifecta.

---

## Path A: Zero-Infra Owner Forward + Read-Only `.ics` Calendar Monitor *(Recommended Baseline)*

Works with **any** messaging app (WhatsApp, Messenger, iMessage, SMS, WeChat) with zero extra credentials:

1. **Forward a schedule change to `[HQ] Front Desk`** (via Mobile Remote Control or your 1:1 RFC-0023 owner DM) and update the linked Goal + Living Space in one deterministic command:
   ```sh
   hq goals update-leg family-trip leg-return-rail \
     --status=confirmed \
     --window-start="2026-11-27T16:30:00Z" \
     --external-ref="1A23" \
     --note="Rebooked from cancelled 17:00 1A24 onto 16:30 1A23"

   hq space note family-trip \
     --title="Rail Rebooking" \
     --tone="warn" \
     --text="Switched to 16:30 Service 1A23 (Coach B)."
   ```
2. **Monitor a shared read-only family `.ics` calendar URL** at `0` LLM tokens using `internal/monitors/`:
   ```sh
   hq monitor add \
     --id=family-trip-ics \
     --title="Family Trip Shared Calendar" \
     --kind=ics_feed \
     --url="https://calendar.example.com/public/trip-feed.ics" \
     --event-match="Express Rail" \
     --goal=family-trip \
     --interval=10m \
     --expires-in=48h
   ```

---

## Path B: Trusted Partner Scoped Delegate (`private/delegates/policy.json`, RFC-0026)

When a spouse or co-organizer wants to query live trip status or push a **typed, parameterized** leg update without touching private Vault memory, configure a scoped delegate under `<vault>/private/delegates/policy.json` (using synthetic placeholder values below):

```json
{
  "schema_version": 1,
  "caller_groups": {
    "family": ["partner@example.com"]
  },
  "policies": [
    {
      "id": "family-trip-coordinator",
      "description": "Allow partner to read curated trip status and queue typed leg updates",
      "match": {
        "callers": ["@family"],
        "sources": ["transport:personal-chat/family-bot"],
        "keywords": ["train", "flight", "dinner", "hotel", "rebooked", "delayed"]
      },
      "grants": {
        "tasks": ["family-trip"],
        "nudges": [
          {
            "id": "queue-leg-update",
            "delivery_mode": "queue_only",
            "target_task_slug": "family-trip",
            "params": [
              { "name": "leg_id", "type": "enum", "values": ["outbound", "return-rail", "dinner"], "required": true },
              { "name": "new_time", "type": "regex", "pattern": "^[0-2][0-9]:[0-5][0-9]$", "required": true }
            ],
            "template": "Family update queued: leg {{.leg_id}} shifted to {{.new_time}}.",
            "ack_reply_template": "Noted — queued update for {{.leg_id}} ({{.new_time}}) for confirmation."
          }
        ]
      },
      "egress": {
        "mode": "structured_template",
        "max_replies_per_hour": 6,
        "max_body_runes": 600
      }
    }
  ]
}
```

- **Ring-0 Guarantees:** Runs strictly under `scoped_delegate` (`IngressUntrustedPeer`), cannot read `MEMORY.md` / `facts.jsonl` / `private/`, cannot arm `hq monitor`, and accepts only typed CaMeL parameters (`enum` + strict `regex`).

---

## Path C: Opt-In Private Family/Group Connector Pack (`hq-connector-protocol/v1`)

For passive read-only monitoring of a dedicated family Telegram group, WhatsApp Business/Cloud webhook, or Matrix bridge:
- Implement a companion plugin declaring a `hq-connector-protocol/v1` connector (`poll` + `read_quarantined`, `allow_tainted_create: false`, `participant_lock: true`).
- Pin its binary SHA-256 in `<vault>/private/trust.json` (`hq extension trust <pack>`).
- Every message is triaged strictly inside `quarantined_reader` (`tainted: true`) — emitting passive `outbox` alerts only, with zero direct write/exec authority.
