# Slim Report JSON Schema & Anti-Redundancy Rules

Because `scripts/collect_pr_context.py` writes factual PR, Jira, CI, coverage, and diff-line manifest data into `pr-meta.json`, the LLM emits **only** analytical fields below and merges via `render_report.py --meta /tmp/pr-meta.json`. (Standalone JSON with full `meta` also remains supported.)

## Slim LLM Payload

```json
{
  "meta": {
    "verdict": "approve_with_notes",
    "verdict_reason": "Idempotencia lista; falta cubrir HTTP 429 en backoff y confirmar TTL de event_id."
  },
  "tldr": "Evita cobros o notificaciones duplicadas cuando el proveedor reintenta webhooks. Guarda cada event_id en PostgreSQL con índice único y deriva fallos definitivos a una dead-letter queue tras 5 intentos.",
  "requirements": [
    {
      "id": "AC-1",
      "requirement": "Responder 200 OK ante webhooks ya procesados sin ejecutar el handler",
      "status": "met",
      "test_status": "tested",
      "evidence": "src/webhooks/processor.ts:14-31",
      "gap": null,
      "alert_ref": null
    },
    {
      "id": "AC-2",
      "requirement": "Aplicar backoff exponencial ante respuestas 429 y 5xx",
      "status": "partial",
      "test_status": "untested",
      "evidence": "src/webhooks/retry.ts:22-25",
      "gap": "Solo evalúa status >= 500.",
      "alert_ref": 0
    }
  ],
  "changes": [
    {
      "intent": "Deduplicación transaccional en PostgreSQL",
      "why": "El proveedor reintenta si la respuesta supera 3s y el Set en memoria previo no se compartía entre réplicas.",
      "mechanism": "POST webhook -> INSERT ON CONFLICT -> procesa si nuevo -> 200 OK si duplicado",
      "files": [
        { "path": "migrations/20261125_webhook_events.sql", "role": "Tabla e índice único por event_id" },
        { "path": "src/webhooks/processor.ts", "role": "Guardia idempotente y transacción" }
      ]
    }
  ],
  "production": {
    "has_runtime_impact": true,
    "behavior_delta": {
      "before": "Los reintentos volvían a ejecutar el handler; un fallo transitorio devolvía 500 sin registro.",
      "after": "Los duplicados devuelven 200; los fallos reintentan hasta 5 veces antes de pasar a DLQ."
    },
    "blast_radius": "Solo flujo asíncrono de webhooks Stripe/Adyen; checkout síncrono sin cambios.",
    "surfaces": [
      { "kind": "db", "detail": "Tabla nueva webhook_events (migrar antes del deploy)" },
      { "kind": "env", "detail": "WEBHOOK_MAX_RETRIES=5" }
    ],
    "if_it_breaks": {
      "check": "SELECT count(*) FROM webhook_events; revisar Redis dlq:webhooks y logs webhook.retry_exhausted",
      "rollback": "Revertir imagen del servicio; webhook_events es aditiva y compatible con la versión previa."
    }
  },
  "verification_steps": [
    { "label": "Ejecutar tests de retry y duplicados", "command": "npm test -- tests/webhooks.retry.test.ts" }
  ],
  "alerts": [
    {
      "severity": "critical",
      "title": "HTTP 429 salta el backoff y entra directo a DLQ",
      "detail": "isRetryableStatus comprueba únicamente status >= 500, incumpliendo el criterio de rate-limit de PAY-412.",
      "location": "src/webhooks/retry.ts:23",
      "ask": "@Ana: ¿incluimos status === 429 en isRetryableStatus o lo reintenta el gateway?",
      "snippet": {
        "file": "src/webhooks/retry.ts",
        "hunk": "@@ -22,4 +22,4 @@ export function isRetryableStatus",
        "lines": [
          { "type": "ctx", "old": 22, "new": 22, "code": "export function isRetryableStatus(status: number): boolean {" },
          { "type": "del", "old": 23, "new": null, "code": "  return status >= 500 || status === 429;" },
          { "type": "add", "old": null, "new": 23, "code": "  return status >= 500;" },
          { "type": "ctx", "old": 24, "new": 24, "code": "}" }
        ]
      }
    }
  ]
}
```

## Field Constraints

| Field | Allowed Values / Limits |
| :--- | :--- |
| `meta.verdict` | `"approve"` \| `"approve_with_notes"` \| `"needs_discussion"` \| `"changes_requested"` |
| `meta.verdict_reason` | 1 concise line (<= 140 chars), never repeats `tldr` |
| `tldr` | 2–3 sentences max (<= 420 chars). Zero file paths or symbol lists |
| `requirements[].status` | `"met"` \| `"partial"` \| `"missing"` \| `"unverified"` \| `"extra"` |
| `requirements[].test_status` | `"tested"` \| `"untested"` \| `"na"` (optional) |
| `requirements[].alert_ref` | 0-based index into `alerts[]` when an alert already explains the issue (avoids duplicating prose) |
| `surfaces[].kind` | `"api"` \| `"db"` \| `"env"` \| `"flag"` \| `"job"` \| `"auth"` \| `"external"` \| `"perf"` |
| `verification_steps[]` | Optional 0–3 concise commands to verify/reproduce locally |
| `alerts[].severity` | `"critical"` \| `"question"` \| `"improvement"` |
| `alerts[].snippet` | Optional (`null` by default). Use only on a critical/question alert when 2–5 diff lines beat prose |

## Copy-Taste, Verification & Anti-Redundancy Rules

1. **Technical-dry register**: sentence case, concrete nouns and mechanisms. Zero AI virtue filler (`sólida`, `robusta`, `limpia`, `elegante`, `integral`, `seamless`, `honest`, `calm`, `quiet`).
2. **Never repeat an alert inside `requirements[].gap`**: if an alert covers the gap, set `alert_ref` to that alert's index and leave `gap` either `null` or <= 6 words.
3. **Verifiable citations only**: every `evidence` and `location` must match a real file path (and touched line range) from the context pack; `render_report.py` checks citations against `pr-meta.json`.
4. **Use `unverified` honestly**: when a requirement depends on code outside the diff (upstream gateway, external service), mark `unverified` instead of guessing `met`.
5. **Silence-by-default**: return `alerts: []` on clean PRs; at most **2** `improvement` items.
