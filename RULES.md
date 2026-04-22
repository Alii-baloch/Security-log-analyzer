# Custom Detection Rules

Rules are defined in YAML and passed to the analyzer with `--rules config/rules.yaml`.

---

## Rule Structure

```yaml
rules:
  - name: Human-readable rule name
    severity: critical | high | medium | low
    match:
      field: <log field name>
      value: <expected value>
      event_type: <event type>
      hour_range: [start_hour, end_hour]
    threshold: <integer>   # how many matches before alerting
    message: "Alert message. Use {ip} as a placeholder."
```

---

## Match Fields

| Field | Description | Example |
|---|---|---|
| `event_type` | Type of log event | `failed_login`, `successful_login`, `invalid_user`, `http_request` |
| `field` + `value` | Match a specific field's value | `field: username`, `value: root` |
| `hour_range` | Alert if event occurs within hours `[start, end]` | `[22, 6]` for 10PM–6AM |
| `status` | HTTP status code (Apache logs) | `404`, `500` |

---

## Examples

### Flag any root login attempt

```yaml
- name: Root Login Attempt
  severity: critical
  match:
    field: username
    value: root
    event_type: failed_login
  threshold: 1
  message: "Root login attempt from {ip}"
```

### After-hours admin logins

```yaml
- name: After Hours Admin
  severity: high
  match:
    field: username
    value: admin
    event_type: successful_login
    hour_range: [20, 7]
  threshold: 1
  message: "Admin login at unusual hour from {ip}"
```

### Repeated deploy account failures

```yaml
- name: Deploy Account Attack
  severity: medium
  match:
    field: username
    value: deploy
    event_type: failed_login
  threshold: 5
  message: "Repeated failed logins for deploy account from {ip}"
```

---

## Notes

- Rules are evaluated in addition to built-in detectors (brute force, anomaly), not instead of them.
- `threshold` means the rule only fires when the match count reaches that number per IP.
- `hour_range` wraps midnight: `[22, 6]` matches 10 PM through 6 AM.
