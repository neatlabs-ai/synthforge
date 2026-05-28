# Contributing to SYNTHFORGE

Thank you for your interest in contributing! SYNTHFORGE is an open-source project by [NEATLABS™](https://neatlabs.ai) / Security 360, LLC.

---

## How to Add a New Data Type

Adding a generator is two steps:

### Step 1 — Write the generator in `synthforge/generators.py`

Add a `@staticmethod` to `SynthForgeGenerators` that returns a plain `dict`. Rules:

- **Return a plain dict.** No callable values — every value must be a string, int, float, bool, list, or dict.
- **Use the existing utility functions** (`rand_ip()`, `rand_hash()`, `rand_ts()`, etc.) for consistency.
- **Be realistic.** Field names should match what real tools produce.
- **Add a `raw` key** (string) if the data type has a standard log line format (e.g. syslog, Apache CLF, CEF). This powers Raw Log Format export.

```python
@staticmethod
def my_new_log_type() -> dict:
    host = rand_hostname("linux")
    ts   = rand_ts(fmt="%b %d %H:%M:%S")
    msg  = f"some event on {host}"
    return {
        "timestamp": ts,
        "hostname": host,
        "message": msg,
        "raw": f"{ts} {host} myapp[{random.randint(1,9999)}]: {msg}",
    }
```

### Step 2 — Register it in `synthforge/config.py`

Add an entry to the `DISPATCH` dict, and optionally add the subcategory name to `CATEGORIES`:

```python
# In DISPATCH:
"My New Log Type": G.my_new_log_type,

# In CATEGORIES (find the right category tuple and add to the subs list):
("linux", "Linux Log Artifacts", "🐧", [
    ...existing entries...,
    "My New Log Type",   # ← add here
]),
```

That's it. The generator will immediately appear in the GUI sidebar, CLI `--list-types`, and all export formats.

---

## Adding a New Attack Scenario

1. Add a scenario name string to `SCENARIOS` in `synthforge/scenario.py`
2. Add a static method to `ScenarioEngine` following the `_distribute(phases, count, ctx)` pattern
3. Register it in `SCENARIO_DISPATCH`
4. Use `CohesionContext` fields (`ctx.attacker_ip`, `ctx.victim_host`, `ctx.user`, `ctx.ts()`, etc.) so all records in the scenario share the same actors and timeline

---

## Code Style

- Python 3.9+ compatible
- Type hints welcome but not required on generator functions
- Keep generator methods focused: one method, one data type
- Word banks at the top of `generators.py` — add to them freely
- No external dependencies for the core library (stdlib only)

---

## Reporting Bugs

Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md).

Please include:
- The data type or scenario that failed
- Python version and OS
- The full error traceback

---

## Requesting New Data Types

Use the [new data type template](.github/ISSUE_TEMPLATE/new_data_type.md).

Good requests include a sample of what the real log line or record looks like.

---

## License

By contributing, you agree your contributions will be licensed under the MIT License.
