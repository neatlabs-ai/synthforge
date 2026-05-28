# Changelog

All notable changes to SYNTHFORGE will be documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)  
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html)

---

## [1.0.0] — 2025-05-27

### Added
- 88 synthetic data generators across 8 categories (Network, Windows, Linux, macOS, Cybersecurity/CMMC, Threat Intelligence, Cloud/Infrastructure, Corporate/Identity)
- 6 coherent attack scenarios with shared attacker/victim context and advancing timestamps: APT Intrusion Campaign, Ransomware Outbreak, Insider Threat – Data Exfiltration, SSH Brute Force → Compromise, Cloud Credential Abuse, CMMC Audit Finding Chain
- 8 export formats: JSON, CSV, NDJSON, SQL INSERT, XML, Raw Log Format, HTML Report
- Full CustomTkinter desktop GUI with dark/light themes, sidebar tree, table/raw/json preview, progress bar, session stats, presets
- Headless CLI with `--type`, `--count`, `--format`, `--output`, `--scenario`, `--seed`, `--list-types`, `--list-scenarios`
- Optional GPT-4.1-nano enrichment via `pip install synthforge[ai]`
- Reproducible output via `--seed` / random seed parameter
- Preset save/load/delete (stored in `~/.synthforge_presets.json`)
- Generate All Types — exports 10 records per type to a chosen folder
- Zero required dependencies for the core library (stdlib only)
- `pyproject.toml` packaging with optional `[gui]`, `[ai]`, `[all]` extras

### Fixed
- `fw_iptables()`: raw log string now materialized as a plain string value inside the generator — no callables in record dicts
- `datetime.utcnow()` deprecated calls replaced with `datetime.now(datetime.timezone.utc)` throughout
- OpenAI client migrated from legacy `openai==0.28` syntax to `openai>=1.0` (`OpenAI(api_key=...).chat.completions.create(...)`)
- Duplicate scenario entries removed — 6 unique scenarios with distinct implementations
- `ioc_hash()`: `hash_algorithm_note` field now flags when ssdeep/tlsh/imphash types return simulated values
- `generate_all()` and long generation operations moved to background threads — UI no longer freezes
- GPT enrichment status message correctly states "first 10 records enriched" rather than implying all records

### Architecture
- Split from single 1,800-line monolith into `generators.py`, `scenario.py`, `config.py`, `export.py`, `enrichment.py`, `ui/app.py`, `cli.py`
- `SynthForgeApp` is now a pure view layer — no generation or export logic
- Public API surface: `from synthforge import generate_records, generate_scenario, do_export`
- `CohesionContext` class ensures all scenario records share consistent attacker/victim/timeline state
