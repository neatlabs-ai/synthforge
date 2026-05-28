"""
synthforge/enrichment.py
Optional GPT-4.1-nano enrichment via the OpenAI API.
Requires:  pip install openai

Works with BOTH openai versions:
  - openai >= 1.0  (new client:  OpenAI(api_key=...).chat.completions.create(...))
  - openai == 0.28 (legacy:      openai.ChatCompletion.create(...))
Version is auto-detected at runtime — no config needed.
"""

import json
from typing import List, Dict, Callable, Optional

ENRICH_LIMIT = 10   # Max records sent per API call — change here to adjust

# ── Detect which openai version (if any) is installed ────────────────────────
HAS_OPENAI    = False
OPENAI_LEGACY = False   # True = v0.28 style,  False = v1.x style

try:
    import openai as _openai
    import importlib.metadata as _meta
    try:
        _ver = _meta.version("openai")
        _major = int(_ver.split(".")[0])
        OPENAI_LEGACY = (_major < 1)
    except Exception:
        # Can't read version — assume new-style and let it fail gracefully
        OPENAI_LEGACY = False

    if not OPENAI_LEGACY:
        from openai import OpenAI as _OpenAI

    HAS_OPENAI = True
except ImportError:
    pass


def _openai_version_str() -> str:
    if not HAS_OPENAI:
        return "not installed"
    return "legacy (0.28)" if OPENAI_LEGACY else "new (>=1.0)"


def _call_api(api_key: str, messages: list) -> str:
    """
    Make the ChatCompletion call using whichever API version is installed.
    Returns the raw text response string.
    Raises on any API or network error.
    """
    model = "gpt-4.1-nano"

    if OPENAI_LEGACY:
        # openai == 0.28 style
        _openai.api_key = api_key
        response = _openai.ChatCompletion.create(
            model=model,
            max_tokens=2000,
            temperature=0.7,
            messages=messages,
        )
        return response["choices"][0]["message"]["content"].strip()
    else:
        # openai >= 1.0 style
        client   = _OpenAI(api_key=api_key)
        response = client.chat.completions.create(
            model=model,
            max_tokens=2000,
            temperature=0.7,
            messages=messages,
        )
        return response.choices[0].message.content.strip()


def enrich_with_gpt(
    records: List[Dict],
    subcat: str,
    api_key: str,
    callback: Callable[[List[Dict], Optional[str]], None],
) -> None:
    """
    Enriches the first ENRICH_LIMIT (10) records with GPT-4.1-nano narrative fields.
    Callers pass the full record list — this function owns the [:ENRICH_LIMIT] slice.
    Calls callback(enriched_records, error_string_or_None) when done.
    Run this in a background thread — it is synchronous / blocking.

    Parameters
    ----------
    records   : full list of record dicts (only first ENRICH_LIMIT sent to the API)
    subcat    : subcategory label, used for context in the prompt
    api_key   : OpenAI API key
    callback  : called with (enriched_list, None) on success or
                            (original_records[:ENRICH_LIMIT], error_str) on failure
    """
    if not HAS_OPENAI:
        callback(
            records[:ENRICH_LIMIT],
            "openai package not installed.\nRun: pip install openai",
        )
        return

    sample = json.dumps(records[:ENRICH_LIMIT], indent=2, default=str)
    messages = [
        {
            "role": "system",
            "content": "You are a senior cybersecurity analyst. Return only valid JSON arrays.",
        },
        {
            "role": "user",
            "content": (
                f"You are a cybersecurity data expert. Add realistic narrative fields "
                f"(e.g. 'analyst_notes', 'summary', 'recommendation', 'mitre_technique', "
                f"'next_steps') to the following synthetic {subcat} records. "
                f"Return ONLY a valid JSON array of the enriched records — no markdown, "
                f"no backticks, no explanation, no preamble.\n\n{sample}"
            ),
        },
    ]

    try:
        raw = _call_api(api_key, messages)
        # Strip accidental markdown fences
        raw = raw.replace("```json", "").replace("```", "").strip()
        enriched = json.loads(raw)
        if not isinstance(enriched, list):
            enriched = [enriched]
        callback(enriched, None)
    except json.JSONDecodeError as exc:
        callback(records[:ENRICH_LIMIT], f"GPT returned invalid JSON: {exc}")
    except Exception as exc:
        callback(records[:ENRICH_LIMIT], str(exc))
