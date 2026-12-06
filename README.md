<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://quickwit.io/img/quickwit-dark-logo.png">
  <img width="300" alt="Quickwit Logo" src="https://quickwit.io/img/quickwit-light-logo.png">
</picture>

# pySigma Quickwit Backend

![Tests](https://github.com/sifex/pySigma-backend-quickwit/actions/workflows/test.yml/badge.svg)
![Coverage Badge](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/sifex/069da779c05d9acd68207eb3979e037a/raw/sifex-pySigma-backend-quickwit.json)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![Status](https://img.shields.io/badge/Status-pre--release-orange)

This is the [Quickwit](https://quickwit.io) backend for [pySigma](https://github.com/SigmaHQ/pySigma). It provides the package `sigma.backends.quickwit` with the `QuickwitBackend` class, which converts [Sigma](https://sigmahq.io) rules into [Quickwit query language](https://quickwit.io/docs/reference/query-language) queries.

## Requirements

* Python 3.11 or newer
* pySigma 2.1 or newer (`>=2.1,<3`)

## Installation

With [sigma-cli](https://github.com/SigmaHQ/sigma-cli):

```bash
sigma plugin install quickwit
```

Or with pip:

```bash
pip install pySigma-backend-quickwit
```

## Usage

### sigma-cli

```bash
sigma convert -t quickwit ./rule.yml
```

To also map Windows field names to ECS-style names, add the bundled pipeline (see [Processing pipelines](#processing-pipelines)):

```bash
sigma convert -t quickwit -p quickwit_windows_pipeline ./rule.yml
```

### Python

```python
from sigma.collection import SigmaCollection
from sigma.backends.quickwit import QuickwitBackend

backend = QuickwitBackend()
rules = SigmaCollection.from_yaml("""
title: Suspicious Encoded PowerShell
status: test
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        Image|endswith: '\\powershell.exe'
        CommandLine|contains:
            - '-enc'
            - '-EncodedCommand'
    filter:
        ParentImage|endswith: '\\sccm.exe'
    condition: selection and not filter
""")

print(backend.convert(rules)[0])
```

```text
Image:*\\powershell.exe AND (CommandLine:*-enc* OR CommandLine:*-EncodedCommand*) AND NOT ParentImage:*\\sccm.exe
```

For more information about Sigma and [how to convert Sigma rules, visit the documentation here →](https://sigmahq.io/docs/guide/getting-started.html)

## How Sigma maps to Quickwit

| Sigma | Quickwit query |
| --- | --- |
| `field: value` | `field:"value"` (phrase) |
| `field: 'va*ue'`, `'va?ue'` | `field:va*ue`, `field:va?ue` (unquoted wildcard) |
| `field\|contains` / `startswith` / `endswith` | `field:*value*` / `field:value*` / `field:*value` |
| `field: [a, b]` | `field:IN [a b]` |
| `field: [a, 'b*']` | `field:"a" OR field:b*` (term sets don't support wildcards) |
| `field: '*'` | `field:*` |
| `field: null` | `NOT field:*` |
| `field\|gt` / `gte` / `lt` / `lte` | `field:>n` / `field:>=n` / `field:<n` / `field:<=n` |
| `field\|cidr: 10.0.0.0/8` | `field:[10.0.0.0 TO 10.255.255.255]` |
| `field\|re` | `field:/regex/` (see [Limitations](#limitations)) |
| `and` / `or` / `not` | `AND` / `OR` / `NOT`, with parentheses wherever precedence requires them |

Field names containing spaces or special characters are quoted, and reserved characters in unquoted terms (spaces, `:`, `(`, `)`, `"`, `\`, and so on) are escaped.

## Processing pipelines

| Pipeline | Description |
| --- | --- |
| `quickwit_windows_pipeline` | A starter pipeline for rules with `product: windows` and a `service`. It maps `EventID`, `Image`, `CommandLine` and `OriginalFileName` to `winlog.event_id`, `process.executable`, `process.command_line` and `process.pe.original_file_name`. |

This pipeline is an example to build on. Adjust the field mapping to match your index's doc mapping, and note that it only applies to rules that declare a Windows `service`.

## Limitations

* **Wildcards match tokens, not whole values.** Quickwit evaluates wildcard terms against the indexed tokens of a field. Fields indexed with the default tokenizer are split and lowercased, so a pattern like `*foo bar*` can't match across tokens. For substring or whole-value matching, index the field with the `raw` tokenizer. Leading wildcards (`*value`) are also much slower than prefixes (`value*`).
* **Case sensitivity** is determined by your field's tokenizer, not by the query. Sigma matching is case-insensitive by default.
* **Regular expressions:** `|re` is emitted as `field:/regex/`, but Quickwit's query language doesn't document a regex clause. Check your Quickwit version before relying on it.
* **CIDR** is converted to an explicit IP range, as Quickwit has no CIDR syntax.

## Development

The project uses [Poetry](https://python-poetry.org/).

```bash
poetry install
poetry run pytest
poetry run ruff check .
poetry run ruff format --check .
```

CI runs lint, tests on Python 3.11 to 3.13, and a build check on every push and pull request. Releases are published to PyPI from `v*.*.*` tags.

## Maintainers

This backend is currently maintained by:

* [Alex Sinnott](https://github.com/sifex/)
