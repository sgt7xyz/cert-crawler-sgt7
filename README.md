# cert-crawler

A small utility to fetch TLS certificates from a list of domains and save them as PEM files.

This project supports two retrieval backends:
- `ssl` (builtin): uses Python's stdlib `ssl` to retrieve the server (leaf) certificate.
- `pyopenssl` (optional): uses `pyOpenSSL` to retrieve the full certificate chain presented by the server.

Features
- Concurrent retrieval using a ThreadPoolExecutor
- Timeout per connection
- Retries with exponential backoff
- Simple circuit-breaker per host to avoid hammering failing hosts
- Optional logging to console and to a file

Requirements
- Python 3.8+ (this repo was tested on Python 3.11)
- (Optional) `pyOpenSSL` + `cryptography` to enable the `pyopenssl` backend

There is a `requirements.txt` in the repo with the optional packages:
```
pyOpenSSL
cryptography
pytest
```

Quick start

1. Install dependencies (optional if you don't need `pyOpenSSL`):

```bash
python3 -m pip install -r requirements.txt
```

2. Prepare a `domains.txt` file with one host per line (you can use the provided `domains.txt`).

3. Run the tool:

```bash
python3 certcrawler.py
```

This will read `domains.txt` and write `{domain}.crt` files to the current directory.

CLI / Flags

```text
usage: certcrawler.py [input] [-c CONCURRENCY] [-t TIMEOUT]
                       [-o OUTPUT_DIR] [--backend {auto,pyopenssl,ssl}]
                       [--retries RETRIES] [--backoff-factor BACKOFF_FACTOR]
                       [--circuit-failures CIRCUIT_FAILURES]
                       [--circuit-cooldown CIRCUIT_COOLDOWN]
                       [-v] [--log-file LOG_FILE]

Positional:
  input                 Input file with domains (one per line). Default: domains.txt

Options:
  -c, --concurrency     Number of concurrent workers (default: 5)
  -t, --timeout         Timeout in seconds for each connection (default: 10)
  -o, --output-dir      Directory to write .crt files (default: .)
  --backend             Backend to use: 'auto' (default), 'pyopenssl', or 'ssl'
  --retries             Number of retries on transient failures (default: 2)
  --backoff-factor      Base backoff factor in seconds for exponential backoff (default: 0.5)
  --circuit-failures    Number of consecutive failures to trip the circuit (default: 3)
  --circuit-cooldown    Cooldown in seconds for an open circuit (default: 60)
  -v, --verbose         Enable debug logging
  --log-file            Path to append logs to (optional)
```

Examples

- Run using builtin ssl backend (leaf cert only):

```bash
python3 certcrawler.py -v --backend ssl
```

- Run with pyOpenSSL backend (full chain) and save logs to a file:

```bash
python3 certcrawler.py -v --backend pyopenssl --log-file certcrawler.log
```

- Increase concurrency and set a longer timeout:

```bash
python3 certcrawler.py -c 20 -t 20
```

- Use retries and backoff (defaults are reasonable):

```bash
python3 certcrawler.py --retries 3 --backoff-factor 1.0
```

Output

- PEM certificate files written to `{output_dir}/{domain}.crt`.
  - `ssl` backend writes the leaf certificate.
  - `pyopenssl` backend writes the chain presented by the server (multiple PEM blocks concatenated).
- Logs are printed to console; use `--log-file` to append logs to a file.

Testing

- Unit tests for the PEM extraction helper are present in `tests/test_extraction.py`.
- If you installed `pytest` from `requirements.txt`, run:

```bash
pytest -q
```

- Alternatively run the small runner (no pytest required):

```bash
python3 -c "import sys; sys.path.insert(0,'.'); import tests.test_extraction as t; t.test_extract_single_cert(); t.test_extract_multiple_certs(); t.test_no_certs(); print('OK')"
```

Notes & caveats

- By default the `auto` backend picks `pyopenssl` if available; otherwise it uses the builtin `ssl` backend.
- `pyOpenSSL` must be installed to use the `pyopenssl` backend. `pyOpenSSL` gives access to the full chain as presented by the server. It does not add a patent license.
- Circuit breaker is process-local and in-memory; it is not persisted across runs.

License

This project is licensed under the MIT License (see `LICENSE`).

Questions or changes

If you want additional features, such as per-domain JSON metadata output, persistent circuit state (file/DB), rotating application logs, or replacing the retrieval logic, tell me which feature you'd like and I can add it.
