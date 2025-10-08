import argparse
import concurrent.futures
import subprocess
import socket
import ssl

try:
    from OpenSSL import SSL as _SSL, crypto as _crypto

    _PYOPENSSL_AVAILABLE = True
except Exception:
    _PYOPENSSL_AVAILABLE = False
import sys
import os
import logging
from typing import List


logger = logging.getLogger("certcrawler")


def extract_certificates_from_text(text: str) -> List[str]:
    """Extract PEM certificate blocks from a text blob.

    Returns a list of certificate strings (including BEGIN/END lines).
    """
    certs = []
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    start = None
    lines = text.splitlines()
    buffer = []

    for line in lines:
        if begin in line:
            buffer = [line]
            start = True
            continue
        if start:
            buffer.append(line)
            if end in line:
                certs.append("\n".join(buffer) + "\n")
                start = None
                buffer = []

    return certs


def download_certificate(
    domain: str, timeout: int = 10, output_dir: str = ".", backend: str = "auto"
) -> None:
    """Connect to a domain using Python ssl, extract the peer certificate and save to a file.

    Writes to {output_dir}/{domain}.crt. Currently extracts the server (leaf) certificate.
    """
    output_file = os.path.join(output_dir, f"{domain}.crt")

    logger.info("[%s] Connecting to %s:443 (timeout=%s)...", domain, domain, timeout)

    host = domain
    port = 443
    # Allow domain strings like hostname:port
    if ":" in domain:
        try:
            host, port_s = domain.rsplit(":", 1)
            port = int(port_s)
        except Exception:
            host = domain
            port = 443

    import time

    start_time = time.time()
    try:
        # Create a TCP connection first with timeout
        with socket.create_connection((host, port), timeout=timeout) as sock:
            context = ssl.create_default_context()
            # We don't need to verify the certificate to retrieve it
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with context.wrap_socket(sock, server_hostname=host) as ssock:
                # Get the peer cert in DER form and convert to PEM
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    logger.warning("[%s] No peer certificate received.", domain)
                    return

                pem = ssl.DER_cert_to_PEM_cert(der)

                # Ensure output directory exists
                os.makedirs(output_dir, exist_ok=True)

                with open(output_file, "w") as f:
                    f.write(pem)

                duration = time.time() - start_time
                logger.info(
                    "[%s] ✅ Success! Certificate saved to %s (%.2fs)",
                    domain,
                    output_file,
                    duration,
                )

    except socket.timeout:
        logger.warning("[%s] Connection timed out after %s seconds", domain, timeout)
    except ConnectionRefusedError:
        logger.warning("[%s] Connection refused", domain)
    except ssl.SSLError as e:
        logger.warning("[%s] SSL error: %s", domain, e)
    except Exception as e:
        logger.exception("[%s] An unexpected error occurred: %s", domain, e)


def download_with_retries(
    domain: str,
    timeout: int,
    output_dir: str,
    backend: str,
    retries: int,
    backoff_factor: float,
) -> None:
    """Call download_certificate with retries and exponential backoff.

    Logs attempts and final success/failure.
    """
    attempt = 0
    import time

    # Simple in-memory circuit breaker: maps domain -> (failure_count, open_until_ts)
    # This is module-level mutable state that persists across calls in this process.
    global _CIRCUIT_BREAKER
    try:
        _CIRCUIT_BREAKER
    except NameError:
        _CIRCUIT_BREAKER = {}

    while attempt <= retries:
        # Circuit breaker check
        cb = _CIRCUIT_BREAKER.get(domain)
        now = time.time()
        if cb is not None:
            failure_count, open_until = cb
            if open_until and now < open_until:
                # Circuit is open
                logger.warning(
                    "[%s] Circuit open until %.0f (skipping attempt)",
                    domain,
                    open_until,
                )
                return
        attempt += 1
        logger.debug("[%s] Attempt %d/%d", domain, attempt, retries + 1)
        try:
            start = time.time()
            download_certificate(
                domain, timeout=timeout, output_dir=output_dir, backend=backend
            )
            duration = time.time() - start
            logger.debug("[%s] Attempt %d succeeded (%.2fs)", domain, attempt, duration)
            # On success reset circuit breaker for this domain
            if domain in _CIRCUIT_BREAKER:
                _CIRCUIT_BREAKER.pop(domain, None)
            return
        except Exception as e:
            # download_certificate logs exceptions; we want to retry on transient errors
            duration = time.time() - start
            logger.debug(
                "[%s] Attempt %d failed (%.2fs): %s", domain, attempt, duration, e
            )
            # Update circuit breaker failure count
            cb = _CIRCUIT_BREAKER.get(domain, (0, None))
            failure_count, open_until = cb
            failure_count += 1
            # Circuit thresholds: default trip after 3 consecutive failures and 60s cooldown
            # These will be configurable from CLI via args (wired below)
            trip_threshold = getattr(download_with_retries, "circuit_failures", 3)
            cooldown = getattr(download_with_retries, "circuit_cooldown", 60)

            if failure_count >= trip_threshold:
                open_until = now + cooldown
                logger.warning(
                    "[%s] Circuit tripped after %d failures; open until %.0f",
                    domain,
                    failure_count,
                    open_until,
                )
            _CIRCUIT_BREAKER[domain] = (failure_count, open_until)

            if attempt > retries:
                logger.error("[%s] All %d attempts failed.", domain, retries + 1)
                return
            sleep = backoff_factor * (2 ** (attempt - 1))
            logger.info("[%s] Retrying in %.1fs...", domain, sleep)
            time.sleep(sleep)


# ----------------------------------------------------------------------
# Main Script Execution
# ----------------------------------------------------------------------


def parse_args():
    p = argparse.ArgumentParser(
        description="Download TLS certificates from a list of domains."
    )
    p.add_argument(
        "input",
        nargs="?",
        default="domains.txt",
        help="Input file with domains (one per line)",
    )
    p.add_argument(
        "-c",
        "--concurrency",
        type=int,
        default=5,
        help="Number of concurrent workers",
    )
    p.add_argument(
        "-t",
        "--timeout",
        type=int,
        default=10,
        help="Timeout in seconds for each connection",
    )
    p.add_argument(
        "-o",
        "--output-dir",
        default=".",
        help="Directory to write .crt files",
    )
    p.add_argument(
        "--backend",
        choices=("auto", "pyopenssl", "ssl"),
        default="auto",
        help="Backend to use for TLS retrieval: 'pyopenssl' for full chain, 'ssl' for builtin leaf-only, 'auto' picks pyopenssl if available",
    )
    p.add_argument(
        "--retries",
        type=int,
        default=2,
        help="Number of retries on transient failures (default: 2)",
    )
    p.add_argument(
        "--backoff-factor",
        type=float,
        default=0.5,
        help="Base backoff factor in seconds for exponential backoff (default: 0.5)",
    )
    p.add_argument(
        "--circuit-failures",
        type=int,
        default=3,
        help="Number of consecutive failures to trip the circuit (default: 3)",
    )
    p.add_argument(
        "--circuit-cooldown",
        type=int,
        default=60,
        help="Cooldown in seconds for an open circuit (default: 60)",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    p.add_argument(
        "--log-file",
        default=None,
        help="Path to a log file to append logs to (optional)",
    )
    return p.parse_args()


def main():
    args = parse_args()

    # Configure logging: console + optional file (append)
    level = logging.DEBUG if args.verbose else logging.INFO
    formatter = logging.Formatter("%(asctime)s %(levelname)s: %(message)s")

    root = logging.getLogger()
    root.setLevel(level)
    # remove any existing handlers
    for h in list(root.handlers):
        root.removeHandler(h)

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    console_handler.setFormatter(formatter)
    root.addHandler(console_handler)

    if args.log_file:
        try:
            file_handler = logging.FileHandler(
                args.log_file, mode="a", encoding="utf-8"
            )
            file_handler.setLevel(level)
            file_handler.setFormatter(formatter)
            root.addHandler(file_handler)
            logger.debug("Logging additionally appended to file: %s", args.log_file)
        except Exception as e:
            # If file handler fails, continue with console logging only
            logger.error(
                "Failed to open log file '%s' for appending: %s", args.log_file, e
            )

    try:
        with open(args.input, "r") as f:
            domains = [
                line.strip()
                for line in f
                if line.strip() and not line.strip().startswith("#")
            ]
    except FileNotFoundError:
        logger.error("Input file '%s' not found.", args.input)
        sys.exit(1)

    if not domains:
        logger.error("The input file '%s' contains no valid domains.", args.input)
        sys.exit(1)

    logger.info(
        "Starting certificate download for %d domains (concurrency=%d, timeout=%ds, backend=%s)",
        len(domains),
        args.concurrency,
        args.timeout,
        args.backend,
    )

    # Use ThreadPoolExecutor for I/O-bound work
    # Attach circuit breaker settings to the wrapper so it can access defaults
    download_with_retries.circuit_failures = args.circuit_failures
    download_with_retries.circuit_cooldown = args.circuit_cooldown

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futures = {
            ex.submit(
                download_with_retries,
                d,
                args.timeout,
                args.output_dir,
                args.backend,
                args.retries,
                args.backoff_factor,
            ): d
            for d in domains
        }

        for fut in concurrent.futures.as_completed(futures):
            domain = futures[fut]
            try:
                fut.result()
            except Exception:
                logger.error("[%s] Task failed. See previous logs for details.", domain)

    logger.info("Processing complete.")


if __name__ == "__main__":
    main()
