# cache-trace-check

Offline recheck of synthetic multi-hop HTTP cache traces and stated decisions.

[![Checks](https://github.com/bde-labs/cache-trace-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/cache-trace-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own file
uvx --from git+https://github.com/bde-labs/cache-trace-check cache-trace-check path/to/trace.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/cache-trace-check
cache-trace-check path/to/trace.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/cache-trace-check.git && cd cache-trace-check
python3 -B -m cache_trace_check samples/clean_cloudflare.json
```

The bundled sample exits 0:

```
files: 1, errors: 0, warnings: 0
```

An offline recheck of made-up multi-hop HTTP cache traces. One origin response passes through several caches (for example a Cloudflare edge, another CDN, a shared proxy and a browser). Every timestamp is a fixed integer in the file, so there is no wall clock and no network. For each hop and each event the tool recomputes the decision the hop says it made and reports where the stated values differ. It is a teaching and regression aid on made-up data, not a CDN or caching product and not advice.

## Run

    python3 -B -m cache_trace_check FILE...
    bash check

Output is one line per finding, `FILE: HOP@NOW CHECK-ID SEVERITY: message`, then `files: F, errors: X, warnings: W`. Exit 0 when no finding is an error, 1 when any is, 2 for bad input or usage (invalid JSON, a non-integer time, an unknown policy value, an unknown key). Any argument starting with `--`, an empty argument or no file also exits 2.

## Checks

1. `target-list` (RFC 9213 2.1 and 2.2): the first field on the hop's `target_list` that is a valid, non-empty Structured Field Dictionary governs; `Cache-Control` and `Expires` are then ignored. When none qualifies, `Cache-Control` governs (reported as `Cache-Control`, even when only `Expires` is present). A stated `governing_field` is compared without regard to case.
2. `freshness-lifetime` (RFC 9111 4.2.1 and 5.3): `s-maxage` on a shared hop, then `max-age`, then `Expires` minus `Date` (only when `Cache-Control` governs). An invalid value, a repeated directive under `duplicate_directive: stale`, an invalid `Expires` or `Expires: 0` counts as 0 and never falls through to the next rule. A decimal or string `max-age` in a targeted field is a `warn` and counts as 0. With no explicit expiration, freshness is not computed (`info: heuristic`, expected `freshness_lifetime` null) unless `policy.heuristic_fraction` is set; then it is that fraction of the seconds from `Last-Modified` to `Date`, only for statuses 200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414 and 501.
3. `current-age` (RFC 9111 4.2.3): apparent = max(0, response_time - date); corrected = age_header_in + (response_time - request_time); the initial age is the larger of the two (`conservative`) or the corrected one (`corrected`); current = initial + (now - response_time). `current_age` and `age_out` must both equal it. A wrong stated value that equals the Age-header-only shortcut or the apparent-only shortcut gets an `info`.
4. `store-and-serve` (RFC 9111 3, 3.5, 4.2.4 and 5.2.2; RFC 5861): storage requires a final status code (200–599) that is either heuristically cacheable (200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501) or explicitly authorized (`public`, `private` on a private hop, `max-age`, `s-maxage` on a shared hop, or `Expires` when `Cache-Control` governs). Not stored for `no-store`, for unqualified `private` on a shared hop, or for `Authorization` on a shared hop without `public`, `s-maxage` or `must-revalidate`. `Vary: *` is `not_reusable`; unqualified `no-cache` is `must_validate`. Fresh when lifetime is greater than current age. Otherwise `stale_while_revalidate` or `stale_if_error` (only for errors 500, 502, 503 and 504, and tried first) inside its window, unless `must-revalidate`, `proxy-revalidate` (shared) or `s-maxage` (shared, with `smaxage_vs_stale: forbid`) forbids it; else `must_validate`. A shared hop with both `s-maxage` and `stale-while-revalidate` gets a `warn`. A `Warning` header is only an `info` (obsolete, RFC 9111 5.5).

## Policy inputs

The RFCs leave these open, so every trace declares them: `initial_age` (`conservative` or `corrected`), `duplicate_directive` (`first` or `stale`), `window_boundary` (`exclusive` or `inclusive`), `smaxage_vs_stale` (`forbid` or `allow`) and `heuristic_fraction` (null or a decimal string such as `0.1`).

## Limits

Standard library only, with its own small Structured Field Dictionary parser (inner lists, byte sequences and parameters' values are not modelled; a field using an inner list is invalid). Not modelled: vendor behavior beyond Cloudflare's documented four-header example, request directives such as `max-stale`, conditional revalidation, cache keys beyond `Vary: *`, and `Cache-Status`. For linting one message, use httplint (MIT); this tool does not copy it, `http-cache-semantics` or `hishel`.

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/cache-trace-check/issues) or start a [discussion](https://github.com/bde-labs/cache-trace-check/discussions). Run `bash check` from the repository root to verify all tests offline.
