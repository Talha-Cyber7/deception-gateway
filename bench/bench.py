"""Measure the latency the gateway adds per MCP request (p50 / p95 / p99).

Run the demo upstream and the gateway first, then:
    python bench/bench.py --direct http://localhost:3000/mcp --gateway http://localhost:8090/mcp -n 1000

Sends identical MCP 2026-07-28 tools/call requests (sequentially, keep-alive) to both and
reports the difference. Numbers depend on the machine; measure on yours.
"""
import argparse
import statistics
import time

import httpx

META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "bench", "version": "1"}}
HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
           "Mcp-Method": "tools/call", "Mcp-Name": "get_order", "Authorization": "Bearer bench-user"}


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1)))]


def measure(url: str, n: int, warmup: int) -> list[float]:
    timings = []
    with httpx.Client(timeout=30) as client:
        for i in range(warmup + n):
            body = {"jsonrpc": "2.0", "id": i, "method": "tools/call",
                    "params": {"name": "get_order", "arguments": {"order_id": "ORD-7731"}, "_meta": META}}
            started = time.perf_counter()
            response = client.post(url, json=body, headers=HEADERS)
            elapsed = time.perf_counter() - started
            response.raise_for_status()
            if i >= warmup:
                timings.append(elapsed * 1000)
    return timings


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--direct", default="http://localhost:3000/mcp")
    parser.add_argument("--gateway", default="http://localhost:8090/mcp")
    parser.add_argument("-n", type=int, default=1000)
    parser.add_argument("--warmup", type=int, default=100)
    args = parser.parse_args()

    direct = measure(args.direct, args.n, args.warmup)
    proxied = measure(args.gateway, args.n, args.warmup)
    print(f"{args.n} sequential tools/call requests each (after {args.warmup} warm-up):\n")
    print(f"{'':10}{'direct':>10}{'gateway':>10}{'added':>10}")
    for label, pct in (("p50", 50), ("p95", 95), ("p99", 99)):
        d, g = percentile(direct, pct), percentile(proxied, pct)
        print(f"{label:10}{d:9.2f}ms{g:9.2f}ms{g - d:9.2f}ms")
    print(f"{'mean':10}{statistics.mean(direct):9.2f}ms{statistics.mean(proxied):9.2f}ms"
          f"{statistics.mean(proxied) - statistics.mean(direct):9.2f}ms")


if __name__ == "__main__":
    main()
