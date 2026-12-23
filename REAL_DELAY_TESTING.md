# Real Delay Measurement

JAVIDSUB reports measured timing for each subscription source during a normal run.
The measurement uses Python's monotonic `time.perf_counter_ns()` clock; it is not
a configured sleep or a simulated latency value.

Each successful source reports:

- **Total delay**: request, response-body download, and local decoding.
- **TTFB**: Requests' elapsed time until response headers are received.
- **Download/request**: elapsed time for the HTTP request including response-body retrieval.
- **Decode**: local subscription text decoding time.
- **Bytes**: downloaded response-body size.

## Run the integration tests

```bash
python -m pip install requests
python -m unittest discover -s tests -v
```

The integration test starts a local HTTP server that intentionally waits before
responding. The test then measures the actual HTTP round trip through Requests
and verifies that the observed delay includes the server wait. No external
subscription URL or secret is needed for the test.

To collect live measurements for configured sources, run the existing workflow
or execute `python process.py` with `MY_SUBS_LIST` set. Measurements from live
providers naturally vary with network path, server load, DNS, TLS, and response size.
