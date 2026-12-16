# `rc-x509-test-client-harness` Benchmarks

End-to-end benchmarks of the client library, driven through the test harness.

## Running

The test harness configures the client with testing roots, which in release
builds requires the `_danger` feature:

```shellsession
% cargo bench -p rc-x509-test-client-harness --features _danger
```

Running without this feature skips these benchmarks.
