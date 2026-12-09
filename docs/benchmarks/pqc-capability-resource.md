# PQC capability probe resource measurement

This is a live measurement from ci17; resource use does not prove that a provider, KAT, PKCS#11 token, or CEX/EP11 mechanism is available.
- Captured: 2026-12-09T04:58:55Z
- Host: linuxone
- Architecture: s390x
- Kernel: 5.15.0-56-generic
- Go: go version go1.23.2 linux/s390x
- Command: `go run ./cmd/pqc-capability`

## /usr/bin/time -v

```text
	Command being timed: "go run ./cmd/pqc-capability"
	User time (seconds): 0.08
	System time (seconds): 0.03
	Percent of CPU this job got: 41%
	Elapsed (wall clock) time (h:mm:ss or m:ss): 0:00.27
	Average shared text size (kbytes): 0
	Average unshared data size (kbytes): 0
	Average stack size (kbytes): 0
	Average total size (kbytes): 0
	Maximum resident set size (kbytes): 51004
	Average resident set size (kbytes): 0
	Major (requiring I/O) page faults: 504
	Minor (reclaiming a frame) page faults: 13691
	Voluntary context switches: 2465
	Involuntary context switches: 1372
	Swaps: 0
	File system inputs: 408
	File system outputs: 4008
	Socket messages sent: 0
	Socket messages received: 0
	Signals delivered: 0
	Page size (bytes): 4096
	Exit status: 0
```

## Capability output

```json
{
  "schema_version": "pqc-capability/v1",
  "host": "linuxone",
  "arch": "s390x",
  "openssl": "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)",
  "providers": [
    {
      "name": "OpenSSL Default Provider",
      "version": "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)",
      "active": true
    }
  ],
  "interfaces": [
    {
      "name": "CEX/AP",
      "state": "advertised"
    },
    {
      "name": "openCryptoki/PKCS#11",
      "state": "unavailable"
    }
  ]
}
```
