# Fresh Python Memory-Limit Experiment

**Run:** `20260925-140000_Bloodraven_Python_Memory_Limit_Friday`  
**Timestamp:** 2026-09-25T15:28:51  
**Input:** `C:\Users\bloodraven\Desktop\02_Projects\00. My Projects\OpenCode\Rust-CICFlow\datasets\CIC-IDS2017\pcap\Friday-WorkingHours.pcap`  
**Input SHA-256:** `beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0`  

## Result

- Verdict: **job_memory_limit**.
- Configured aggregate job commit limit: **1.500 GiB**.
- Kernel-observed peak job commit: **1.500 GiB**.
- Completion-port messages: `[{'message': 6, 'completion_key': 49374, 'overlapped': 27980}, {'message': 10, 'completion_key': 49374, 'overlapped': 27980}, {'message': 4, 'completion_key': 49374, 'overlapped': 0}]`.
- Supervisor exit sentinel: **193**; target exit code: **193**.
- Elapsed time: **98.940 s**; sampled peak RSS: **615.65 MiB**.
- Diagnostic job I/O counters (not used as evidence): read **0.00 MiB**, write **0.00 MiB**.
- Partial CSV: `C:\Users\bloodraven\Desktop\02_Projects\00. My Projects\OpenCode\Rust-CICFlow\experiments\20260925-140000_Bloodraven_Python_Memory_Limit_Friday\python_friday_memory_limit.csv` (468,118 bytes; **920 completed flow rows**).
- Packet processing started: **True**.

## Interpretation

This is a deterministic externally imposed job-memory failure of the unmodified Python `scripts/pcmeter_driver.py` on the SHA-256-identified full Friday capture. Completed rows in the partial CSV establish that packet processing had started before the supervisor terminated the job. It closes the need for a fresh current-host memory-limit test, but it does **not** reproduce or verify the historical claim that Python naturally exhausted more than 8 GB on this capture.

The authoritative signal is `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT` (message 10), not the target exit code. The supervisor terminates the job with sentinel 193 after Windows reports the aggregate commit limit was hit.

## Reproduction

```powershell
python scripts/run_memory_limit_experiment.py --input "C:\Users\bloodraven\Desktop\02_Projects\00. My Projects\OpenCode\Rust-CICFlow\datasets\CIC-IDS2017\pcap\Friday-WorkingHours.pcap" --memory-limit-mib 1536 --timeout 900
```
