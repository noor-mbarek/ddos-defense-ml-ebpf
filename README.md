# Security Insider Lab I

Code from the Security Insider Lab I course (University of Passau). The labs build
up to a DDoS defense that detects attacks with machine learning and drops the
attacker traffic in the kernel with eBPF/XDP.

- `lab2/` — train a classifier on CIC-IDS-2017 and label live flows as benign or DDoS
- `lab3/` — an XDP program that drops packets from blocked source IPs (Task 5)
- `lab4/` — the two combined into a real-time pipeline (capture → flows → classify → block) with a web dashboard

Each folder has its own README. The eBPF/XDP parts (lab3, lab4) need a Linux host
with a recent kernel; on macOS a small VM works and lab4 ships one. Lab 3 here is
Task 5 only — the rest of that lab was done by my teammate.
