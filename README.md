# Security Insider Lab I

Code from the Security Insider Lab I course (University of Passau). The labs build
up to a DDoS defense that detects attacks with machine learning and drops the
attacker traffic in the kernel with eBPF/XDP.

- `lab2/` — train a classifier on CIC-IDS-2017 and label live flows as benign or DDoS
- `lab3/` — ML classifiers compared (classic + neural nets), and an XDP filter that drops blocked source IPs
- `lab4/` — the two combined into a real-time pipeline (capture → flows → classify → block) with a web dashboard

The labs share work: lab 2's preprocessed data and trained model carry into lab 3,
and lab 4 reuses lab 2's detection pipeline together with lab 3's XDP filter.

Each folder has its own README. The eBPF/XDP parts (lab3, lab4) need a Linux host
with a recent kernel; on macOS a small VM works and lab4 ships one.
