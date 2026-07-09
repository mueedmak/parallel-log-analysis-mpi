# Parallel Log Analysis using MPI

A high-performance parallel log analysis system developed in C using the Message Passing Interface (MPI) to efficiently detect malicious activities from large cybersecurity log datasets. The project utilizes the UNSW-NB15 dataset and demonstrates distributed log processing, attack detection, collective MPI communication, and performance evaluation between serial and parallel implementations.

---

## Overview

Modern enterprise systems generate massive volumes of security logs that are difficult to analyze sequentially. This project accelerates cybersecurity log analysis by distributing the workload across multiple MPI processes. Each process analyzes a portion of the dataset independently before combining results to detect distributed attacks and generate a comprehensive security report.

The implementation showcases practical applications of High Performance Computing (HPC) in cybersecurity by leveraging collective MPI operations for scalable log analysis.

---

## Features

- Parallel log analysis using MPI
- Serial implementation for performance comparison
- Detection of Backdoor attacks
- Detection of Denial-of-Service (DoS) attacks
- Detection of Reconnaissance attacks
- Distributed attack detection across multiple processes
- Suspicious IP address extraction
- Duplicate IP removal
- Checksum validation for processed log segments
- Performance benchmarking using MPI timers
- CSV parsing without external libraries

---

## Technologies Used

- C
- MPI (Message Passing Interface)
- OpenMPI / MPICH
- High Performance Computing (HPC)
- Parallel Computing
- Cybersecurity
- CSV Processing

---

## Dataset

The project uses the **UNSW-NB15** cybersecurity dataset, which contains modern network traffic with both normal and malicious activities.

Dataset:
https://research.unsw.edu.au/projects/unsw-nb15-dataset

Attack categories analyzed include:

- Backdoor
- DoS
- Reconnaissance

---

## MPI Concepts Implemented

The project demonstrates several MPI collective communication techniques:

| MPI Function | Purpose |
|--------------|---------|
| MPI_Init | Initialize MPI environment |
| MPI_Comm_rank | Get process rank |
| MPI_Comm_size | Get total processes |
| MPI_Bcast | Broadcast global information |
| MPI_Scatterv | Distribute dataset chunks |
| MPI_Gather | Collect local statistics |
| MPI_Gatherv | Collect suspicious IP addresses |
| MPI_Reduce | Aggregate attack counts and checksums |
| MPI_Allreduce | Detect distributed attacks |
| MPI_Barrier | Synchronize processes |
| MPI_Wtime | Performance measurement |
| MPI_Finalize | Terminate MPI environment |

---

## Project Workflow

1. Execute a serial baseline analysis.
2. Read the UNSW-NB15 dataset.
3. Divide the dataset among MPI processes.
4. Each process scans its assigned records.
5. Detect malicious activities locally.
6. Calculate local checksum.
7. Aggregate attack counts using MPI_Reduce.
8. Detect distributed attacks using MPI_Allreduce.
9. Gather suspicious IP addresses.
10. Remove duplicate IPs.
11. Broadcast the final suspicious IP list.
12. Display execution statistics and performance results.

---

## Attack Detection

The analyzer identifies three major attack categories:

### Backdoor
Detects malicious backdoor activity that allows unauthorized system access.

### Denial of Service (DoS)
Detects attacks intended to overwhelm network services and deny legitimate access.

### Reconnaissance
Detects scanning and information-gathering activities performed before launching attacks.

---

## Performance Analysis

The project compares:

- Serial execution time
- Parallel execution time
- Speedup achieved using MPI
- Distributed processing efficiency
- Communication overhead

Performance measurements are obtained using `MPI_Wtime()`.

---

## Output

The application reports:

- Total processed log entries
- Number of Backdoor attacks
- Number of DoS attacks
- Number of Reconnaissance attacks
- Total malicious events detected
- Global checksum validation
- Number of suspicious IP addresses
- Sample suspicious IPs
- Distributed attack alerts
- Serial execution time
- Parallel execution time

---

## Project Structure

```
.
├── i221622_i227439_Project.c
└── README.md
```

---

## Compilation

Compile using:

```bash
mpicc i221622_i227439_Project.c -o log_analyzer
```

---

## Execution

Linux

```bash
mpirun -np 4 ./log_analyzer
```

Windows

```bash
mpiexec -n 4 log_analyzer.exe
```

Using a custom dataset

```bash
mpirun -np 4 ./log_analyzer dataset.csv
```

---

## Learning Outcomes

- Parallel programming with MPI
- Distributed data processing
- Collective communication techniques
- High Performance Computing concepts
- Cybersecurity log analysis
- Distributed attack detection
- Performance benchmarking
- Scalable software design

---

## Future Improvements

- Support additional attack categories
- Real-time log monitoring
- Dynamic workload balancing
- Multi-file parallel processing
- Graphical dashboard
- Distributed storage support
- Advanced anomaly detection using Machine Learning

---

## Author

**Abdul Mueed Malik**

BS Cyber Security

FAST – National University of Computer and Emerging Sciences

Islamabad Campus

---

## License

This project was developed for educational purposes as part of the **Parallel and Distributed Computing (PDC)** course.
