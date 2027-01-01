# Parallel Log Analysis with MPI

A C program that splits a network attack log between several processes, counts three attack types, and lists the source addresses behind them. It runs the same job on one process first, then checks that both answers match.

Made for the Parallel and Distributed Computing course at FAST-NUCES Islamabad, using the [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) ground truth file.

## How it works

1. Process 0 reads the file and sends each process an equal share of the rows (`MPI_Scatterv`).
2. Each process counts Backdoor, DoS and Reconnaissance rows and collects source IPs.
3. The counts and a checksum are added up (`MPI_Reduce`, `MPI_Allreduce`).
4. Process 0 merges the IP lists and removes repeats (`MPI_Gatherv`), then shares the result (`MPI_Bcast`).
5. Totals and checksum are compared with the one-process run. The program exits with an error if they differ.

## Run it

On Ubuntu:

```bash
sudo apt install openmpi-bin libopenmpi-dev make
git clone https://github.com/mueedmak/parallel-log-analysis-mpi.git
cd parallel-log-analysis-mpi
make
python3 make_sample.py sample.csv 400000
mpirun -np 4 ./log_analysis sample.csv
```

`make_sample.py` writes made-up rows in the same layout, so you can try it without the dataset. For real data, download `NUSW-NB15_GT.csv` from UNSW and pass its path instead. If your machine has fewer than four cores, add `--oversubscribe`.

## Sample output

From the [GitHub test run](../../actions), with 400,000 made-up rows and 4 processes:

```text
  Total lines processed : 400000
  Backdoor events       : 7966
  DoS events            : 39910
  Reconnaissance events : 31890
  Total attacks found   : 79766
  Global checksum       : 2566134775
  Unique suspicious IPs : 4

[Validation] Parallel totals and checksum MATCH the serial run.
[Timing] serial / parallel = 0.22
```

## The parallel version is slower here, and why

In that run, one process took 0.12 s and four took 0.56 s. Counting words in a row is very quick, so most of the time goes on reading the file in process 0 and copying rows to the others. Each row is also padded to 1,024 bytes before it is sent.

Splitting the work pays off when each row needs more work, or when each process reads its own part of the file (`MPI_File_read_at`). That would be the next change to make.

## Limits

- It counts the labels already in the dataset. It does not detect attacks in raw traffic.
- The whole file has to fit in process 0's memory.

## Team

Abdul Mueed Malik and Syed Inshal.
