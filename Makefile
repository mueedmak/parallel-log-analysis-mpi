CC = mpicc
CFLAGS = -std=c11 -O2 -Wall -Wextra

log_analysis: log_analysis.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f log_analysis

.PHONY: clean
