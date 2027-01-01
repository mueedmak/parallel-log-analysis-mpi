
#include <mpi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

// tuneable constants 
#define MAX_LINE_LEN     1024   // max bytes in one CSV row            
#define MAX_IP_LEN         64    // max length of an IP string          
#define MAX_SUSPICIOUS    500    // max different suspicious IPs per process
#define MAX_TOTAL_IPS    4000    // max IPs collected at master          

// column indices (0-based) 
#define COL_ATTACK_CAT   2
#define COL_SRC_IP       5

// attack-type identifiers 
#define ATTACK_NONE   0
#define ATTACK_BACK   1   // Backdoor         
#define ATTACK_DOS    2    // DoS              
#define ATTACK_RECON  3    // Reconnaissance   

 // 
 //  UTILITY: case-insensitive substring search
 //  
static int str_contains_ci(const char *haystack, const char *needle)
{
    char h[256], n[256];
    int i;
    strncpy(h, haystack, sizeof(h)-1); h[sizeof(h)-1] = '\0';
    strncpy(n, needle,   sizeof(n)-1); n[sizeof(n)-1] = '\0';
    for (i = 0; h[i]; i++) h[i] = (char)tolower((unsigned char)h[i]);
    for (i = 0; n[i]; i++) n[i] = (char)tolower((unsigned char)n[i]);
    return strstr(h, n) != NULL;
}

 /* ══════════════════════════════════════════════════════════════
  UTILITY: extract the Nth comma-separated field from a line
  Returns 1 on success, 0 if field index out of range.
  Handles simple quoting (no embedded newlines).
 ═══════════════════════════════════════════════════════════   */
static int get_field(const char *line, int field_index, char *out, int out_sz)
{
    int current = 0, i = 0, j = 0;
    int in_quote = 0;
    char c;

    out[0] = '\0';
    while ((c = line[i]) != '\0') {
        if (c == '"') { in_quote = !in_quote; i++; continue; }
        if (c == ',' && !in_quote) {
            if (current == field_index) { out[j] = '\0'; return 1; }
            current++; j = 0; i++; continue;
        }
        if (current == field_index && j < out_sz - 1)
            out[j++] = c;
        i++;
    }
     // last field (no trailing comma)   
    if (current == field_index) { out[j] = '\0'; return 1; }
    return 0;
}

 
 //  UTILITY: classify a CSV line into an attack type
   
static int classify_line(const char *line)
{
    char cat[128];
    if (!get_field(line, COL_ATTACK_CAT, cat, sizeof(cat))) return ATTACK_NONE;

    if (str_contains_ci(cat, "backdoor"))      return ATTACK_BACK;
    if (str_contains_ci(cat, "dos"))           return ATTACK_DOS;
    if (str_contains_ci(cat, "reconnaissance"))return ATTACK_RECON;
    return ATTACK_NONE;
}

  // UTILITY: simple additive checksum of a string
    
static unsigned long checksum_line(const char *line)
{
    unsigned long s = 0;
    while (*line) s += (unsigned char)(*line++);
    return s;
}

  // SERIAL BASELINE  (run by rank 0 before the parallel phase)
 
typedef struct {
    long lines, back, dos, recon;
    unsigned long checksum;
    double seconds;
} Totals;

static int run_serial(const char *path, Totals *out)
{
    FILE *fp = fopen(path, "r");
    if (!fp) { fprintf(stderr, "ERROR: Cannot open %s\n", path); return 0; }

    char line[MAX_LINE_LEN];
    long lines = 0, back = 0, dos = 0, recon = 0;
    unsigned long sum = 0;
    int first = 1;

    double t0 = MPI_Wtime();
    while (fgets(line, sizeof(line), fp)) {
        if (first) { first = 0; continue; }    // skip header   
        line[strcspn(line, "\r\n")] = '\0';
        lines++;
        sum += checksum_line(line);
        int t = classify_line(line);
        if (t == ATTACK_BACK)  back++;
        if (t == ATTACK_DOS)   dos++;
        if (t == ATTACK_RECON) recon++;
    }
    double t1 = MPI_Wtime();
    fclose(fp);

    printf("\n============================================================\n");
    printf("  SERIAL BASELINE RESULTS\n");
    printf("============================================================\n");
    printf("  Backdoor       : %ld\n", back);
    printf("  DoS            : %ld\n", dos);
    printf("  Reconnaissance : %ld\n", recon);
    printf("  Time           : %.4f seconds\n", t1 - t0);
    printf("============================================================\n\n");

    *out = (Totals){ lines, back, dos, recon, sum, t1 - t0 };
    return 1;
}

 
 // MAIN

int main(int argc, char **argv)
{
    MPI_Init(&argc, &argv);

    int rank, size;
    MPI_Comm_rank(MPI_COMM_WORLD, &rank);
    MPI_Comm_size(MPI_COMM_WORLD, &size);

    if (argc != 2) {
        if (rank == 0) fprintf(stderr, "Usage: mpirun -np <N> ./log_analysis <UNSW-NB15_GT.csv>\n");
        MPI_Finalize();
        return 1;
    }
    const char *filepath = argv[1];

    // Step 0: Serial baseline (rank 0 only) 
    Totals serial = {0};
    if (rank == 0) {
        printf("\nRunning serial baseline first...\n");
        if (!run_serial(filepath, &serial)) MPI_Abort(MPI_COMM_WORLD, 1);
        printf("Now starting parallel analysis with %d process(es)...\n\n", size);
    }
    MPI_Barrier(MPI_COMM_WORLD);    // ensure serial output finishes first   

        //Step 1: Master reads the file and counts total lines
          
    int total_lines = 0;           // data lines (excluding header)   
    char **all_lines = NULL;       // array of all data lines         

    double parallel_start = MPI_Wtime();

    if (rank == 0) {
        FILE *fp = fopen(filepath, "r");
        if (!fp) {
            fprintf(stderr, "ERROR: Cannot open %s\n", filepath);
            MPI_Abort(MPI_COMM_WORLD, 1);
        }

         // first pass: count lines   
        char line[MAX_LINE_LEN];
        int first = 1;
        while (fgets(line, sizeof(line), fp)) {
            if (first) { first = 0; continue; }    // skip header   
            total_lines++;
        }
        rewind(fp);

         // allocate pointer array   
        all_lines = (char **)malloc(total_lines * sizeof(char *));
        if (!all_lines) { fprintf(stderr, "malloc failed\n"); MPI_Abort(MPI_COMM_WORLD,1); }

         // second pass: store lines   
        first = 1;
        int idx = 0;
        while (fgets(line, sizeof(line), fp) && idx < total_lines) {
            if (first) { first = 0; continue; }
             // strip trailing newline   
            line[strcspn(line, "\r\n")] = '\0';
            all_lines[idx] = (char *)malloc(strlen(line) + 1);
            strcpy(all_lines[idx], line);
            idx++;
        }
        fclose(fp);
        printf("[Master] Total data lines read: %d\n", total_lines);
    }

        //Step 2: Broadcast total_lines so every rank knows chunk sizes
          
    MPI_Bcast(&total_lines, 1, MPI_INT, 0, MPI_COMM_WORLD);

        //Step 3: MPI_Scatter — distribute line counts
       //We use a flat buffer approach:
       //  - pack all lines into one big char buffer on master
       //  - each line is padded to MAX_LINE_LEN bytes
       //  - MPI_Scatter sends equal slices to each rank
          
    int base        = total_lines / size;
    int remainder   = total_lines % size;

     // sendcounts[i] = number of lines for rank i   
    int *sendcounts = (int *)malloc(size * sizeof(int));
    int *displs     = (int *)malloc(size * sizeof(int));
    for (int i = 0; i < size; i++) {
        sendcounts[i] = (i < remainder) ? base + 1 : base;
    }
    displs[0] = 0;
    for (int i = 1; i < size; i++)
        displs[i] = displs[i-1] + sendcounts[i-1];

    int my_count = sendcounts[rank];    // lines this rank will process   

     // Build flat send buffer on master (each slot = MAX_LINE_LEN bytes)   
    char *send_buf = NULL;
    if (rank == 0) {
        send_buf = (char *)calloc(total_lines, MAX_LINE_LEN);
        if (!send_buf) { fprintf(stderr, "calloc failed\n"); MPI_Abort(MPI_COMM_WORLD,1); }
        for (int i = 0; i < total_lines; i++)
            strncpy(send_buf + i * MAX_LINE_LEN, all_lines[i], MAX_LINE_LEN - 1);
    }

     // Each rank receives its chunk   
    char *recv_buf = (char *)calloc(my_count, MAX_LINE_LEN);
    if (!recv_buf) { fprintf(stderr, "calloc recv failed\n"); MPI_Abort(MPI_COMM_WORLD,1); }

     // Convert line counts to byte counts for Scatterv   
    int *send_bytes = (int *)malloc(size * sizeof(int));
    int *disp_bytes = (int *)malloc(size * sizeof(int));
    for (int i = 0; i < size; i++) {
        send_bytes[i] = sendcounts[i] * MAX_LINE_LEN;
        disp_bytes[i] = displs[i]     * MAX_LINE_LEN;
    }

    // MPI_Scatterv: distribute lines 
    MPI_Scatterv(send_buf,  send_bytes, disp_bytes, MPI_CHAR,
                 recv_buf,  my_count * MAX_LINE_LEN, MPI_CHAR,
                 0, MPI_COMM_WORLD);

    printf("[Rank %d] Received %d lines to analyze\n", rank, my_count);

        //Step 4: Each rank scans its chunk
          
    long local_back  = 0, local_dos = 0, local_recon = 0;
    unsigned long local_checksum = 0;

     // IP tracking   
    char local_ips[MAX_SUSPICIOUS][MAX_IP_LEN];
    int  local_ip_count = 0;

    for (int i = 0; i < my_count; i++) {
        char *line = recv_buf + i * MAX_LINE_LEN;
        if (strlen(line) < 3) continue;

         // classify   
        int type = classify_line(line);

        if (type == ATTACK_BACK)  local_back++;
        if (type == ATTACK_DOS)   local_dos++;
        if (type == ATTACK_RECON) local_recon++;

         // collect suspicious IPs   
        if (type != ATTACK_NONE && local_ip_count < MAX_SUSPICIOUS) {
            char ip[MAX_IP_LEN];
            if (get_field(line, COL_SRC_IP, ip, sizeof(ip)) && strlen(ip) > 2) {
                int seen = 0;
                for (int k = 0; k < local_ip_count && !seen; k++)
                    seen = strcmp(local_ips[k], ip) == 0;
                if (!seen)
                    snprintf(local_ips[local_ip_count++], MAX_IP_LEN, "%s", ip);
            }
        }

         // checksum contribution   
        local_checksum += checksum_line(line);
    }

    if (local_ip_count == MAX_SUSPICIOUS)
        printf("[Rank %d] WARNING: IP list is full, some addresses may be missing\n", rank);
    printf("[Rank %d] Local findings — Backdoor:%ld  DoS:%ld  Recon:%ld\n",
           rank, local_back, local_dos, local_recon);

        //Step 5: MPI_Reduce — aggregate attack counts to master
          
    long global_back = 0, global_dos = 0, global_recon = 0;

    MPI_Reduce(&local_back,  &global_back,  1, MPI_LONG, MPI_SUM, 0, MPI_COMM_WORLD);
    MPI_Reduce(&local_dos,   &global_dos,   1, MPI_LONG, MPI_SUM, 0, MPI_COMM_WORLD);
    MPI_Reduce(&local_recon, &global_recon, 1, MPI_LONG, MPI_SUM, 0, MPI_COMM_WORLD);

        //Step 6: MPI_Reduce — aggregate checksums (Q2 validation)
          
    unsigned long global_checksum = 0;
    MPI_Reduce(&local_checksum, &global_checksum, 1,
               MPI_UNSIGNED_LONG, MPI_SUM, 0, MPI_COMM_WORLD);

        //Step 7: MPI_Allreduce — detect distributed attacks (Q2)
       //Each rank checks if its local counts overlap with others.
       //We sum counts across ALL ranks so every rank knows totals.
          
    long all_back = 0, all_dos = 0, all_recon = 0;
    MPI_Allreduce(&local_back,  &all_back,  1, MPI_LONG, MPI_SUM, MPI_COMM_WORLD);
    MPI_Allreduce(&local_dos,   &all_dos,   1, MPI_LONG, MPI_SUM, MPI_COMM_WORLD);
    MPI_Allreduce(&local_recon, &all_recon, 1, MPI_LONG, MPI_SUM, MPI_COMM_WORLD);

     // Every rank can now independently flag distributed threats   
    if (all_dos > 1000)
        printf("[Rank %d] ⚠ DISTRIBUTED DoS ALERT: %ld total DoS events detected!\n",
               rank, all_dos);
    if (all_recon > 500)
        printf("[Rank %d] ⚠ DISTRIBUTED RECON ALERT: %ld recon events across all segments!\n",
               rank, all_recon);

        //Step 8: MPI_Gather — collect suspicious IPs to master (Q2)
          

     // First: tell master how many IPs each rank found   
    int *all_ip_counts = NULL;
    if (rank == 0) all_ip_counts = (int *)malloc(size * sizeof(int));
    MPI_Gather(&local_ip_count, 1, MPI_INT,
               all_ip_counts,   1, MPI_INT, 0, MPI_COMM_WORLD);

     // Flatten local IPs into a single buffer   
    char *local_ip_buf = (char *)calloc(MAX_SUSPICIOUS, MAX_IP_LEN);
    for (int i = 0; i < local_ip_count; i++)
        strncpy(local_ip_buf + i * MAX_IP_LEN, local_ips[i], MAX_IP_LEN - 1);

     // Build recv counts/displacements for master   
    int *ip_recv_counts = NULL, *ip_recv_displs = NULL;
    char *all_ip_buf = NULL;
    int total_ips_received = 0;

    if (rank == 0) {
        ip_recv_counts = (int *)malloc(size * sizeof(int));
        ip_recv_displs = (int *)malloc(size * sizeof(int));
        ip_recv_displs[0] = 0;
        for (int i = 0; i < size; i++) {
            ip_recv_counts[i] = all_ip_counts[i] * MAX_IP_LEN;
            total_ips_received += all_ip_counts[i];
            if (i > 0) ip_recv_displs[i] = ip_recv_displs[i-1] + ip_recv_counts[i-1];
        }
        all_ip_buf = (char *)calloc(total_ips_received + 1, MAX_IP_LEN);
    }

    // MPI_Gatherv: collect all IPs 
    MPI_Gatherv(local_ip_buf,  local_ip_count * MAX_IP_LEN, MPI_CHAR,
                all_ip_buf,    ip_recv_counts, ip_recv_displs, MPI_CHAR,
                0, MPI_COMM_WORLD);

        //Step 9: Master deduplicates IPs, then MPI_Bcast result
          
    static char final_ips[MAX_TOTAL_IPS][MAX_IP_LEN];
    int  final_ip_count = 0;

    if (rank == 0) {
         // Deduplicate   
        for (int i = 0; i < total_ips_received; i++) {
            char *candidate = all_ip_buf + i * MAX_IP_LEN;
            if (strlen(candidate) < 2) continue;
            int found = 0;
            for (int j = 0; j < final_ip_count; j++) {
                if (strcmp(final_ips[j], candidate) == 0) { found = 1; break; }
            }
            if (!found && final_ip_count < MAX_TOTAL_IPS)
                snprintf(final_ips[final_ip_count++], MAX_IP_LEN, "%s", candidate);
        }
        printf("\n[Master] Unique suspicious IPs after deduplication: %d\n", final_ip_count);
    }

     // Broadcast final IP count and list to all ranks   
    MPI_Bcast(&final_ip_count, 1, MPI_INT, 0, MPI_COMM_WORLD);
    MPI_Bcast(final_ips, MAX_TOTAL_IPS * MAX_IP_LEN, MPI_CHAR, 0, MPI_COMM_WORLD);

    printf("[Rank %d] Received broadcast: %d unique suspicious IPs\n",
           rank, final_ip_count);

        //Step 10: Timing & final report (master only)
          
    double parallel_end = MPI_Wtime();
    int valid = 1;

    if (rank == 0) {
        double parallel_time = parallel_end - parallel_start;

        printf("\n============================================================\n");
        printf("  PARALLEL ANALYSIS RESULTS (%d process(es))\n", size);
        printf("============================================================\n");
        printf("  Total lines processed : %d\n",   total_lines);
        printf("  Backdoor events       : %ld\n",  global_back);
        printf("  DoS events            : %ld\n",  global_dos);
        printf("  Reconnaissance events : %ld\n",  global_recon);
        printf("  Total attacks found   : %ld\n",
               global_back + global_dos + global_recon);
        printf("------------------------------------------------------------\n");
        printf("  Global checksum       : %lu\n",  global_checksum);
        printf("  Unique suspicious IPs : %d\n",   final_ip_count);
        printf("  Parallel time         : %.4f seconds\n", parallel_time);
        printf("============================================================\n");

         // Show first 10 suspicious IPs as sample   
        printf("\n  Sample suspicious IPs (first 10):\n");
        int show = (final_ip_count < 10) ? final_ip_count : 10;
        for (int i = 0; i < show; i++)
            printf("    [%d] %s\n", i+1, final_ips[i]);
        printf("\n");

         // Compare every total with the serial run over the same file   
        valid = total_lines == serial.lines && global_back == serial.back &&
                global_dos == serial.dos && global_recon == serial.recon &&
                global_checksum == serial.checksum;
        printf("[Validation] Parallel totals and checksum %s the serial run.\n",
               valid ? "MATCH" : "DO NOT MATCH");
        printf("[Timing] serial / parallel = %.2f\n\n", serial.seconds / parallel_time);
    }

        //Cleanup
          
    if (rank == 0) {
        for (int i = 0; i < total_lines; i++) free(all_lines[i]);
        free(all_lines);
        free(send_buf);
        free(all_ip_counts);
        free(ip_recv_counts);
        free(ip_recv_displs);
        free(all_ip_buf);
    }
    free(recv_buf);
    free(local_ip_buf);
    free(sendcounts);
    free(displs);
    free(send_bytes);
    free(disp_bytes);

    MPI_Finalize();
    return valid ? 0 : 2;
}
