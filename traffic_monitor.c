#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <pthread.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/in_systm.h>
#include <arpa/inet.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <signal.h>

// ==================== Global Structures & Variables ====================
typedef struct {
    char device[64];
    char filter_exp[256];
    bool has_filter;
    bool strict_mode;
    struct in_addr local_ip;
    struct in_addr netmask;
} ProgConfig;

ProgConfig config;
volatile bool keep_running = true;

// Traffic Statistics Structure
typedef struct {
    unsigned long long bytes;
    unsigned long long pkts;
} TrafficRecord;

TrafficRecord inbound_traffic = {0, 0};
TrafficRecord outbound_traffic = {0, 0};
pthread_mutex_t traffic_mutex = PTHREAD_MUTEX_INITIALIZER; // Mutex for thread safety

// Signal Handler for Safely Exiting (Ctrl+C)
void handle_exit_signal(int sig) {
    keep_running = false;
}

// ==================== Packet Processing Module ====================
void packet_handler(u_char *user, const struct pcap_pkthdr *header, const u_char *packet) {
    // 1. Check packet length (Ethernet header 14 bytes + minimum IPv4 header 20 bytes)
    if (header->caplen < 34) {
        return; 
    }

    int direction = -1; // -1: Unknown, 0: Inbound(IN), 1: Outbound(OUT)

    // Parse Ethernet Layer Type
    unsigned short ether_type = (packet[12] << 8) | packet[13];
    if (ether_type != 0x0800) {
        return; // This monitor only processes IPv4 packets
    }

    // Locate IP Header (Ethernet header takes 14 bytes)
    const u_char *ip_hdr = packet + 14;
    struct in_addr src_ip, dst_ip;
    memcpy(&src_ip.s_addr, ip_hdr + 12, 4);  // Source IP offset 12 bytes
    memcpy(&dst_ip.s_addr, ip_hdr + 16, 4);  // Destination IP offset 16 bytes

    // 2. Determine Traffic Direction
    if (!config.has_filter) {
        // [No Filter Mode] Determine by Subnet Mesh
        if ((src_ip.s_addr & config.netmask.s_addr) == (config.local_ip.s_addr & config.netmask.s_addr) &&
            (dst_ip.s_addr & config.netmask.s_addr) != (config.local_ip.s_addr & config.netmask.s_addr)) {
            direction = 1; // Local subnet to WAN -> Outbound
        } else if ((dst_ip.s_addr & config.netmask.s_addr) == (config.local_ip.s_addr & config.netmask.s_addr) &&
                   (src_ip.s_addr & config.netmask.s_addr) != (config.local_ip.s_addr & config.netmask.s_addr)) {
            direction = 0; // WAN to Local subnet -> Inbound
        }
    } else {
        // [Filter Mode] Physical or Link layer logic simulation
        if (direction == -1) {
            if (src_ip.s_addr == config.local_ip.s_addr) {
                direction = 1; 
            } else if (dst_ip.s_addr == config.local_ip.s_addr) {
                direction = 0; 
            }
        }

        if (direction == -1) {
            // Multicast check
            unsigned char first_octet = ip_hdr[12];
            if (first_octet >= 224 && first_octet <= 239) { 
                direction = 0; // Inbound
            }
        }
    }

    // [Fallback Fix] If it's intra-subnet communication (e.g. Host-VM pinging), identify by strict Host IP match
    if (direction == -1) {
        if (src_ip.s_addr == config.local_ip.s_addr) {
            direction = 1; // Outbound from this device
        } else if (dst_ip.s_addr == config.local_ip.s_addr) {
            direction = 0; // Inbound to this device
        }
    }

    // Strict Mode validation
    if (direction == -1) {
        if (config.strict_mode) {
            return; // Drop unknown packet
        } else {
            direction = (src_ip.s_addr > dst_ip.s_addr) ? 1 : 0; // Arbitrary assignment
        }
    }

    // 3. Update Statistics
    pthread_mutex_lock(&traffic_mutex);
    if (direction == 0) {
        inbound_traffic.bytes += header->len;
        inbound_traffic.pkts++;
    } else if (direction == 1) {
        outbound_traffic.bytes += header->len;
        outbound_traffic.pkts++;
    }
    pthread_mutex_unlock(&traffic_mutex);
}

// ==================== Capture Thread Module ====================
void* capture_thread_func(void* arg) {
    pcap_t *descr = (pcap_t *)arg;
    pcap_loop(descr, -1, packet_handler, NULL);
    return NULL;
}

// ==================== Main Program Entrance ====================
int main(int argc, char *argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *descr;
    struct bpf_program fp;
    pthread_t capture_tid;

    // Bind Exit Signal
    signal(SIGINT, handle_exit_signal);

    // ---- [1. Generate Configurations] ----
    strcpy(config.device, "eth0");
    config.strict_mode = false;
    config.has_filter = false;

    if (argc > 1) {
        strncpy(config.device, argv[1], sizeof(config.device) - 1);
    }
    if (argc > 2) {
        strncpy(config.filter_exp, argv[2], sizeof(config.filter_exp) - 1);
        config.has_filter = true;
    }

    // ---- [Dynamic IP & Netmask Fetching Fix] ----
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd >= 0) {
        struct ifreq ifr;
        ifr.ifr_addr.sa_family = AF_INET;
        strncpy(ifr.ifr_name, config.device, IFNAMSIZ - 1);
        
        // Fetch Real IP
        if (ioctl(fd, SIOCGIFADDR, &ifr) == 0) {
            config.local_ip = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr;
        } else {
            inet_pton(AF_INET, "0.0.0.0", &config.local_ip);
        }

        // Fetch Real Netmask
        if (ioctl(fd, SIOCGIFNETMASK, &ifr) == 0) {
            config.netmask = ((struct sockaddr_in *)&ifr.ifr_netmask)->sin_addr;
        } else {
            inet_pton(AF_INET, "255.255.255.0", &config.netmask);
        }
        close(fd);
    }

    // ---- [2. Initialize Packet Capture Module] ----
    descr = pcap_open_live(config.device, BUFSIZ, 1, 1000, errbuf);
    if (descr == NULL) {
        fprintf(stderr, "Error opening device %s: %s\n", config.device, errbuf);
        return -1;
    }

    // Verify Ethernet Link Type
    if (pcap_datalink(descr) != DLT_EN10MB) {
        fprintf(stderr, "Device %s is not an Ethernet type. Exiting.\n", config.device);
        pcap_close(descr);
        return -1;
    }

    // Compile & Set Filter Rules if assigned
    if (config.has_filter) {
        if (pcap_compile(descr, &fp, config.filter_exp, 0, config.netmask.s_addr) == -1) {
            fprintf(stderr, "Error parsing filter expression.\n");
            pcap_close(descr);
            return -1;
        }
        if (pcap_setfilter(descr, &fp) == -1) {
            fprintf(stderr, "Error setting filter expression.\n");
            pcap_close(descr);
            return -1;
        }
    }

    // ---- [3. Initialize Modules] ----
    printf("Traffic monitor modules initialized successfully...\n");
    printf("Target Device : %s | Local IP: %s\n", config.device, inet_ntoa(config.local_ip));

    // ---- [4. Create Capture Thread] ----
    if (pthread_create(&capture_tid, NULL, capture_thread_func, (void *)descr) != 0) {
        fprintf(stderr, "Failed to create capture thread.\n");
        pcap_close(descr);
        return -1;
    }

    // ---- [5. Display Loop] ----
    while (keep_running) {
    // 清屏和终端打印
    printf("\033[H\033[J"); 
    printf("================ Traffic Monitor ================\n");
    printf(" Interface  : %s\n", config.device);
    printf(" Local IP   : %s\n", inet_ntoa(config.local_ip));
    printf(" Filter Exp : %s\n", config.has_filter ? config.filter_exp : "None");
    printf("-------------------------------------------------\n");
    
    pthread_mutex_lock(&traffic_mutex);
    printf(" [ Inbound (IN) ]   Packets: %-10llu Bytes: %-15llu\n", inbound_traffic.pkts, inbound_traffic.bytes);
    printf(" [Outbound (OUT)]   Packets: %-10llu Bytes: %-15llu\n", outbound_traffic.pkts, outbound_traffic.bytes);
    
    // 【新增】同步写入本地JSON状态文件，供后端接口读取
    FILE *json_fp = fopen("/tmp/traffic.json", "w");
    if (json_fp) {
        fprintf(json_fp, "{\n");
        fprintf(json_fp, "  \"inbound_pkts\": %llu,\n", inbound_traffic.pkts);
        fprintf(json_fp, "  \"inbound_bytes\": %llu,\n", inbound_traffic.bytes);
        fprintf(json_fp, "  \"outbound_pkts\": %llu,\n", outbound_traffic.pkts);
        fprintf(json_fp, "  \"outbound_bytes\": %llu\n", outbound_traffic.bytes);
        fprintf(json_fp, "}\n");
        fclose(json_fp);
    }
    pthread_mutex_unlock(&traffic_mutex);
    
    printf("=================================================\n");
    sleep(1); // 每秒刷新
}

    // ---- [6. Safe Termination] ----
    printf("\nTerminating safely and releasing resources...\n");
    pcap_breakloop(descr); 
    pthread_join(capture_tid, NULL);
    pcap_close(descr);
    printf("Program exited safely.\n");

    return 0;
}