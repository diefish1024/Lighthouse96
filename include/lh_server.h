#ifndef LH_SERVER_H
#define LH_SERVER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *listen_address;
    uint16_t listen_port;
    const char *portal_host;
    const char *cache_root;
    const char *state_root;
    uint64_t cache_capacity_bytes;
    uint64_t default_ttl_seconds;
    size_t max_object_bytes;
    unsigned int upstream_timeout_seconds;
} lh_server_config;

/*
 * Run until SIGINT/SIGTERM requests shutdown. Returns zero after an orderly
 * stop and non-zero when startup or the listening socket fails.
 */
int lh_server_run(const lh_server_config *config);

#endif
