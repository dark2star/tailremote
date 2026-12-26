#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TR_DISCOVERY_MAX_PEERS 64
#define TR_TS_DEFAULT_HTTPS_PORT 7443

typedef struct {
    char id[128];
    char hostname[128];
    char dns[256];
    char os[32];
    char ipv4[64];
    char ipv6[64];
    char cur_addr[128];
    char peer_relay[128];
    char relay[64];
    char last_seen[64];
    int64_t last_seen_epoch;
    bool online;
    bool mullvad_exit_node;
} tr_ts_peer_t;

typedef struct {
    bool available;
    bool running;
    char backend_state[64];
    char hostname[128];
    char dns[256];          /* MagicDNS name without trailing dot */
    char ipv4[64];          /* Primary Tailscale IPv4 (100.x.y.z) */
    char ipv6[64];          /* Primary Tailscale IPv6 (fd7a:...) */
    char authority[280];    /* "<dns>:7443" */
    char url[300];          /* "https://<dns>:7443" */
    char error[256];
    tr_ts_peer_t *peers;
    size_t peer_count;
} tr_ts_status_t;

bool tr_tailscale_is_installed(void);

/* Status objects must be zero-initialized. Free owned peers after use. */
void tr_ts_status_free(tr_ts_status_t *status);
bool tr_ts_status_copy(tr_ts_status_t *out, const tr_ts_status_t *src);

/* Query `tailscale status --json` and populate *out. Returns 0 if running, -1 otherwise. */
int tr_tailscale_query(tr_ts_status_t *out, uint16_t https_port);

int64_t tr_parse_rfc3339_utc(const char *s);

/* Expose http://127.0.0.1:<local_port> on https://<magicdns>:<https_port> via `tailscale serve`. */
int tr_tailscale_serve_start(uint16_t local_port, uint16_t https_port, char *err_out, size_t err_cap);

/* Tear down `tailscale serve` for <https_port>. */
int tr_tailscale_serve_stop(uint16_t https_port);
bool tr_tailscale_serve_is_active(uint16_t https_port);

/* Format peer network path ("direct", "peer-relay", or "relay:<region>"). */
bool tr_tailscale_format_peer_path(const tr_ts_peer_t *peer, char *out, size_t out_cap);

/* Look up peer network path ("direct", "peer-relay", or "relay:<region>") for an IPv4/IPv6 peer IP. */
bool tr_tailscale_peer_network_path(const tr_ts_status_t *st, const char *peer_ip,
                                    char *out, size_t out_cap);

/* Collect local IPv4 addresses (non-loopback) for Direct Network fallback. Returns count written. */
size_t tr_tailscale_local_ipv4s(char out[][64], size_t max_out);

/* Return true if ip is a non-routable/excluded IPv6 literal for Direct Network (::, ::1, fe80::/10, ff00::/8, ::ffff:0:0/96). */
bool tr_tailscale_is_excluded_ipv6(const char *ip);

/* Return true if ip is a global unicast IPv6 literal (2000::/3). */
bool tr_tailscale_is_global_ipv6(const char *ip);

/* Collect local IPv4 and usable global/ULA IPv6 addresses ordered IPv4-first (then stable public IPv6, temp public IPv6, ULA IPv6). */
size_t tr_tailscale_local_ips(char out[][64], size_t max_out);

/* Collect direct-mode ICE host candidate IPs, placing any local IP matching host_hdr or client_ip family/prefix first. */
size_t tr_tailscale_resolve_direct_ips(const char *host_hdr, const char *client_ip,
                                       const char in[][64], size_t in_count,
                                       char out[][64], size_t max_out);

/* Sanitize a hostname into a Tailscale DNS label (RFC 1035). Returns length written. */
size_t tr_tailscale_sanitize_hostname(const char *hostname, char *out, size_t out_cap);

/* Resolve a peer's display name using OS hostname and Tailscale DNSName. Returns length written. */
size_t tr_tailscale_resolve_peer_name(const char *host_name, const char *dns_name,
                                      const char *ts_host_name, char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif
