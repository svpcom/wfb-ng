#pragma once
// -*- C++ -*-
//
// Copyright (C) 2017 - 2026 Vasily Evseenko <svpcom@p2ptech.org>

/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; version 3.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License along
 *   with this program; if not, write to the Free Software Foundation, Inc.,
 *   51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */

#include <bitset>
#include <unordered_map>
#include <unordered_set>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <errno.h>
#include <string>
#include <set>
#include <string.h>
#include <stdexcept>
#include <algorithm>
#include <limits.h>
#include <math.h>

#include "wifibroadcast.hpp"
#include "zfex.h"

// Forward declaration for isolated packet loss notification
class PacketLossListener
{
public:
    virtual ~PacketLossListener() = default;
    virtual void on_packet_loss(uint32_t lost_count, uint64_t last_seq, uint64_t new_seq) = 0;
};

typedef enum {
    LOCAL,
    FORWARDER,
    AGGREGATOR
} rx_mode_t;

class BaseAggregator
{
public:
    virtual ~BaseAggregator(){}
    virtual void process_packet(const uint8_t *buf, size_t size, uint8_t wlan_idx, const uint8_t *antenna,
                                const int8_t *rssi, const int8_t *noise, uint16_t freq, uint8_t mcs_index,
                                uint8_t bandwidth, sockaddr_in *sockaddr) = 0;

    virtual void dump_stats(void) = 0;

    // Deadline of internally buffered data that must be sent
    // even if no new packets arrive. UINT64_MAX if nothing is buffered.
    virtual uint64_t get_flush_ts(void) { return UINT64_MAX; }
    virtual void flush(void) {}
};


// Rotation interval of packet hash dedup sets.
// Effective hash retention time is 1..2 intervals.
#define FWD_ROTATE_MS 100
#define AGG_ROTATE_MS 1000

// Aggregation delay of dedup stats records in forwarder mode
#define FWD_DEDUP_BATCH_MS 100

// Set of recently seen packet hashes. Instead of storing timestamp for each entry
// it keeps two hash sets and clears them in turn every rotate_ms,
// so lookup and insert have O(1) amortized cost.
class SeenPacketsSet
{
public:
    SeenPacketsSet(uint64_t rotate_ms) : clear_idx(0), rotate_ms(rotate_ms), clear_ts(get_time_ms() + rotate_ms)
    {
    }

    bool contains(uint64_t pkt_hash)
    {
        expire();
        return hashes[0].count(pkt_hash) > 0 || hashes[1].count(pkt_hash) > 0;
    }

    void insert(uint64_t pkt_hash)
    {
        expire();
        hashes[0].insert(pkt_hash);
        hashes[1].insert(pkt_hash);
    }

private:
    void expire(void)
    {
        uint64_t cur_ts = get_time_ms();

        if (cur_ts < clear_ts) return;

        if (cur_ts >= clear_ts + rotate_ms)
        {
            // More than one rotation was missed - clear both sets
            hashes[clear_idx ^ 1].clear();
        }

        hashes[clear_idx].clear();
        clear_idx ^= 1;
        clear_ts = cur_ts + rotate_ms;
    }

    std::unordered_set<uint64_t> hashes[2];
    int clear_idx;
    const uint64_t rotate_ms;
    uint64_t clear_ts;
};

class Forwarder : public BaseAggregator
{
public:
    Forwarder(const std::string &client_addr, int client_port, int snd_buf_size);
    virtual ~Forwarder();
    virtual void process_packet(const uint8_t *buf, size_t size, uint8_t wlan_idx, const uint8_t *antenna,
                                const int8_t *rssi, const int8_t *noise, uint16_t freq, uint8_t mcs_index,
                                uint8_t bandwidth,sockaddr_in *sockaddr);
    virtual void dump_stats(void);
    virtual uint64_t get_flush_ts(void);
    virtual void flush(void);
private:
    void flush_dedup_batch(void);

    int sockfd;
    struct sockaddr_in saddr;
    SeenPacketsSet seen_packets;
    uint64_t dedup_batch_flush_ts;
    size_t dedup_batch_size;
    uint8_t dedup_batch[MAX_FORWARDER_PACKET_SIZE];
};


typedef struct {
    uint64_t block_idx;
    uint8_t** fragments;
    size_t *fragment_map;
    uint8_t fragment_to_send_idx;
    uint8_t has_fragments;
    uint64_t alloc_ts;  // ms the block came into the ring
} rx_ring_item_t;


#define RX_RING_SIZE 40

static inline int modN(int x, int base)
{
    return (base + (x % base)) % base;
}

// RSSI and SNR are logarithmic values, so they shall be averaged in the linear scale.
// Use lookup table to avoid pow() call for every received packet.
static inline double db_to_linear(int8_t db)
{
    static const struct db_lut_t
    {
        double v[256];
        db_lut_t(void)
        {
            for(int i = 0; i < 256; i++)
            {
                v[i] = pow(10.0, (int8_t)i / 10.0);
            }
        }
    } lut;

    return lut.v[(uint8_t)db];
}

static inline int8_t linear_to_db(double linear)
{
    if (linear <= 0) return SCHAR_MIN;

    long db = lround(10.0 * log10(linear));
    return (int8_t)std::min(std::max(db, (long)SCHAR_MIN), (long)SCHAR_MAX);
}

class rxAntennaItem
{
public:
    rxAntennaItem(void) : count_all(0),
                          rssi_sum(0), rssi_min(0), rssi_max(0),
                          snr_sum(0), snr_min(0), snr_max(0) {}

    void log_rssi(int8_t rssi, int8_t noise){
        int8_t snr = (noise != SCHAR_MAX) ? rssi - noise : 0;

        if(count_all == 0){
            rssi_min = rssi;
            rssi_max = rssi;
            snr_min = snr;
            snr_max = snr;
        } else {
            rssi_min = std::min(rssi, rssi_min);
            rssi_max = std::max(rssi, rssi_max);
            snr_min = std::min(snr, snr_min);
            snr_max = std::max(snr, snr_max);
        }
        rssi_sum += db_to_linear(rssi);
        snr_sum += db_to_linear(snr);
        count_all += 1;
    }

    int8_t rssi_avg(void) const
    {
        return count_all > 0 ? linear_to_db(rssi_sum / count_all) : 0;
    }

    int8_t snr_avg(void) const
    {
        return count_all > 0 ? linear_to_db(snr_sum / count_all) : 0;
    }

    int32_t count_all;
    double rssi_sum;  // sum of rssi in linear scale
    int8_t rssi_min;
    int8_t rssi_max;
    double snr_sum;   // sum of snr in linear scale
    int8_t snr_min;
    int8_t snr_max;
};

struct rxAntennaKey
{
    uint16_t freq;
    uint64_t antenna_id;
    uint8_t mcs_index;
    uint8_t bandwidth;

    bool operator==(const rxAntennaKey &other) const
    {
        return (freq == other.freq && \
                antenna_id == other.antenna_id && \
                mcs_index == other.mcs_index && \
                bandwidth == other.bandwidth);
    }
};


template <typename T>
void hash_combine(std::size_t& seed, const T& v)
{
    seed ^= std::hash<T>{}(v) + 0x9e3779b9 + (seed << 6) + (seed >> 2);
}


template<>
struct std::hash<rxAntennaKey>
{
    std::size_t operator()(const rxAntennaKey& k) const noexcept
    {
        std::size_t h = 0;
        hash_combine(h, k.freq);
        hash_combine(h, k.antenna_id);
        hash_combine(h, k.mcs_index);
        hash_combine(h, k.bandwidth);
        return h;
    }
};

typedef std::unordered_map<rxAntennaKey, rxAntennaItem> rx_antenna_stat_t;

class Aggregator : public BaseAggregator
{
public:
    Aggregator(const std::string &keypair, uint64_t epoch, uint32_t channel_id);
    virtual ~Aggregator();
    virtual void process_packet(const uint8_t *buf, size_t size, uint8_t wlan_idx, const uint8_t *antenna,
                                const int8_t *rssi, const int8_t *noise, uint16_t freq, uint8_t mcs_index,
                                uint8_t bandwidth, sockaddr_in *sockaddr);
    virtual void dump_stats(void);
    virtual uint64_t get_flush_ts(void);
    virtual void flush(void);

    // Packet loss listener for immediate notifications
    void set_packet_loss_listener(PacketLossListener* listener) { packet_loss_listener_ = listener; }

    // A block held in the ring for its missing fragments longer than this
    // (ms) goes out with the gaps; 0 - until a later block is whole
    void set_block_timeout(int timeout_ms) { block_timeout = timeout_ms; }

    // Make stats public for android userspace receiver
    void clear_stats(void)
    {
        antenna_stat.clear();
        count_p_all = 0;
        count_b_all = 0;
        count_p_dec_err = 0;
        count_p_session = 0;
        count_p_data = 0;
        count_p_uniq.clear();
        count_p_fec_recovered = 0;
        count_p_lost = 0;
        count_p_bad = 0;
        count_p_override = 0;
        count_p_outgoing = 0;
        count_b_outgoing = 0;
        count_p_frags = 0;
        count_p_frags_lost = 0;
    }

    rx_antenna_stat_t antenna_stat;
    uint32_t count_p_all;
    uint32_t count_b_all;
    uint32_t count_p_dec_err;
    uint32_t count_p_session;
    uint32_t count_p_data;
    std::set<uint64_t> count_p_uniq; // hashes of unique data packets
    uint32_t count_p_fec_recovered;
    uint32_t count_p_lost;
    uint32_t count_p_bad;
    uint32_t count_p_override;
    uint32_t count_p_outgoing;
    uint32_t count_b_outgoing;
    // the fragments of the blocks done, data and FEC, and those of them never
    // received: the loss of the channel, which fec_rec and lost (data alone)
    // do not tell
    uint32_t count_p_frags;
    uint32_t count_p_frags_lost;

protected:
    virtual bool send_to_socket(const uint8_t *payload, uint16_t packet_size) = 0;

private:
    Aggregator(const Aggregator&);
    Aggregator& operator=(const Aggregator&);

    void init_fec(int k, int n);
    void deinit_fec(void);
    void send_packet(int ring_idx, int fragment_idx);
    void apply_fec(int ring_idx);
    void log_rssi(const sockaddr_in *sockaddr, uint8_t wlan_idx, const uint8_t *ant, const int8_t *rssi,
                  const int8_t *noise, uint16_t freq, uint8_t mcs_index, uint8_t bandwidth);
    int get_block_ring_idx(uint64_t block_idx);
    int rx_ring_push(void);
    void count_block(int received);
    void close_front_block(void);
    void send_ready(void);
    void flush_ring(void);
    // cppcheck-suppress unusedPrivateFunction
    static int get_tag(const void *buf, size_t size, uint8_t tag_id, void *value, size_t value_size);

    fec_t* fec_p;
    int fec_k;  // RS number of primary fragments in block
    int fec_n;  // RS total number of fragments in block
    uint8_t session_hash[crypto_generichash_BYTES];

    uint32_t undelivered;  // since undelivered_log_ts
    int undelivered_errno;
    uint64_t undelivered_log_ts;
    uint64_t next_seq;  // the packet expected next, 0 before the first one of a session
    rx_ring_item_t rx_ring[RX_RING_SIZE];
    int rx_ring_front; // current packet
    int rx_ring_alloc; // number of allocated entries
    uint64_t last_known_block;  //id of last known block
    int block_timeout;

    // The block closed last (K fragments, its data out): it counts the
    // fragments that come after (its FEC ones go after the data of the next
    // block) until a later block closes
    uint64_t pending_block;
    std::bitset<256> pending_fragments;
    uint64_t epoch; // current epoch
    const uint32_t channel_id; // (link_id << 8) + port_number

    // rx->tx keypair
    uint8_t rx_secretkey[crypto_box_SECRETKEYBYTES];
    uint8_t tx_publickey[crypto_box_PUBLICKEYBYTES];
    uint8_t session_key[crypto_aead_chacha20poly1305_KEYBYTES];

    // Hashes of successfully decrypted packets to validate forwarder dedup stats
    SeenPacketsSet decrypted_packets;

    // Packet loss listener for immediate notifications
    PacketLossListener* packet_loss_listener_ = nullptr;
};


class AggregatorUDPv4 : public Aggregator
{
public:
    AggregatorUDPv4(const std::string &client_addr, int client_port, const std::string &keypair, uint64_t epoch, uint32_t channel_id, int snd_buf_size);
    virtual ~AggregatorUDPv4();

protected:
    virtual bool send_to_socket(const uint8_t *payload, uint16_t packet_size);

private:
    AggregatorUDPv4(const AggregatorUDPv4&);
    AggregatorUDPv4& operator=(const AggregatorUDPv4&);

    int sockfd;
    struct sockaddr_in saddr;
};


class AggregatorUNIX : public Aggregator
{
public:
    AggregatorUNIX(const std::string &unix_socket, const std::string &keypair, uint64_t epoch, uint32_t channel_id, int snd_buf_size);
    virtual ~AggregatorUNIX();

protected:
    virtual bool send_to_socket(const uint8_t *payload, uint16_t packet_size);

private:
    AggregatorUNIX(const AggregatorUNIX&);
    AggregatorUNIX& operator=(const AggregatorUNIX&);

    int sockfd;
    struct sockaddr_un saddr;
};


class Receiver
{
public:
    Receiver(const char* wlan, int wlan_idx, uint32_t channel_id, BaseAggregator* agg, int rcv_buf_size);
    ~Receiver();
    void loop_iter(void);
    int getfd(void){ return fd; }
private:
    int wlan_idx;
    BaseAggregator *agg;
    int fd;
    pcap_t *ppcap;
};
