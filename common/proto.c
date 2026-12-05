#include "protocol.h"

#include <string.h>

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint32_t adp_payload_len(uint32_t account_len, uint32_t fullname_len, uint32_t pwd_len)
{
    if (account_len > ADPASS_MAX_PAYLOAD || fullname_len > ADPASS_MAX_PAYLOAD || pwd_len > ADPASS_MAX_PAYLOAD)
        return 0;
    return account_len + fullname_len + pwd_len;
}

int adp_frame_build(uint32_t msg_type, uint32_t flags, uint32_t account_len,
                    uint32_t fullname_len, uint32_t pwd_len, const uint8_t *payload,
                    uint32_t payload_len, uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    if (!out || !out_len)
        return -1;
    if (payload_len > ADPASS_MAX_PAYLOAD)
        return -1;
    if (payload_len > 0 && !payload)
        return -1;
    if (out_cap < ADPASS_HEADER_SIZE + payload_len)
        return -1;
    if (msg_type != ADPASS_MSG_VALIDATE && msg_type != ADPASS_MSG_STOP)
        return -1;
    if (account_len > ADPASS_MAX_PAYLOAD || fullname_len > ADPASS_MAX_PAYLOAD || pwd_len > ADPASS_MAX_PAYLOAD)
        return -1;
    if (payload_len != account_len + fullname_len + pwd_len)
        return -1;

    put32(out, ADPASS_MAGIC);
    put32(out + 4, ADPASS_VERSION);
    put32(out + 8, msg_type);
    put32(out + 12, flags);
    put32(out + 16, account_len);
    put32(out + 20, fullname_len);
    put32(out + 24, pwd_len);
    put32(out + 28, payload_len);
    if (payload_len > 0)
        memcpy(out + ADPASS_HEADER_SIZE, payload, payload_len);
    *out_len = ADPASS_HEADER_SIZE + payload_len;
    return 0;
}

int adp_frame_header_check(const uint8_t *buf, uint32_t len, adp_frame_header *hdr)
{
    if (!buf || !hdr)
        return -1;
    if (len < ADPASS_HEADER_SIZE)
        return -1;
    hdr->magic = get32(buf);
    hdr->version = get32(buf + 4);
    hdr->msg_type = get32(buf + 8);
    hdr->flags = get32(buf + 12);
    hdr->account_len = get32(buf + 16);
    hdr->fullname_len = get32(buf + 20);
    hdr->pwd_len = get32(buf + 24);
    hdr->payload_len = get32(buf + 28);
    if (hdr->magic != ADPASS_MAGIC || hdr->version != ADPASS_VERSION)
        return -1;
    if (hdr->msg_type != ADPASS_MSG_VALIDATE && hdr->msg_type != ADPASS_MSG_STOP)
        return -1;
    if (hdr->payload_len > ADPASS_MAX_PAYLOAD)
        return -1;
    if (hdr->account_len > ADPASS_MAX_PAYLOAD || hdr->fullname_len > ADPASS_MAX_PAYLOAD || hdr->pwd_len > ADPASS_MAX_PAYLOAD)
        return -1;
    if (hdr->payload_len != hdr->account_len + hdr->fullname_len + hdr->pwd_len)
        return -1;
    return 0;
}

int adp_frame_parse(const uint8_t *buf, uint32_t len, adp_frame_header *hdr,
                    const uint8_t **payload, uint32_t *payload_len)
{
    if (!buf || !hdr || !payload || !payload_len)
        return -1;
    if (len < ADPASS_HEADER_SIZE)
        return -1;
    hdr->magic = get32(buf);
    hdr->version = get32(buf + 4);
    hdr->msg_type = get32(buf + 8);
    hdr->flags = get32(buf + 12);
    hdr->account_len = get32(buf + 16);
    hdr->fullname_len = get32(buf + 20);
    hdr->pwd_len = get32(buf + 24);
    hdr->payload_len = get32(buf + 28);
    if (hdr->magic != ADPASS_MAGIC || hdr->version != ADPASS_VERSION)
        return -1;
    if (hdr->msg_type != ADPASS_MSG_VALIDATE && hdr->msg_type != ADPASS_MSG_STOP)
        return -1;
    if (hdr->payload_len > ADPASS_MAX_PAYLOAD)
        return -1;
    if (hdr->account_len > ADPASS_MAX_PAYLOAD || hdr->fullname_len > ADPASS_MAX_PAYLOAD || hdr->pwd_len > ADPASS_MAX_PAYLOAD)
        return -1;
    if (hdr->payload_len != hdr->account_len + hdr->fullname_len + hdr->pwd_len)
        return -1;
    if (len < ADPASS_HEADER_SIZE + hdr->payload_len)
        return -1;
    *payload = buf + ADPASS_HEADER_SIZE;
    *payload_len = hdr->payload_len;
    return 0;
}
